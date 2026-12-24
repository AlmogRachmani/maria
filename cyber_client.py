import os
import random
import socket
from constants import IP, PORT, BASE_DIR
from encrypt import Encryption
import hashlib

class Client:
    def __init__(self):
        self.client_socket = None
        self.encryptor = Encryption()
        self.name = ""      # name of the credentials file (empty when a real user uses the UI)

    def log(self, message):
        """print with the credentials file name, so we know which client printed the line."""
        prefix = f"[{self.name}] " if self.name else ""
        print(f"{prefix}{message}\n", end="")

    def connect_to_server(self):
        try:
            if self.client_socket:
                try:
                    self.client_socket.close()
                except Exception:
                    pass
            self.client_socket = socket.socket()
            self.client_socket.connect((IP, PORT))
            self.log("Connected to server")
        except Exception as e:
            self.log(f"Error connecting to server: {e}")
            self.client_socket = None

    def receive_menu(self):
        try:
            menu = self.encryptor.receive_encrypted_message(self.client_socket)
            print("\nOptions from server:\n")
            print(menu)
            return menu
        except Exception as e:
            print(f"Error receiving menu: {e}")
            return None

    def handle_check_option(self, url=None):
        if url is None:
            url = input("URL to check: ").strip()
        self.encryptor.send_encrypted_message(self.client_socket, url)
        result = self.encryptor.receive_encrypted_message(self.client_socket)
        self.log("\n" + result)

    def register(self, username=None, password=None):
        if not self.client_socket:
            self.connect_to_server()

        if username is None:
            username = input("Enter username for registration: ")
        if password is None:
            password = input("Enter password for registration: ")
        hashed_username = self.hash_value(username)
        hashed_password = self.hash_value(password, salt=hashed_username)

        try:
            self.encryptor.send_encrypted_message(self.client_socket, "REGISTER")
            self.encryptor.send_encrypted_message(self.client_socket, hashed_username)
            self.encryptor.send_encrypted_message(self.client_socket, hashed_password)

            response = self.encryptor.receive_encrypted_message(self.client_socket)
            self.log(response)
            return response
        except Exception as e:
            self.log(f"Connection error during registration: {e}")
            return None

    def login(self, username=None, password=None):
        if not self.client_socket:
            self.connect_to_server()

        if username is None:
            username = input("Enter username: ")
        if password is None:
            password = input("Enter password: ")
        hashed_username = self.hash_value(username)
        hashed_password = self.hash_value(password, salt=hashed_username)

        try:
            self.encryptor.send_encrypted_message(self.client_socket, "LOGIN")
            self.encryptor.send_encrypted_message(self.client_socket, hashed_username)
            self.encryptor.send_encrypted_message(self.client_socket, hashed_password)

            response = self.encryptor.receive_encrypted_message(self.client_socket)
            self.log(response)
            return response
        except Exception as e:
            self.log(f"Connection error during login: {e}")
            return None

    def hash_value(self, value, salt=""):

        return hashlib.sha256((value + salt).encode()).hexdigest()

    def start(self):
        """Before the UI: if credentials_x exists - run from the file instead of the UI."""
        x = random.randint(0, 9)
        path = os.path.join(BASE_DIR, f"credentials_{x}.txt")
        if os.path.exists(path):
            self.name = f"credentials_{x}"
            self.run_from_file(path)
        else:
            self.run()

    def run_from_file(self, path):
        """
        Replaces the UI: all the decisions of the user are taken from the file.
            line 1  - username
            line 2  - password
            line 3+ - actions, by order: REGISTER / LOGIN / CHECK <url> / LOGOUT
        """
        with open(path, encoding="utf-8") as file:
            lines = [line.strip() for line in file if line.strip()]
        username, password, actions = lines[0], lines[1], lines[2:]

        try:
            for action in actions:
                command, _, value = action.partition(" ")

                if command == "REGISTER":
                    self.connect_to_server()
                    if not self.client_socket:
                        return
                    # the server closes the connection after REGISTER, LOGIN opens a new one
                    self.register(username, password)
                elif command == "LOGIN":
                    self.connect_to_server()
                    if not self.client_socket:
                        return
                    if self.login(username, password) != "LOGIN_SUCCESS":
                        return
                elif command == "CHECK":
                    self.encryptor.receive_encrypted_message(self.client_socket)    # menu
                    self.encryptor.send_encrypted_message(self.client_socket, "1")
                    self.handle_check_option(value.strip())
                elif command == "LOGOUT":
                    self.encryptor.receive_encrypted_message(self.client_socket)    # menu
                    self.encryptor.send_encrypted_message(self.client_socket, "2")
                    self.log("Logged out")
                    return
                else:
                    self.log(f"Unknown action in file: {action}")
        except Exception as e:
            self.log(f"Client stopped because of an error: {e}")
        finally:
            if self.client_socket:
                self.client_socket.close()

    def run(self):
        while True:
            self.connect_to_server()
            if not self.client_socket:
                return

            print("\n===== PHISHING URL DETECTOR =====")
            print("1. Register")
            print("2. Login")
            print("3. Exit")

            choice = input("Choose an option: ")

            if choice == "1":
                self.register()
                if self.client_socket:
                    self.client_socket.close()
            elif choice == "2":
                response = self.login()
                if response == "LOGIN_SUCCESS":
                    break
                else:
                    print("Login failed. Please register first or try again.")
                    if self.client_socket:
                        self.client_socket.close()
            elif choice == "3":
                if self.client_socket:
                    self.client_socket.close()
                return
            else:
                print("Invalid choice.")
                if self.client_socket:
                    self.client_socket.close()

        while True:
            menu = self.receive_menu()
            if not menu:
                break
            if menu.startswith("SERVER_ERROR"):
                print("Server reported an error and closed this connection.")
                break

            option = input("Choose an option (1-2): ").strip()
            print("Chosen option:", option)
            self.encryptor.send_encrypted_message(self.client_socket, option)

            if option == "1":
                self.handle_check_option()
            elif option == "2":
                print("Logging out...")
                break
            else:
                print("Invalid option chosen.")

        if self.client_socket:
            self.client_socket.close()

if __name__ == "__main__":
    client = Client()
    client.start()
