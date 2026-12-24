# Run ONCE (while the server is running) before run_multiple_clients.py.
# Registers the 8 clients that should already exist in the database.
# new_omer and new_shira are not here on purpose - they are the "new clients".
from cyber_client import Client

EXISTING_CLIENTS = [
    # credentials_0 - credentials_4: the same password as in the file
    ("noa", "Noa2026!"),
    ("yossi", "Yossi2026!"),
    ("maya", "Maya2026!"),
    ("daniel", "Daniel2026!"),
    ("tamar", "Tamar2026!"),
    # credentials_7 - credentials_9: the real password, the file has a wrong one
    ("eitan", "Eitan2026!"),
    ("lior", "Lior2026!"),
    ("roni", "Roni2026!"),
]

if __name__ == "__main__":
    for username, password in EXISTING_CLIENTS:
        client = Client()
        client.name = username
        client.connect_to_server()
        if not client.client_socket:
            break
        client.register(username, password)
        client.client_socket.close()
