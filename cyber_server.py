import socket
import threading
import tkinter as tk
from tkinter import ttk, Label, scrolledtext, Toplevel
from constants import IP, PORT
from db_manager import DatabaseManager
from create_tables import create_all_tables
from phishing_prototype import analyze_url
from constants import (MAX_FAILED_LOGIN_ATTEMPTS, MAX_TOTAL_CONNECTIONS, MAX_CONNECTIONS_PER_CLIENT,
                       MAX_CONNECTIONS_PER_CLIENT_IP, MAX_IPS_PER_CLIENT)
from PIL import Image, ImageTk
import os
import pygame
import time
from encrypt import Encryption

BG_DARK = "#0b1626"
BG_PANEL = "#12233a"
BG_FIELD = "#0f1d31"
ACCENT = "#22d3ee"
ACCENT_LIGHT = "#a5f3fc"
TEXT = "#e2e8f0"
CONNECTED_GREEN = "#22c55e"
OFFLINE_GRAY = "#8aa0bc"
DANGER_RED = "#ef4444"
TITLE_FONT = ("Segoe UI", 18, "bold")
SUBTITLE_FONT = ("Segoe UI", 10, "italic")
SECTION_FONT = ("Segoe UI", 12, "bold")
BODY_FONT = ("Segoe UI", 10)


class Server:
    def __init__(self):
        self.db_manager = DatabaseManager("localhost", "root", "almog151", "cyber_database")
        create_all_tables(self.db_manager)   # also DROPs the old tables

        self.encryptor = Encryption()
        self.lock = threading.Lock()
        # DDoS protection: kept in memory only, every access is done with self.lock
        self.total_connections = 0           # all the open connections right now
        self.client_connections = {}         # client_id -> {ip: number of open connections}
        self.failed_logins = {}              # username hash -> number of failed logins

        self.root = tk.Tk()
        self.root.withdraw()
        self.log_text = None
        self.connected_tree = None
        self.history_tree = None
        self._icon_photo = None 
        self.b_dir = os.path.dirname(os.path.abspath(__file__))
        self.assets_dir = self.b_dir 
        self.last_file_label = None

    def _asset(self, filename):
        return os.path.join(self.assets_dir, filename)

    def play_audio(self):
        try:
            pygame.mixer.init()
            pygame.mixer.music.load(os.path.join(self.b_dir, "background_theme.mp3"))
            pygame.mixer.music.set_volume(0.4)
            pygame.mixer.music.play(loops=-1)
        except Exception:
            pass

    def update_gui_log(self, message):
        self.root.after(0, lambda: self._safe_update_log(message))

    def _safe_update_log(self, message):
        if self.log_text:
            self.log_text.config(state=tk.NORMAL)
            self.log_text.insert(tk.END, message + "\n")
            self.log_text.config(state=tk.DISABLED)
            self.log_text.yview(tk.END)

    def update_client_list(self):
        self.root.after(0, self._safe_update_client_list)

    def _safe_update_client_list(self):
        if not self.connected_tree or not self.history_tree:
            return

        for row in self.connected_tree.get_children():
            self.connected_tree.delete(row)
        for row in self.history_tree.get_children():
            self.history_tree.delete(row)

        clients = self.db_manager.get_all_rows("clients")
        search_query = self.search_var.get().strip().lower()

        with self.lock:
            online_ids = set(self.client_connections)

        for client in clients:
            client_id = client["client_id"]
            client_ip = client["client_ip"] or "N/A"
            user_hash = client["client_username_hash"] or ""

            if search_query and (
                search_query not in str(client_id).lower()
                and search_query not in str(client_ip).lower()
                and search_query not in user_hash.lower()
            ):
                continue

            is_online = client_id in online_ids
            status_text = "● CONNECTED" if is_online else "○ Offline"
            ddos = "BLOCKED" if client["client_ddos_status"] else "OK"
            tag = "blocked" if client["client_ddos_status"] else ("online" if is_online else "offline")

            row_values = (status_text, client_id, user_hash[:12] + "...", client_ip, ddos,
                          client["client_total_alerts"] or 0)
            self.history_tree.insert("", tk.END, values=row_values, tags=(tag,))
            if is_online:
                self.connected_tree.insert("", tk.END, values=row_values, tags=(tag,))

    # DDoS protection

    def _add_connection(self):
        """Counts a new connection. Returns False if the server is full."""
        with self.lock:
            if self.total_connections >= MAX_TOTAL_CONNECTIONS:
                return False
            self.total_connections += 1
            return True

    def _remove_connection(self):
        with self.lock:
            self.total_connections -= 1

    def _add_client_connection(self, client_id, ip):
        """
        Counts a connection of a client that logged in.
        Returns None if it is allowed, or the reason why it was refused.
        The check and the update are under the same lock, so two threads
        can't both take the last free place.
        """
        with self.lock:
            ips = self.client_connections.get(client_id, {})

            if ip not in ips and len(ips) >= MAX_IPS_PER_CLIENT:
                return "TOO_MANY_IPS"
            if ips.get(ip, 0) >= MAX_CONNECTIONS_PER_CLIENT_IP:
                return "TOO_MANY_CONNECTIONS_FROM_IP"
            if sum(ips.values()) >= MAX_CONNECTIONS_PER_CLIENT:
                return "TOO_MANY_CONNECTIONS"

            ips[ip] = ips.get(ip, 0) + 1
            self.client_connections[client_id] = ips
            return None

    def _remove_client_connection(self, client_id, ip):
        with self.lock:
            ips = self.client_connections[client_id]
            ips[ip] -= 1
            if ips[ip] == 0:
                del ips[ip]
            if not ips:
                del self.client_connections[client_id]

    def _refuse_connection(self, client_socket, ip):
        """The server is full: tell the client and close, without opening a thread."""
        self.update_gui_log(f"Connection from {ip} refused: SERVER_BUSY")
        try:
            self.encryptor.send_encrypted_message(client_socket, "SERVER_BUSY")
        except Exception:
            pass
        client_socket.close()

    def handle_client(self, client_socket):
        client_id = None
        try:
            auth_action = self.encryptor.receive_encrypted_message(client_socket)
            if not auth_action:
                return

            hashed_username = self.encryptor.receive_encrypted_message(client_socket)
            hashed_password = self.encryptor.receive_encrypted_message(client_socket)

            client_ip, client_port = client_socket.getpeername()
            existing_clients = self.db_manager.get_rows_with_value("clients", "client_username_hash", hashed_username)

            if auth_action == "REGISTER":
                if existing_clients:
                    self.encryptor.send_encrypted_message(client_socket, "Username already exists.")
                else:
                    self.db_manager.insert_row(
                        "clients",
                        "(client_username_hash, client_password_hash, client_ip, client_port, client_ddos_status, client_total_files, client_total_alerts)",
                        "(%s, %s, %s, %s, %s, %s, %s)",
                        (hashed_username, hashed_password, client_ip, client_port, 0, 0, 0)
                    )
                    self.encryptor.send_encrypted_message(client_socket, "REGISTRATION SUCCESS")
                    self.update_gui_log("New client registered.")
                    self.update_client_list()
                return

            elif auth_action == "LOGIN":
                if not existing_clients:
                    self.encryptor.send_encrypted_message(client_socket, "LOGIN_FAILED")
                    return

                client_record = existing_clients[0]
                if client_record["client_ddos_status"] == 1:
                    self.encryptor.send_encrypted_message(client_socket, "ACCOUNT_BLOCKED")
                    return

                if client_record["client_password_hash"] != hashed_password:
                    with self.lock:
                        fails = self.failed_logins.get(hashed_username, 0) + 1
                        self.failed_logins[hashed_username] = fails
                    if fails >= MAX_FAILED_LOGIN_ATTEMPTS:
                        self.db_manager.update_row("clients", "client_id", client_record["client_id"],
                                                   ["client_ddos_status"], [1])
                        self.update_gui_log(f"Client {client_record['client_id']} blocked after {fails} failed logins.")
                    self.encryptor.send_encrypted_message(client_socket, "LOGIN_FAILED")
                    return

                with self.lock:
                    self.failed_logins.pop(hashed_username, None)

                refused = self._add_client_connection(client_record["client_id"], client_ip)
                if refused:
                    self.update_gui_log(f"Client {client_record['client_id']} ({client_ip}) refused: {refused}")
                    self.encryptor.send_encrypted_message(client_socket, refused)
                    return

                client_id = client_record["client_id"]      # from here the connection is counted
                self.db_manager.update_row("clients", "client_id", client_id,
                                           ["client_ip", "client_port"], [client_ip, client_port])
                self.encryptor.send_encrypted_message(client_socket, "LOGIN_SUCCESS")
            else:
                return

            self.update_gui_log(f"Client {client_id} authenticated and connected ({client_ip}:{client_port}).")
            self.update_client_list()

            while True:
                self.encryptor.send_encrypted_message(client_socket, "\n1: Check URL\n2: Logout")
                option = self.encryptor.receive_encrypted_message(client_socket)

                if not option:
                    break

                if option == "1":
                    url = self.encryptor.receive_encrypted_message(client_socket).strip()
                    if not url:
                        self.encryptor.send_encrypted_message(client_socket, "Empty URL - nothing to check.")
                        continue

                    score, verdict, reasons = analyze_url(url)
                    if verdict != "SAFE":
                        self.db_manager.add_alert(client_id, url)
                        self.update_client_list()

                    result = f"{url}\n  {verdict} ({score}/100)"
                    for reason in reasons:
                        result += f"\n  - {reason}"
                    self.encryptor.send_encrypted_message(client_socket, result)
                    self.update_gui_log(f"Client {client_id} checked {url} -> {verdict} ({score}/100)")
                elif option == "2":
                    self.update_gui_log(f"Client {client_id} logged out.")
                    break
        except Exception as e:
            self.update_gui_log(f"Error handling client: {e}")
            try:
                self.encryptor.send_encrypted_message(client_socket, f"SERVER_ERROR: {e}")
            except Exception:
                pass
        finally:
            client_socket.close()
            if client_id is not None:
                self._remove_client_connection(client_id, client_ip)
            self._remove_connection()
            self.update_client_list()

    def start_server(self):
        server_socket = socket.socket()
        server_socket.bind((IP, PORT))
        server_socket.listen()
        self.update_gui_log("Server started...")
        while True:
            client_socket, address = server_socket.accept()
            if not self._add_connection():
                self._refuse_connection(client_socket, address[0])
                continue
            threading.Thread(target=self.handle_client, args=(client_socket,), daemon=True).start()


    def _show_splash(self):
        splash = Toplevel()
        splash.overrideredirect(True)
        splash.configure(bg=BG_DARK)

        splash_path = self._asset("splash.png")
        if os.path.exists(splash_path):
            img = Image.open(splash_path)
            w, h = img.size
            photo = ImageTk.PhotoImage(img)
            screen_w = splash.winfo_screenwidth()
            screen_h = splash.winfo_screenheight()
            x = (screen_w - w) // 2
            y = (screen_h - h) // 2
            splash.geometry(f"{w}x{h}+{x}+{y}")
            label = Label(splash, image=photo, bd=0)
            label.image = photo
            label.pack()
        else:
            splash.geometry("500x300")

        splash.update()
        time.sleep(2.6)
        splash.destroy()

    def _configure_style(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")

        style.configure(
            "App.Treeview",
            background=BG_FIELD,
            fieldbackground=BG_FIELD,
            foreground=TEXT,
            rowheight=26,
            borderwidth=0,
            font=BODY_FONT,
        )
        style.configure(
            "App.Treeview.Heading",
            background=BG_PANEL,
            foreground=ACCENT,
            font=("Segoe UI", 10, "bold"),
            borderwidth=1,
        )
        style.map(
            "App.Treeview",
            background=[("selected", "#1e40af")],
            foreground=[("selected", ACCENT_LIGHT)],
        )
        style.configure("App.Vertical.TScrollbar", background=BG_PANEL, troughcolor=BG_DARK, arrowcolor=ACCENT)

    def _make_tree(self, parent, height):
        tree = ttk.Treeview(
            parent,
            columns=("status", "client_id", "user", "ip", "ddos", "alerts"),
            show="headings",
            style="App.Treeview",
            height=height,
        )
        tree.heading("status", text="Status")
        tree.heading("client_id", text="Client ID")
        tree.heading("user", text="User (hash)")
        tree.heading("ip", text="IP")
        tree.heading("ddos", text="DDoS")
        tree.heading("alerts", text="Alerts")
        tree.column("status", width=120, anchor="w")
        tree.column("client_id", width=70, anchor="center")
        tree.column("user", width=150, anchor="w")
        tree.column("ip", width=110, anchor="w")
        tree.column("ddos", width=70, anchor="center")
        tree.column("alerts", width=60, anchor="center")
        tree.tag_configure("online", foreground=CONNECTED_GREEN)
        tree.tag_configure("offline", foreground=OFFLINE_GRAY)
        tree.tag_configure("blocked", foreground=DANGER_RED)
        return tree

    def _center_window(self, win, width, height):
        """Centers a Tk window on the user's screen, regardless of screen size."""
        screen_w = win.winfo_screenwidth()
        screen_h = win.winfo_screenheight()
        x = (screen_w - width) // 2
        y = (screen_h - height) // 2
        win.geometry(f"{width}x{height}+{x}+{y}")

    def create_gui(self):
        self.play_audio()
        self._show_splash()

        self.root.destroy()
        self.root = tk.Tk()
        self.root.title("Phishing URL Detector - Server")
        self._center_window(self.root, 700, 760)
        self.root.configure(bg=BG_DARK)
        self.root.minsize(560, 600)

        icon_ico = self._asset("phishing_icon.ico")
        icon_png = self._asset("phishing_icon_64.png")
        try:
            if os.path.exists(icon_ico):
                self.root.iconbitmap(icon_ico)
        except Exception:
            pass

        self._configure_style()

        self.search_var = tk.StringVar(master=self.root)

        header = tk.Frame(self.root, bg=BG_PANEL, highlightbackground=ACCENT, highlightthickness=1)
        header.pack(fill="x", padx=10, pady=(10, 6))

        if os.path.exists(icon_png):
            icon_img = Image.open(icon_png)
            self._icon_photo = ImageTk.PhotoImage(icon_img)
            Label(header, image=self._icon_photo, bg=BG_PANEL).pack(side=tk.LEFT, padx=10, pady=8)

        title_box = tk.Frame(header, bg=BG_PANEL)
        title_box.pack(side=tk.LEFT, pady=8)
        Label(title_box, text="Phishing URL Detector", font=TITLE_FONT, fg=ACCENT, bg=BG_PANEL).pack(anchor="w")
        Label(title_box, text="Server control center", font=SUBTITLE_FONT, fg=OFFLINE_GRAY, bg=BG_PANEL).pack(anchor="w")

        Label(self.root, text="Server Log", font=SECTION_FONT, fg=ACCENT, bg=BG_DARK).pack(anchor="w", padx=14, pady=(4, 0))
        self.log_text = scrolledtext.ScrolledText(
            self.root, state=tk.DISABLED, wrap=tk.WORD, height=7,
            bg=BG_FIELD, fg=TEXT, insertbackground=TEXT,
            highlightbackground=ACCENT, highlightthickness=1, font=("Consolas", 9),
        )
        self.log_text.pack(fill="both", padx=12, pady=(2, 8))

        main_frame = tk.Frame(self.root, bg=BG_DARK)
        main_frame.pack(expand=True, fill="both", padx=12, pady=(0, 6))

        search_frame = tk.Frame(main_frame, bg=BG_DARK)
        search_frame.pack(fill="x", pady=(0, 8))
        Label(search_frame, text="Search:", font=BODY_FONT, fg=ACCENT, bg=BG_DARK).pack(side=tk.LEFT)
        self.search_var.trace("w", lambda name, index, mode: self.update_client_list())
        tk.Entry(
            search_frame, textvariable=self.search_var, bg=BG_FIELD, fg=TEXT,
            insertbackground=TEXT, relief="flat", highlightbackground=ACCENT,
            highlightthickness=1, font=BODY_FONT,
        ).pack(side=tk.LEFT, fill="x", expand=True, padx=8, ipady=3)

        Label(main_frame, text="Connected Now", font=SECTION_FONT, fg=CONNECTED_GREEN, bg=BG_DARK).pack(anchor="w")
        connected_frame = tk.Frame(main_frame, bg=BG_DARK)
        connected_frame.pack(fill="both", expand=True, pady=(2, 12))
        self.connected_tree = self._make_tree(connected_frame, height=5)
        conn_scroll = ttk.Scrollbar(connected_frame, orient="vertical", command=self.connected_tree.yview, style="App.Vertical.TScrollbar")
        self.connected_tree.configure(yscrollcommand=conn_scroll.set)
        self.connected_tree.pack(side=tk.LEFT, fill="both", expand=True)
        conn_scroll.pack(side=tk.RIGHT, fill="y")

        Label(main_frame, text="All Clients / History", font=SECTION_FONT, fg=ACCENT, bg=BG_DARK).pack(anchor="w")
        history_frame = tk.Frame(main_frame, bg=BG_DARK)
        history_frame.pack(fill="both", expand=True, pady=(2, 4))
        self.history_tree = self._make_tree(history_frame, height=10)
        hist_scroll = ttk.Scrollbar(history_frame, orient="vertical", command=self.history_tree.yview, style="App.Vertical.TScrollbar")
        self.history_tree.configure(yscrollcommand=hist_scroll.set)
        self.history_tree.pack(side=tk.LEFT, fill="both", expand=True)
        hist_scroll.pack(side=tk.RIGHT, fill="y")

        self.last_file_label = Label(
            self.root, text="System status: Running securely 🛡", font=("Segoe UI", 10, "italic"),
            fg=ACCENT, bg=BG_PANEL, anchor="w",
        )
        self.last_file_label.pack(side=tk.BOTTOM, fill="x")

        threading.Thread(target=self.start_server, daemon=True).start()
        self.root.mainloop()


if __name__ == "__main__":
    server = Server()
    server.create_gui()