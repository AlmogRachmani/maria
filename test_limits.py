# Checks the DDoS protection of the server, one limit at a time.
# Run while the server is running, after prepare_test_clients.py, and with no other clients connected.
# 127.0.0.1, 127.0.0.2, ... are all this computer, so one client can connect from "different IPs".
import socket
import time
from constants import IP, PORT
from cyber_client import Client

USERNAME = "noa"
PASSWORD = "Noa2026!"


def connect(source_ip="127.0.0.1"):
    client = Client()
    client.name = source_ip
    client.client_socket = socket.create_connection((IP, PORT), timeout=10, source_address=(source_ip, 0))
    return client


def check(title, results, expected):
    print(f"{'PASS' if results == expected else 'FAIL'} - {title}")
    if results != expected:
        print(f"   expected: {expected}\n   got:      {results}")
    print()


def close_all(clients):
    for client in clients:
        client.client_socket.close()
    time.sleep(1)       # let the server notice that the connections were closed


def check_logins(title, source_ips, expected_last):
    """Logs in from every IP and keeps all the connections open. Only the last one should be refused."""
    print(f"--- {title}")
    clients, results = [], []
    for source_ip in source_ips:
        client = connect(source_ip)
        clients.append(client)
        results.append(client.login(USERNAME, PASSWORD))
    check(title, results, ["LOGIN_SUCCESS"] * (len(source_ips) - 1) + [expected_last])
    close_all(clients)


def check_total():
    title = "max 12 connections together"
    print(f"--- {title}")
    clients = [connect() for _ in range(12)]
    time.sleep(1)
    extra = connect()
    answer = extra.encryptor.receive_encrypted_message(extra.client_socket)
    check(title, answer, "SERVER_BUSY")
    close_all(clients + [extra])


if __name__ == "__main__":
    a, b, c, d = "127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"

    check_logins("max 2 connections of a client from the same IP", [a, a, a], "TOO_MANY_CONNECTIONS_FROM_IP")
    check_logins("max 3 IPs for a client", [a, b, c, d], "TOO_MANY_IPS")
    check_logins("max 5 connections for a client", [a, a, b, b, c, c], "TOO_MANY_CONNECTIONS")
    check_total()
    check_logins("the places are free again after disconnecting", [a, a, a], "TOO_MANY_CONNECTIONS_FROM_IP")