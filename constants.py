import os

CHUNK_SIZE = 4096
IP = "127.0.0.1"
PORT = 9921


BASE_DIR = os.path.dirname(os.path.abspath(__file__))


MAX_FAILED_LOGIN_ATTEMPTS = 5
CONNECTION_RATE_LIMIT = 10
CONNECTION_RATE_WINDOW = 10

# DDoS protection - limits on connections that are open at the same time
MAX_TOTAL_CONNECTIONS = 12              # all the clients together
MAX_CONNECTIONS_PER_CLIENT = 5          # one client, from all of its IPs
MAX_CONNECTIONS_PER_CLIENT_IP = 2       # one client, from the same IP
MAX_IPS_PER_CLIENT = 3                  # different IPs of one client

MYSQL_HOST = "localhost"
MYSQL_USER = "root"
MYSQL_PASSWORD = "YOUR_MYSQL_PASSWORD_HERE" 
MYSQL_DATABASE = "cyber_database"