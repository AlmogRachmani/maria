import threading
import time
from cyber_client import Client

NUM_OF_CLIENTS = 250    # X - how many clients run at the same time


def run_client():
    """Runs the client of the project (it chooses a random credentials file by itself)."""
    client = Client()
    client.start()


if __name__ == "__main__":
    start_time = time.time()
    threads = []

    for i in range(NUM_OF_CLIENTS):
        thread = threading.Thread(target=run_client)
        threads.append(thread)
        thread.start()

    # wait until all the clients finish
    for thread in threads:
        thread.join()

    print(f"\n{NUM_OF_CLIENTS} clients finished in {time.time() - start_time:.2f} seconds")
