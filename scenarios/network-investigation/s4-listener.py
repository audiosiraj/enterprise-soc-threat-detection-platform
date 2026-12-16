"""Scenario 4 lab listener, run on soc-server only (Python 3.12 standard library).

Accepts TCP connections on the lab addresses and the planned ports, answers "ok" and logs one
line per connection (UTC time, client, local address and port). It never runs anything it
receives. Stops by itself after --minutes.

    sudo python3 s4-listener.py --addresses 10.10.10.10 203.0.113.10 --minutes 60
"""

import argparse
import datetime
import selectors
import socket
import time

PORTS = [443, 8080] + list(range(20001, 20021))
REPLY = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--addresses", nargs="+", default=["10.10.10.10"])
    parser.add_argument("--minutes", type=float, default=60)
    parser.add_argument("--log", default="/root/s4-listener.log")
    args = parser.parse_args()

    # selectors waits on many listening sockets at once without threads.
    selector = selectors.DefaultSelector()
    for address in args.addresses:
        for port in PORTS:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                server.bind((address, port))
            except OSError as error:  # e.g. 10.10.10.10:443 is the Wazuh dashboard
                print(f"skipped {address}:{port}: {error.strerror}")
                server.close()
                continue
            server.listen(16)
            server.setblocking(False)
            selector.register(server, selectors.EVENT_READ)

    deadline = time.monotonic() + args.minutes * 60
    # "with" closes the log file even if the loop stops with an error.
    with open(args.log, "a", encoding="utf-8") as log:
        while time.monotonic() < deadline:
            for key, _ in selector.select(timeout=1):
                client, peer = key.fileobj.accept()
                local = client.getsockname()
                client.settimeout(1)
                try:
                    client.recv(1024)  # the HTTP request, if any; never executed or stored
                    client.sendall(REPLY)
                except OSError:
                    pass
                finally:
                    client.close()
                now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
                log.write(f"{now} {peer[0]}:{peer[1]} -> {local[0]}:{local[1]}\n")
                log.flush()


if __name__ == "__main__":
    main()
