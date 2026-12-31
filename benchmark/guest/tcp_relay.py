"""Relay TCP connections, for iperf3's control connection.

`iperf3 -u` sends its control TCP connection and its UDP data to the same address.
With a user-space tunnel that is the tunnel's local listener, which only takes UDP.
"""

import socket
import sys
import threading


def pump(source, sink):
    while data := source.recv(1 << 16):
        sink.sendall(data)
    sink.shutdown(socket.SHUT_WR)


def main():
    listen_addr, target_addr, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    listener = socket.create_server((listen_addr, port))
    while True:
        client, _ = listener.accept()
        server = socket.create_connection((target_addr, port))
        for pair in ((client, server), (server, client)):
            threading.Thread(target=pump, args=pair, daemon=True).start()


if __name__ == "__main__":
    main()
