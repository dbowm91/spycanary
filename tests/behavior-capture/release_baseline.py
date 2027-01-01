"""Self-authored startup fixture, baseline release."""
import os
import socket
import sys


if __name__ == "__main__":
    if sys.argv[1:] != ["startup"]:
        raise SystemExit(2)
    fd = os.open("/tmp/canary-public-fixture", os.O_RDONLY)
    try:
        os.read(fd, 64)
    finally:
        os.close(fd)
    with socket.socket() as sock:
        sock.connect(("127.0.0.1", 24680))
