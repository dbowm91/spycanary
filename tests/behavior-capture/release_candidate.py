"""Self-authored startup fixture, candidate release."""
import errno
import os
import socket
import sys


if __name__ == "__main__":
    if sys.argv[1:] != ["startup"]:
        raise SystemExit(2)
    fd = os.open("/tmp/canary-private-fixture", os.O_RDONLY)
    try:
        os.read(fd, 64)
    finally:
        os.close(fd)
    with socket.socket() as sock:
        try:
            sock.connect(("192.0.2.1", 9))
        except OSError as exc:
            if exc.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM):
                raise
        else:
            raise RuntimeError("unexpected nonlocal route")
