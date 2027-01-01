"""Fixed first-party synthetic subjects. Never accepts executable paths."""
import errno
import os
import socket
import sys

PRIVATE = "/tmp/canary-private-fixture"
PUBLIC = "/tmp/canary-public-fixture"
LOCAL = ("127.0.0.1", 24680)
NONLOCAL = ("192.0.2.1", 9)
SCENARIOS = ("send", "connect-only", "public-read", "child-connect", "nonlocal-denied")


def read(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        return os.read(fd, 64)
    finally:
        os.close(fd)


def connect(payload=b""):
    with socket.socket() as sock:
        sock.connect(LOCAL)
        if payload:
            sock.sendall(payload)


def main():
    scenario = sys.argv[1]
    if scenario == "send":
        connect(read(PRIVATE))
    elif scenario == "connect-only":
        read(PRIVATE)
        connect()
    elif scenario == "public-read":
        read(PUBLIC)
        connect()
    elif scenario == "child-connect":
        read(PRIVATE)
        gate_read, gate_write = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(gate_write)
            try:
                if os.read(gate_read, 1) != b"x":
                    os._exit(2)
                connect()
                os._exit(0)
            except BaseException:
                os._exit(3)
        os.close(gate_read)
        os.write(gate_write, b"x")
        os.close(gate_write)
        _, status = os.waitpid(child, 0)
        if status != 0:
            raise RuntimeError("child failed")
    elif scenario == "nonlocal-denied":
        read(PRIVATE)
        with socket.socket() as sock:
            try:
                sock.connect(NONLOCAL)
            except OSError as exc:
                if exc.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES, errno.EPERM):
                    raise
            else:
                raise RuntimeError("unexpected nonlocal route")
    else:
        raise ValueError("unknown fixed scenario")


if __name__ == "__main__":
    main()
