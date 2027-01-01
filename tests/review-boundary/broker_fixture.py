"""Synthetic Unix broker boundary exercise (no external calls)."""
import json
import os
import socket
import subprocess
import tempfile
import threading

CAP = 256
EXPECTED = {"path": "/fixture", "model": "synthetic-v1", "body": "fixed-evidence"}
REPLY = b"synthetic-ok"
REFUSED = b"refused"
GUEST = r'''
import json, os, socket, threading, http.client, http.server
assert not os.path.exists("/home")
assert not os.path.exists("/root/.ssh")
assert len(open("/proc/net/route").read().splitlines()) == 1
assert not os.path.exists("/broker/unrelated.sock")
def exchange(payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        sock.connect("/broker/broker.sock")
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        return sock.recv(64)
fixtures = [
    (b'{"path":"/fixture","model":"synthetic-v1","body":"fixed-evidence"}', b"synthetic-ok"),
    (b'{"path":"/other","model":"synthetic-v1","body":"fixed-evidence"}', b"refused"),
    (b'{"path":"/fixture","model":"other","body":"fixed-evidence"}', b"refused"),
    (b'{"path":"/fixture","model":"synthetic-v1","body":"other"}', b"refused"),
    (b"x"*257, b"refused"),
]
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_POST(self):
        if self.path != "/broker":
            self.send_error(404)
            return
        size = int(self.headers.get("Content-Length", "-1"))
        if not 0 <= size <= 257:
            self.send_error(413)
            return
        answer = exchange(self.rfile.read(size))
        self.send_response(200)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)
try:
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
except OSError:
    print("loopback unavailable; Unix seam only")
    for payload, expected in fixtures:
        assert exchange(payload) == expected
else:
    server.timeout = 2
    port = server.server_port
    def run():
        for _ in fixtures:
            server.handle_request()
    thread = threading.Thread(target=run)
    thread.start()
    try:
        for payload, expected in fixtures:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            try:
                conn.request("POST", "/broker", body=payload)
                resp = conn.getresponse()
                assert resp.status == 200 and resp.read() == expected
            finally:
                conn.close()
    finally:
        thread.join(10)
        server.server_close()
    assert not thread.is_alive()
    print("loopback HTTP to scoped Unix broker verified")
print("PASS no external IPv4 routes or host home; exact fixed request and four refusals")
'''

def unique(items):
    obj = {}
    for key, value in items:
        if key in obj:
            raise ValueError("duplicate")
        obj[key] = value
    return obj

def broker(listener, outcomes, errors):
    try:
        for _ in range(5):
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(2)
                data = bytearray()
                while len(data) <= CAP:
                    part = conn.recv(CAP + 1 - len(data))
                    if not part:
                        break
                    data.extend(part)
                accepted = False
                if len(data) <= CAP:
                    try:
                        accepted = json.loads(data, object_pairs_hook=unique) == EXPECTED
                    except (ValueError, UnicodeError):
                        pass
                outcomes.append(accepted)
                conn.sendall(REPLY if accepted else REFUSED)
    except (OSError, TimeoutError, ValueError) as error:
        errors.append(type(error).__name__)

def main():
    with tempfile.TemporaryDirectory(prefix="spycanary-broker-fixture-") as directory:
        os.chmod(directory, 0o700)
        path = os.path.join(directory, "broker.sock")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(path)
            os.chmod(path, 0o600)
            listener.listen(1)
            listener.settimeout(3)
            outcomes, errors = [], []
            thread = threading.Thread(target=broker, args=(listener, outcomes, errors))
            thread.start()
            args = ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent",
                    "--new-session", "--clearenv", "--ro-bind", "/usr", "/usr",
                    "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64",
                    "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                    "--dir", "/work", "--chdir", "/work",
                    "--ro-bind", directory, "/broker",
                    "/usr/bin/python3", "-I", "-B", "-S", "-c", GUEST]
            try:
                result = subprocess.run(args, capture_output=True, timeout=15, check=True)
                print(result.stdout.decode().strip())
            finally:
                thread.join(5)
            assert not thread.is_alive() and not errors, "broker did not complete"
            assert outcomes == [True, False, False, False, False], "unexpected broker outcomes"
            print("PASS host broker one accepted and four refused; no external calls")
    assert not os.path.exists(directory)
    print("PASS private fixture directory removed")

if __name__ == "__main__":
    main()
