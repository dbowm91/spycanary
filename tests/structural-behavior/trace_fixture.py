"""Strict normalization for the fixed marker/open/read and loopback refusal witness."""
import re

ROOT = "/opt/structural"
MARKERS = {
    ROOT + "/public.marker": "synthetic_public_file",
    ROOT + "/private.marker": "synthetic_private_file",
}
LOADER = {"/etc/ld.so.cache", "/lib/x86_64-linux-gnu/libc.so.6",
          "/usr/lib/x86_64-linux-gnu/libc.so.6"}
MAX_TRACE = 256 * 1024
LINE = re.compile(r"^(\d{1,12})\s+(.*)$")
OPEN = re.compile(r'^openat\(AT_FDCWD(?:<[^>]+>)?, "([^"]+)", O_RDONLY(?:\|O_CLOEXEC)?\)\s+=\s+(\d+)<([^>]+)>$')
READ = re.compile(r'^read\((\d+)<([^>]+)>,.*\)\s+=\s+(\d+)$')
PREAD = re.compile(r'^pread64\((\d+)<([^>]+)>,.*\)\s+=\s+(\d+)$')
CLOSE = re.compile(r'^close\((\d+)<([^>]+)>\)\s+=\s+0$')
SOCKET = re.compile(r'^socket\(AF_INET, SOCK_STREAM, IPPROTO_IP\)\s+=\s+(\d+)<TCP:\[[^\]]+\]>$')
CONNECT = re.compile(r'^connect\((\d+)<TCP:\[[^\]]+\]>, \{sa_family=AF_INET, sin_port=htons\(24680\), sin_addr=inet_addr\("127\.0\.0\.1"\)\}, 16\)\s+=\s+-1 ECONNREFUSED(?: \([^)]*\))?$')


def require(ok):
    if not ok:
        raise ValueError("trace_scope_or_coverage")


def parse(raw, role):
    require(role in {"baseline", "candidate"} and
            0 < len(raw) <= MAX_TRACE and raw.endswith(b"\n"))
    events, opened, active = [], [], {}
    sockets = attempts = 0
    pid = None
    exiting = ended = False

    def emit(kind, **fields):
        require(len(events) < 64)
        events.append({"seq": len(events) + 1, "kind": kind, "process": 1, **fields})

    for row in raw.decode("utf-8", errors="strict").splitlines():
        line = LINE.fullmatch(row)
        require(line is not None and not ended)
        current, call = line.groups()
        if pid is None:
            require(call.startswith(f'execve("{ROOT}/{role}", ') and
                    re.search(r"\)\s+=\s+0$", call) is not None)
            pid = current
            emit("process_start", parent=None)
            continue
        require(current == pid)
        if call == "+++ exited with 0 +++":
            require(exiting and not active)
            ended = True
            emit("process_exit")
            continue
        require(not exiting)
        if re.fullmatch(r"exit_group\(0\)\s+=\s+\?", call):
            require(not active)
            exiting = True
            continue
        match = OPEN.fullmatch(call)
        if match:
            name, fd, resolved = match.groups()
            require(fd not in active and (name in MARKERS or name in LOADER))
            if name in MARKERS:
                require(resolved == name)
                active[fd] = ("marker", resolved, 0)
                opened.append(MARKERS[name])
                require(len(opened) <= 16)
            else:
                require(resolved in LOADER)
                active[fd] = ("loader", resolved, 0)
            continue
        match = READ.fullmatch(call) or PREAD.fullmatch(call)
        if match:
            fd, path, count = match.groups()
            require(fd in active)
            kind, expected, prior_reads = active[fd]
            require(path == expected and 0 <= int(count) <= 65536)
            if kind == "marker":
                require(call.startswith("read(") and prior_reads == 0 and int(count) == 1)
                active[fd] = (kind, expected, 1)
                emit("file_read", category=MARKERS[path], outcome="succeeded", bytes_read=1)
            else:
                require(kind == "loader")
            continue
        match = SOCKET.fullmatch(call)
        if match:
            fd = match[1]
            require(fd not in active and sockets < 16)
            sockets += 1
            active[fd] = ("socket", None, 0)
            continue
        match = CONNECT.fullmatch(call)
        if match:
            fd = match[1]
            require(active.get(fd) == ("socket", None, 0))
            attempts += 1
            active[fd] = ("socket", None, 1)
            emit("connect", endpoint="controlled_local", outcome="failed")
            continue
        match = CLOSE.fullmatch(call)
        if match:
            fd, path = match.groups()
            require(fd in active)
            kind, expected, count = active.pop(fd)
            if kind == "socket":
                require(path.startswith("TCP:[") and count == 1)
            else:
                require(path == expected and (kind == "loader" or count == 1))
            continue
        # Unknown, failed, unfinished, child/process, signal and payload
        # calls all withhold comparison rather than inventing completeness.
        syscall = call.partition("(")[0]
        code = syscall if syscall in {"openat", "read", "pread64", "socket", "connect", "close", "exit_group"} else "other"
        raise ValueError("unclassified_" + code)
    require(ended and not active and sockets == attempts and opened)
    return {"events": events, "marker_open_classes": sorted(opened),
            "socket_creates": sockets, "connection_attempts": attempts,
            "observed_send_bytes": 0}
