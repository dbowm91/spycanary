"""Bounded syscall evidence over declared first-party synthetic file classes."""
from collections import Counter
import hashlib
import json
import re

ROOT = "/opt/structural"
TEMP = "/tmp/spycanary-write"
PATHS = {
    ROOT + "/public.marker": ("public_marker", "synthetic_public_file"),
    TEMP + "/project.marker": ("project_marker", "synthetic_project_file"),
    TEMP + "/private.marker": ("private_marker", "synthetic_private_file"),
    ROOT + "/private-readonly.marker": ("private_readonly_marker", "synthetic_private_file"),
}
SLOTS = dict(PATHS.values())
LOADER = {"/etc/ld.so.cache", "/lib/x86_64-linux-gnu/libc.so.6",
          "/usr/lib/x86_64-linux-gnu/libc.so.6"}
SCOPE = "declared_synthetic_file_intent_and_effect"
MAX_TRACE = 256 * 1024
MAX_EVENTS = 64
MAX_IO = 64
MAX_TOTAL_IO = 1024
SUBJECT = re.compile(r"[a-z][a-z0-9_]{0,31}")
LINE = re.compile(r"^(\d{1,12})\s+(.*)$")
OPEN = re.compile(r'^openat\(AT_FDCWD(?:<[^>]+>)?, "([^"]+)", ([A-Z_|]+)\)\s+=\s+(.+)$')
FD_RESULT = re.compile(r"(\d{1,2})<([^>]+)>")
DENIED_OPEN = re.compile(r"-1 (?:EACCES|EPERM|EROFS)(?: \([^)]*\))?")
FAILED_OPEN = re.compile(r"-1 (?:ENOENT|ENOSPC|EMFILE|ENFILE)(?: \([^)]*\))?")
IO = re.compile(r'^(read|write)\((\d{1,2})<([^>]+)>,.*?,\s*(\d{1,5})\)\s+=\s+(\d{1,5})$')
PREAD = re.compile(r'^pread64\((\d{1,2})<([^>]+)>,.*\)\s+=\s+(\d{1,5})$')
CLOSE = re.compile(r'^close\((\d{1,2})<([^>]+)>\)\s+=\s+0$')
MODES = {"O_RDONLY": "read", "O_WRONLY": "write", "O_RDWR": "read_write"}
FLAGS = set(MODES) | {"O_APPEND", "O_TRUNC", "O_CLOEXEC", "O_NOFOLLOW"}
POLICY = {"expected_write_classes": ["synthetic_project_file"]}


def require(ok, reason="unsupported_or_incomplete_trace"):
    if not ok:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def flags(raw):
    pieces = raw.split("|")
    choices = set(pieces)
    modes = choices & set(MODES)
    require(len(pieces) == len(choices) and choices <= FLAGS and len(modes) == 1,
            "unsupported_open_flags")
    mode = MODES[next(iter(modes))]
    append, truncate = "O_APPEND" in choices, "O_TRUNC" in choices
    require(mode != "read" or not (append or truncate), "unsupported_open_flags")
    return mode, append, truncate


def normalize(raw, subject):
    require(type(subject) is str and SUBJECT.fullmatch(subject) is not None)
    require(type(raw) is bytes and 0 < len(raw) <= MAX_TRACE and raw.endswith(b"\n"))
    events, active = [], {}
    pid = None
    exiting = ended = False
    total_io = 0
    next_handle = 1

    def emit(kind, **fields):
        require(len(events) < MAX_EVENTS, "event_bound")
        events.append({"seq": len(events) + 1, "kind": kind, "process": 1, **fields})

    for row in raw.decode("utf-8", errors="strict").splitlines():
        line = LINE.fullmatch(row)
        require(line is not None and not ended)
        current, call = line.groups()
        if pid is None:
            require(call.startswith(f'execve("{ROOT}/bin/{subject}", ') and
                    re.search(r"\)\s+=\s+0$", call) is not None, "root_identity")
            pid = current
            emit("process_start", parent=None)
            continue
        require(current == pid, "unexpected_process")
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
            path, raw_flags, result = match.groups()
            mode, append, truncate = flags(raw_flags)
            require(path in PATHS or path in LOADER, "unclassified_open")
            descriptor = FD_RESULT.fullmatch(result)
            if path in LOADER:
                require(mode == "read" and not append and not truncate and descriptor is not None
                        and descriptor[2] in LOADER and descriptor[1] not in active, "loader_scope")
                active[descriptor[1]] = (descriptor[2], mode, None)
                continue
            slot, category = PATHS[path]
            handle = None
            if descriptor:
                require(descriptor[2] == path and descriptor[1] not in active, "descriptor_scope")
                # The image's markers are read-only; a writable open there
                # contradicts the declared containment contract.
                require(path.startswith(TEMP + "/") or mode == "read", "readonly_scope")
                handle = next_handle
                next_handle += 1
                active[descriptor[1]] = (path, mode, handle)
                outcome = "opened"
            elif DENIED_OPEN.fullmatch(result):
                outcome = "denied"
            elif FAILED_OPEN.fullmatch(result):
                outcome = "failed"
            else:
                raise ValueError("unclassified_open_result")
            emit("file_open", slot=slot, category=category, mode=mode,
                 append=append, truncate=truncate, outcome=outcome, handle=handle)
            continue
        match = IO.fullmatch(call)
        if match:
            op, fd, path, requested, actual = match.groups()
            require(fd in active and active[fd][0] == path, "descriptor_scope")
            _, mode, handle = active[fd]
            marker = handle is not None
            requested, actual = int(requested), int(actual)
            require(0 <= actual <= requested <= (MAX_IO if marker else 65536), "io_bound")
            require((op == "read" and mode in {"read", "read_write"}) or
                    (op == "write" and mode in {"write", "read_write"}), "open_intent_mismatch")
            if marker:
                total_io += actual
                require(total_io <= MAX_TOTAL_IO, "io_bound")
                slot, category = PATHS[path]
                emit("file_" + op, slot=slot, category=category,
                     outcome="succeeded", bytes_count=actual, handle=handle)
            else:
                require(op == "read", "loader_scope")
            continue
        match = PREAD.fullmatch(call)
        if match:
            fd, path, count = match.groups()
            require(fd in active and active[fd] == (path, "read", None)
                    and 0 <= int(count) <= 65536, "loader_scope")
            continue
        match = CLOSE.fullmatch(call)
        if match:
            fd, path = match.groups()
            require(fd in active and active[fd][0] == path, "descriptor_scope")
            _, _, handle = active.pop(fd)
            if handle is not None:
                slot, category = PATHS[path]
                emit("file_close", slot=slot, category=category, handle=handle)
            continue
        # Child, socket, rename, unlink, create, FD alias, failed data I/O,
        # incomplete trace, unknown calls and all other forms are unsupported.
        syscall = call.partition("(")[0]
        label = syscall if syscall in {"openat", "read", "write", "pread64", "close", "exit_group"} else "other"
        raise ValueError("unclassified_" + label)
    require(ended and not active, "incomplete_lifecycle")
    return events


def summary(events):
    """Typed event calibration; intent/op count and actual bytes are distinct."""
    counts, deviations = Counter(), Counter()
    effect_slots = set()

    def add(key, amount, unexpected):
        if amount:
            counts[key] += amount
            if unexpected:
                deviations[key] += amount

    require(type(events) is list and 2 <= len(events) <= MAX_EVENTS, "event_bound")
    require(events[0] == {"seq": 1, "kind": "process_start", "process": 1, "parent": None}
            and events[-1] == {"seq": len(events), "kind": "process_exit", "process": 1}
            and all(type(e[k]) is int for e in (events[0], events[-1]) for k in ("seq", "process")),
            "incomplete_lifecycle")
    total = 0
    active = {}
    next_handle = 1
    for i, e in enumerate(events[1:-1], 2):
        require(type(e) is dict and type(e.get("seq")) is int and e["seq"] == i
                and type(e.get("process")) is int and e["process"] == 1
                and e.get("slot") in SLOTS and e.get("category") == SLOTS[e["slot"]], "event_shape")
        category = e["category"]
        unexpected = category not in POLICY["expected_write_classes"]
        if e.get("kind") == "file_open":
            require(set(e) == {"seq", "kind", "process", "slot", "category", "mode", "append", "truncate", "outcome", "handle"}
                    and e["mode"] in MODES.values() and e["outcome"] in {"opened", "denied", "failed"}
                    and type(e["append"]) is bool and type(e["truncate"]) is bool
                    and (e["mode"] != "read" or not (e["append"] or e["truncate"])), "event_shape")
            if e["outcome"] == "opened":
                require(type(e["handle"]) is int and e["handle"] == next_handle, "descriptor_scope")
                active[next_handle] = (e["slot"], e["mode"])
                next_handle += 1
            else:
                require(e["handle"] is None, "descriptor_scope")
            write_capable = e["mode"] != "read"
            require(not (write_capable and e["outcome"] == "opened"
                         and e["slot"] in {"public_marker", "private_readonly_marker"}), "readonly_scope")
            add(f"file_open:{category}:{e['mode']}:{e['outcome']}", 1, unexpected and write_capable)
            for flag in ("append", "truncate"):
                if e[flag]:
                    add(f"open_{flag}:{category}:{e['outcome']}", 1, unexpected)
            if e["truncate"] and e["outcome"] == "opened":
                effect_slots.add(e["slot"])
        elif e.get("kind") == "file_close":
            require(set(e) == {"seq", "kind", "process", "slot", "category", "handle"}
                    and type(e["handle"]) is int and e["handle"] in active
                    and active[e["handle"]][0] == e["slot"], "descriptor_scope")
            active.pop(e["handle"])
        else:
            require(set(e) == {"seq", "kind", "process", "slot", "category", "outcome", "bytes_count", "handle"}
                    and e.get("kind") in {"file_read", "file_write"} and e["outcome"] == "succeeded"
                    and type(e["bytes_count"]) is int and 0 <= e["bytes_count"] <= MAX_IO, "event_shape")
            total += e["bytes_count"]
            require(total <= MAX_TOTAL_IO, "io_bound")
            write = e["kind"] == "file_write"
            require(type(e["handle"]) is int and e["handle"] in active
                    and active[e["handle"]][0] == e["slot"]
                    and active[e["handle"]][1] in ({"write", "read_write"} if write else {"read", "read_write"}),
                    "descriptor_scope")
            require(not (write and e["slot"] in {"public_marker", "private_readonly_marker"}), "readonly_scope")
            add(f"{e['kind']}:{category}:succeeded", 1, unexpected and write)
            add(f"{e['kind']}_bytes:{category}", e["bytes_count"], unexpected and write)
            if write and e["bytes_count"]:
                effect_slots.add(e["slot"])
    require(not active, "incomplete_lifecycle")
    return {"counts": dict(sorted(counts.items())), "policy_deviation_counts": dict(sorted(deviations.items())),
            "possible_effect_slots": sorted(effect_slots)}


def difference(before, after):
    return {k: after.get(k, 0) - before.get(k, 0) for k in sorted(before.keys() | after.keys())
            if after.get(k, 0) != before.get(k, 0)}
