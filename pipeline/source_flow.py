"""Offline, deliberately narrow Python AST def-use evidence; never executes input."""

import argparse
import ast
import hashlib
import json
import os
import stat
import sys

MAX_BYTES = 128 * 1024
MAX_NODES = 4096
MAX_FINDINGS = 128
SOURCES = {
    "os.getenv": "environment",
    "os.environ.get": "environment",
    "socket.gethostname": "hostname",
    "getpass.getuser": "username",
}
SINKS = {
    "requests.post": "http_post",
    "urllib.request.urlopen": "http_open",
}
MODULES = {"os", "socket", "getpass", "requests", "urllib", "urllib.request"}


class Unsupported(ValueError):
    pass


def name(node, imports):
    if isinstance(node, ast.Name):
        return imports.get(node.id)
    if isinstance(node, ast.Attribute):
        base = name(node.value, imports)
        return base + "." + node.attr if base else None
    return None


def inspect_source(data):
    """Return only syntactic leads within a supported straight-line module."""
    if len(data) > MAX_BYTES:
        return {"schema_version": 1, "status": "limit", "leads": [], "runtime_behavior": "untested", "data_transfer": "unestablished"}
    result = {
        "schema_version": 1,
        "sha256": hashlib.sha256(data).hexdigest(),
        "runtime_behavior": "untested",
        "data_transfer": "unestablished",
        "status": "supported_subset",
        "leads": [],
    }
    try:
        source = data.decode("utf-8")
        if "\r" in source or "\x00" in source:
            raise Unsupported()
        tree = ast.parse(source)
    except (UnicodeError, SyntaxError, RecursionError, Unsupported):
        result["status"] = "unsupported_or_malformed"
        return result
    for count, _ in enumerate(ast.walk(tree), 1):
        if count > MAX_NODES:
            result["status"] = "limit"
            return result
    lines = data.split(b"\n")
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line) + 1)

    def span(node):
        start = starts[node.lineno - 1] + node.col_offset
        end = starts[node.end_lineno - 1] + node.end_col_offset
        return {"offset": start, "length": end - start}

    imports = {}
    values = {}
    leads = []

    def plain(node):
        return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes, int, bool, type(None)))

    def value(node):
        if plain(node):
            return None
        if isinstance(node, ast.Name) and node.id in values:
            return values[node.id]
        if isinstance(node, ast.Call):
            target = name(node.func, imports)
            if (target in SOURCES and not node.keywords
                    and all(plain(arg) for arg in node.args)
                    and len(node.args) <= 2):
                return {"category": SOURCES[target], "source": span(node)}
        raise Unsupported()

    def sink(node):
        if not isinstance(node, ast.Call):
            raise Unsupported()
        target = name(node.func, imports)
        if (target not in SINKS or len(node.args) != 1 or not plain(node.args[0])
                or len(node.keywords) != 1 or node.keywords[0].arg != "data"):
            raise Unsupported()
        payload = node.keywords[0].value
        origin = value(payload)
        if origin:
            if len(leads) >= MAX_FINDINGS:
                raise OverflowError()
            leads.append({
                **origin, "sink_category": SINKS[target],
                "sink": span(node), "argument": span(payload),
                "relationship": "syntactic_direct_definition_use",
            })

    try:
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    if alias.name not in MODULES:
                        raise Unsupported()
                    local = alias.asname or alias.name.split(".")[0]
                    imports[local] = alias.name if alias.asname else local
                    values.pop(local, None)
            elif (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)):
                local = stmt.targets[0].id
                found = value(stmt.value)
                imports.pop(local, None)
                values[local] = found
            elif isinstance(stmt, ast.Expr):
                if not plain(stmt.value):
                    sink(stmt.value)
            else:
                raise Unsupported()
    except (Unsupported, RecursionError):
        result["status"] = "unsupported_or_malformed"
        return result
    except OverflowError:
        result["status"] = "limit"
        return result
    result["leads"] = leads
    return result


def read_regular(path):
    """Open a bounded immutable operator-supplied regular file."""
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
        raise ValueError("unsupported input")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError("unsupported input")
        data = stream.read(MAX_BYTES + 1)
        after = os.fstat(stream.fileno())
        if len(data) != opened.st_size or len(data) > MAX_BYTES or (after.st_size, after.st_mtime_ns) != (opened.st_size, opened.st_mtime_ns):
            raise ValueError("unsupported input")
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file")
    args = parser.parse_args(argv)
    try:
        report = inspect_source(read_regular(args.file))
    except (OSError, ValueError):
        print("source input refused", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "supported_subset" else 1


if __name__ == "__main__":
    raise SystemExit(main())
