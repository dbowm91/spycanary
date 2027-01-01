"""Private offline inventory of a deliberately narrow package profile."""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import stat
import struct
import time
import zlib

MAX_INPUT = 64 * 1024 * 1024
MAX_OUTPUT = 32 * 1024 * 1024
MAX_WORK = 128 * 1024 * 1024
MAX_ENTRIES = 4096
MAX_HEADER = 1024 * 1024
MAX_DEPTH = 4
MAX_NAME = 1024


class Rejected(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def number(raw, base):
    raw = raw.strip(b" \0")
    allowed = b"01234567" if base == 8 else b"0123456789"
    require(raw and all(c in allowed for c in raw), "invalid numeric field")
    return int(raw, base)


def safe_name(name):
    require(isinstance(name, str) and 0 < len(name) <= MAX_NAME, "name limit")
    require(not name.startswith("/") and "\\" not in name and
            all(ord(c) >= 32 and ord(c) != 127 for c in name), "unsafe name")
    require(all(p not in ("", ".", "..") for p in name.split("/")), "unsafe path")
    return name


def decoded_name(raw):
    try:
        return raw.decode("utf-8")
    except UnicodeError:
        raise Rejected("invalid name encoding") from None


def pairs(items):
    result = {}
    for k, v in items:
        require(k not in result, "duplicate JSON key")
        result[k] = v
    return result


def digest(data):
    return hashlib.sha256(data).hexdigest()


def entropy(data):
    if not data:
        return 0.0
    n = len(data)
    return round(-sum((v / n) * math.log2(v / n) for v in Counter(data).values()), 6)


class Inventory:
    def __init__(self):
        self.rows = []
        self.work = 0
        self.expanded = 0
        self.deadline = time.monotonic() + 10
        self.entries = 0
        self.coverage = []

    def tick(self, amount=0, entry=False):
        self.work += amount
        self.entries += int(entry)
        require(self.work <= MAX_WORK, "work limit")
        require(self.entries <= MAX_ENTRIES, "entry limit")
        require(time.monotonic() <= self.deadline, "inspection deadline")

    def record(self, parent, name, offset, data, physical=None):
        self.tick(entry=True)
        identity = len(self.rows)
        if physical is None:
            self.tick(len(data))
            row = {"sha256": digest(data), "entropy": entropy(data), "physical_id": identity}
        else:
            prior = self.rows[physical]
            row = {k: prior[k] for k in ("sha256", "entropy", "physical_id")}
        row.update(id=identity, parent_id=parent, name=name, offset=offset, size=len(data))
        self.rows.append(row)
        return identity

    def ar(self, data, parent, depth):
        require(data.startswith(b"!<arch>\n"), "invalid ar magic")
        pos = 8
        names = set()
        version = False
        payload = None
        while pos < len(data):
            self.tick(entry=True)
            require(pos + 60 <= len(data), "truncated ar header")
            h = data[pos:pos + 60]
            self.tick(60)
            require(h[58:60] == b"`\n", "invalid ar trailer")
            name = safe_name(decoded_name(h[:16].rstrip(b" ").removesuffix(b"/")))
            require(name not in names, "duplicate ar member")
            names.add(name)
            length = number(h[48:58], 10)
            start = pos + 60
            end = start + length
            require(end <= len(data), "truncated ar member")
            member = data[start:end]
            ident = self.record(parent, name, start, member)
            if len(names) == 1:
                require(name == "debian-binary" and member == b"2.0\n", "unsupported Debian version")
                version = True
            elif name in ("data.tar", "data.tar.gz"):
                require(payload is None, "multiple Debian data archives")
                payload = (name, member, ident)
            elif name.startswith("data.tar"):
                raise Rejected("unsupported Debian data compression")
            if length % 2:
                require(data[end:end + 1] == b"\n", "invalid ar padding")
            pos = end + length % 2
        require(version and payload is not None, "missing Debian data archive")
        name, member, ident = payload
        if name.endswith(".gz"):
            remaining = MAX_OUTPUT - self.expanded
            self.tick(len(member))
            try:
                decoder = zlib.decompressobj(31)
                expanded = decoder.decompress(member, remaining + 1)
            except zlib.error:
                raise Rejected("invalid gzip") from None
            require(len(expanded) <= remaining, "decompression limit")
            require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail,
                    "incomplete or trailing gzip")
            self.expanded += len(expanded)
            ident = self.record(ident, "decoded-data.tar", None, expanded)
            member = expanded
        self.tar(member, ident, depth + 1)

    def tar(self, data, parent, depth):
        require(depth <= MAX_DEPTH and len(data) % 512 == 0, "TAR alignment or depth")
        pos = 0
        names = set()
        while pos + 512 <= len(data):
            self.tick(512, entry=True)
            h = data[pos:pos + 512]
            if not any(h):
                require(len(data) - pos >= 1024 and not any(data[pos:]), "invalid TAR ending")
                self.coverage.append({"container": parent, "format": "ustar", "complete": True})
                return
            require(h[257:263] == b"ustar\0" and h[263:265] == b"00", "unsupported TAR header")
            require(number(h[148:156], 8) == sum(h[:148]) + 8 * 32 + sum(h[156:]), "TAR checksum")
            def field(raw):
                a, _, b = raw.partition(b"\0")
                require(not any(b), "TAR field padding")
                return decoded_name(a)
            name = field(h[:100])
            prefix = field(h[345:500])
            kind = h[156:157]
            if kind == b"5":
                name = name.removesuffix("/")
            name = (prefix + "/" if prefix else "") + name
            if kind == b"5" and name == ".":
                require(number(h[124:136], 8) == 0, "directory with data")
                pos += 512
                continue
            name = safe_name(name.removeprefix("./"))
            require(name not in names, "duplicate TAR member")
            names.add(name)
            size = number(h[124:136], 8)
            require(kind in (b"0", b"\0", b"5"), "unsupported TAR member type")
            require(kind != b"5" or size == 0, "directory with data")
            start = pos + 512
            end = start + size
            padded = start + ((size + 511) // 512) * 512
            require(padded <= len(data) and not any(data[end:padded]), "truncated or invalid TAR padding")
            if kind != b"5":
                payload = data[start:end]
                ident = self.record(parent, name, start, payload)
                if name.lower().endswith(".asar"):
                    self.asar(payload, ident, depth + 1)
            pos = padded
        raise Rejected("missing TAR terminator")

    def asar(self, data, parent, depth):
        require(depth <= MAX_DEPTH and len(data) >= 16, "ASAR depth or header")
        first, header_size, payload_size, text_size = struct.unpack_from("<IIII", data)
        start = 8 + header_size
        require(first == 4 and 8 <= header_size <= MAX_HEADER and start <= len(data),
                "invalid ASAR size pickle")
        require(payload_size == header_size - 4 and
                4 + ((text_size + 3) // 4) * 4 == payload_size and
                not any(data[16 + text_size:start]), "invalid ASAR header pickle")
        self.tick(header_size)
        try:
            tree = json.loads(data[16:16 + text_size], object_pairs_hook=pairs,
                              parse_constant=lambda _: (_ for _ in ()).throw(Rejected("JSON constant")))
        except (UnicodeError, ValueError, RecursionError):
            raise Rejected("invalid ASAR JSON") from None
        require(isinstance(tree, dict) and set(tree) == {"files"}, "invalid ASAR root")
        leaves = []
        def walk(files, prefix, level):
            require(isinstance(files, dict) and level <= 32, "ASAR tree limit")
            for name, item in files.items():
                self.tick(entry=True)
                safe_name(name)
                require("/" not in name, "ASAR non-component name")
                path = safe_name(prefix + name)
                require(isinstance(item, dict), "invalid ASAR entry")
                if "files" in item:
                    require(set(item) == {"files"}, "unsupported ASAR directory metadata")
                    walk(item["files"], path + "/", level + 1)
                    continue
                require(set(item) <= {"size", "offset", "executable", "integrity"} and
                        "size" in item and "offset" in item, "unsupported ASAR entry type")
                length, raw_offset = item["size"], item["offset"]
                require(type(length) is int and 0 <= length <= len(data) and
                        isinstance(raw_offset, str) and 0 < len(raw_offset) <= 16 and
                        raw_offset.isascii() and raw_offset.isdecimal(), "invalid ASAR span")
                offset = start + int(raw_offset)
                require(offset <= len(data) and length <= len(data) - offset, "ASAR out of bounds")
                # Integrity metadata is not used as evidence of content authenticity.
                leaves.append((offset, length, path, item))
        walk(tree["files"], "", 0)
        physical = {}
        last_end = start
        for offset, length, path, item in sorted(leaves, key=lambda x: (x[0], x[1], not x[2].lower().endswith(".asar"), x[2])):
            span = (offset, length)
            if span in physical:
                ident, metadata = physical[span]
                require(item == metadata, "conflicting ASAR alias metadata")
                self.record(parent, path, offset, memoryview(data)[offset:offset + length], ident)
                continue
            require(length == 0 or offset >= last_end, "overlapping ASAR spans")
            if length:
                last_end = offset + length
            payload = data[offset:offset + length]
            ident = self.record(parent, path, offset, payload)
            physical[span] = (ident, item)
            if path.lower().endswith(".asar"):
                self.asar(payload, ident, depth + 1)
        self.coverage.append({"container": parent, "format": "asar", "complete": True,
                              "logical_files": len(leaves), "physical_spans": len(physical),
                              "integrity_metadata_verified": False})

    def inspect(self, data, kind):
        require(len(data) <= MAX_INPUT, "input limit")
        root = self.record(None, "input", 0, data)
        if kind == "deb":
            self.ar(data, root, 0)
            self.coverage.append({"container": root, "format": "deb", "complete": True,
                                  "control_members_parsed": False})
        elif kind == "asar":
            self.asar(data, root, 0)
        else:
            self.tar(data, root, 0)
        return {"schema": 1, "components": self.rows, "coverage": self.coverage,
                "work_bytes": self.work, "expanded_bytes": self.expanded,
                "entry_operations": self.entries}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("deb", "tar", "asar"))
    parser.add_argument("input", type=Path)
    args = parser.parse_args()
    try:
        require(not args.input.is_symlink(), "symlink input")
        info = args.input.stat()
        require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_INPUT, "input not bounded regular file")
        with args.input.open("rb") as stream:
            data = stream.read(MAX_INPUT + 1)
        require(len(data) == info.st_size, "input size changed")
        print(json.dumps(Inventory().inspect(data, args.kind), sort_keys=True))
    except (Rejected, OSError) as error:
        parser.exit(1, f"inventory refused: {error}\n")


if __name__ == "__main__":
    main()
