"""Private bounded streaming inventory for large Debian/TAR/ASAR inputs."""
import argparse
from collections import Counter
from dataclasses import dataclass, fields
import hashlib
import json
import lzma
import math
import os
from pathlib import Path
import stat
import struct
import tempfile
import time

from package_inventory import Rejected, decoded_name, number, pairs, require, safe_name

MIB = 1024 * 1024
CHUNK = 256 * 1024


@dataclass(frozen=True)
class Limits:
    input_bytes: int = 256 * MIB
    expanded_bytes: int = 512 * MIB
    work_bytes: int = 2 * 1024 * MIB
    disk_bytes: int = 512 * MIB
    decoder_memory: int = 128 * MIB
    entries: int = 8192
    header_bytes: int = MIB
    depth: int = 4
    seconds: int = 180


class Span:
    """A bounded range of one already-owned, seekable file."""

    def __init__(self, owner, file, offset, size):
        self.owner = owner
        self.file = file
        self.offset = offset
        self.size = size

    def sub(self, offset, size):
        require(0 <= offset <= self.size and 0 <= size <= self.size - offset,
                "span out of bounds")
        return Span(self.owner, self.file, self.offset + offset, size)

    def read(self, offset, size):
        require(size <= max(CHUNK, self.owner.limits.header_bytes), "read size limit")
        part = self.sub(offset, size)
        self.owner.tick(size)
        self.file.seek(part.offset)
        data = self.file.read(size)
        require(len(data) == size, "truncated span")
        self.owner.tick()
        return data

    def chunks(self):
        for offset in range(0, self.size, CHUNK):
            yield self.read(offset, min(CHUNK, self.size - offset))

    def zeros(self):
        return all(not any(chunk) for chunk in self.chunks())


class StreamInventory:
    def __init__(self, limits=Limits()):
        for field in fields(Limits):
            value = getattr(limits, field.name)
            require(type(value) is int and 0 < value <= getattr(Limits(), field.name),
                    "invalid profile bound")
        self.limits = limits
        self.rows = []
        self.coverage = []
        self.work = 0
        self.expanded = 0
        self.spool_bytes = 0
        self.entries = 0
        self.deadline = time.monotonic() + limits.seconds

    def tick(self, amount=0, entry=False):
        self.work += amount
        self.entries += int(entry)
        require(self.work <= self.limits.work_bytes, "work limit")
        require(self.entries <= self.limits.entries, "entry limit")
        require(time.monotonic() <= self.deadline, "inspection deadline")

    def record(self, parent, name, offset, span, physical=None):
        self.tick(entry=True)
        identity = len(self.rows)
        if physical is None:
            hasher = hashlib.sha256()
            counts = Counter()
            for chunk in span.chunks():
                hasher.update(chunk)
                counts.update(chunk)
                self.tick()
            entropy = (-sum((n / span.size) * math.log2(n / span.size)
                            for n in counts.values()) if span.size else 0.0)
            row = {"sha256": hasher.hexdigest(), "entropy": round(entropy, 6),
                   "physical_id": identity}
        else:
            prior = self.rows[physical]
            row = {k: prior[k] for k in ("sha256", "entropy", "physical_id")}
        row.update(id=identity, parent_id=parent, name=name, offset=offset, size=span.size)
        self.rows.append(row)
        return identity

    def ar(self, span, parent, depth):
        require(span.read(0, 8) == b"!<arch>\n", "invalid ar magic")
        pos = 8
        names = set()
        payload = None
        while pos < span.size:
            self.tick(entry=True)
            h = span.read(pos, 60)
            require(h[58:60] == b"`\n", "invalid ar trailer")
            name = safe_name(decoded_name(h[:16].rstrip(b" ").removesuffix(b"/")))
            require(name not in names and "/" not in name, "duplicate or invalid ar member")
            names.add(name)
            length = number(h[48:58], 10)
            start = pos + 60
            end = start + length
            member = span.sub(start, length)
            if len(names) == 1:
                require(name == "debian-binary" and length == 4 and
                        member.read(0, 4) == b"2.0\n", "unsupported Debian version")
            elif name.startswith("data.tar"):
                require(name in ("data.tar", "data.tar.xz"), "unsupported Debian data compression")
                require(payload is None, "multiple Debian data archives")
            ident = self.record(parent, name, start, member)
            if name in ("data.tar", "data.tar.xz"):
                payload = (name, member, ident)
            if length % 2:
                require(span.read(end, 1) == b"\n", "invalid ar padding")
            pos = end + length % 2
        require(payload is not None, "missing Debian data archive")
        name, member, ident = payload
        if name.endswith(".xz"):
            with tempfile.TemporaryFile(mode="w+b") as spool:
                size = self.decode_xz(member, spool)
                decoded = Span(self, spool, 0, size)
                decoded_id = self.record(ident, "decoded-data.tar", None, decoded)
                self.tar(decoded, decoded_id, depth + 1)
        else:
            self.tar(member, ident, depth + 1)
        self.coverage.append({"container": parent, "format": "deb", "complete": True,
                              "control_members_parsed": False})

    def decode_xz(self, source, spool):
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ,
                                       memlimit=self.limits.decoder_memory)
        position = 0
        while not decoder.eof:
            self.tick()
            if decoder.needs_input:
                require(position < source.size, "incomplete xz stream")
                chunk = source.read(position, min(CHUNK, source.size - position))
                position += len(chunk)
            else:
                chunk = b""
            remaining = min(self.limits.expanded_bytes - self.expanded,
                            self.limits.disk_bytes - self.spool_bytes)
            try:
                out = decoder.decompress(chunk, max_length=min(CHUNK, remaining + 1))
            except lzma.LZMAError:
                raise Rejected("invalid xz or decoder memory limit") from None
            require(len(out) <= self.limits.expanded_bytes - self.expanded,
                    "decompression limit")
            require(len(out) <= self.limits.disk_bytes - self.spool_bytes, "spool disk limit")
            self.tick(len(out))
            require(spool.write(out) == len(out), "short spool write")
            self.expanded += len(out)
            self.spool_bytes += len(out)
            require(chunk or out or decoder.needs_input or decoder.eof, "stalled xz decoder")
        require(position == source.size and not decoder.unused_data, "trailing xz bytes")
        spool.flush()
        return self.expanded

    def tar(self, span, parent, depth):
        require(depth <= self.limits.depth and span.size % 512 == 0, "TAR alignment or depth")
        pos = 0
        names = set()
        while pos + 512 <= span.size:
            self.tick(entry=True)
            h = span.read(pos, 512)
            if not any(h):
                require(span.size - pos >= 1024 and span.sub(pos, span.size - pos).zeros(),
                        "invalid TAR ending")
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
            member = span.sub(start, size)
            require(span.sub(end, padded - end).zeros(), "invalid TAR padding")
            if kind != b"5":
                ident = self.record(parent, name, start, member)
                if name.lower().endswith(".asar"):
                    self.asar(member, ident, depth + 1)
            pos = padded
        raise Rejected("missing TAR terminator")

    def asar(self, span, parent, depth):
        require(depth <= self.limits.depth and span.size >= 16, "ASAR depth or header")
        first, header_size, payload_size, text_size = struct.unpack("<IIII", span.read(0, 16))
        start = 8 + header_size
        require(first == 4 and 8 <= header_size <= self.limits.header_bytes and start <= span.size,
                "invalid ASAR size pickle")
        require(payload_size == header_size - 4 and
                4 + ((text_size + 3) // 4) * 4 == payload_size and
                span.sub(16 + text_size, start - 16 - text_size).zeros(),
                "invalid ASAR header pickle")
        try:
            tree = json.loads(span.read(16, text_size), object_pairs_hook=pairs,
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
                require(type(length) is int and 0 <= length <= span.size and
                        isinstance(raw_offset, str) and 0 < len(raw_offset) <= 16 and
                        raw_offset.isascii() and raw_offset.isdecimal(), "invalid ASAR span")
                offset = start + int(raw_offset)
                span.sub(offset, length)
                try:
                    metadata = json.dumps(item, sort_keys=True, separators=(",", ":"), allow_nan=False)
                except (ValueError, RecursionError):
                    raise Rejected("invalid ASAR metadata") from None
                self.tick(len(metadata))
                leaves.append((offset, length, path, metadata))
        walk(tree["files"], "", 0)
        physical = {}
        last_end = start
        for offset, length, path, item in sorted(
                leaves, key=lambda x: (x[0], x[1], not x[2].lower().endswith(".asar"), x[2])):
            member = span.sub(offset, length)
            key = (offset, length)
            if key in physical:
                ident, metadata = physical[key]
                require(item == metadata, "conflicting ASAR alias metadata")
                self.record(parent, path, offset, member, ident)
                continue
            require(length == 0 or offset >= last_end, "overlapping ASAR spans")
            if length:
                last_end = offset + length
            ident = self.record(parent, path, offset, member)
            physical[key] = (ident, item)
            if path.lower().endswith(".asar"):
                self.asar(member, ident, depth + 1)
        self.coverage.append({"container": parent, "format": "asar", "complete": True,
                              "logical_files": len(leaves), "physical_spans": len(physical),
                              "integrity_metadata_verified": False})

    def inspect(self, file, size, kind):
        require(not self.rows, "single-use inventory")
        require(type(size) is int and 0 <= size <= self.limits.input_bytes, "input limit")
        span = Span(self, file, 0, size)
        root = self.record(None, "input", 0, span)
        if kind == "deb":
            self.ar(span, root, 0)
        elif kind == "tar":
            self.tar(span, root, 0)
        elif kind == "asar":
            self.asar(span, root, 0)
        else:
            raise Rejected("unknown container kind")
        self.tick()
        return {"schema": 1, "profile": "stream-xz-v1", "components": self.rows,
                "coverage": self.coverage, "work_bytes": self.work,
                "expanded_bytes": self.expanded, "spool_bytes": self.spool_bytes,
                "entry_operations": self.entries}


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def inspect_path(path, kind, inventory=None):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), "input not regular file")
    require(before.st_size <= Limits().input_bytes, "input limit")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                 getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as file:
        opened = os.fstat(file.fileno())
        require(fingerprint(opened) == fingerprint(before), "input changed at open")
        result = (inventory if inventory is not None else StreamInventory()).inspect(file, opened.st_size, kind)
        require(fingerprint(os.fstat(file.fileno())) == fingerprint(opened) and
                fingerprint(path.lstat()) == fingerprint(opened), "input changed during inspection")
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("deb", "tar", "asar"))
    parser.add_argument("input", type=Path)
    args = parser.parse_args()
    try:
        result = inspect_path(args.input, args.kind)
        print(json.dumps(result, sort_keys=True))
    except (Rejected, OSError) as error:
        parser.exit(1, f"inventory refused: {error}\n")


if __name__ == "__main__":
    main()
