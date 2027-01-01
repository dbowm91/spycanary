"""Private, bounded offline gzip-member discovery; never executes decoded bytes."""

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
import stat
import sys
import time
import zlib

if __package__:
    from . import source_flow
else:
    import source_flow


MAGIC = b"\x1f\x8b\x08"
CHUNK = 64 * 1024
MAX_HEADER = 4096
MAX_INPUT = 64 * 1024 * 1024
MAX_MEMBER = 8 * 1024 * 1024
MAX_EXPANDED = 32 * 1024 * 1024
MAX_OFFERED = 128 * 1024 * 1024
MAX_PROBES = 256
MAX_MEMBERS = 64
MAX_DEPTH = 3
MAX_ANALYSES = 16
MAX_LEADS = 64
MAX_SECONDS = 5.0


@dataclass(frozen=True)
class Limits:
    input_bytes: int = MAX_INPUT
    member_bytes: int = MAX_MEMBER
    expanded_bytes: int = MAX_EXPANDED
    offered_bytes: int = MAX_OFFERED
    probes: int = MAX_PROBES
    members: int = MAX_MEMBERS
    depth: int = MAX_DEPTH
    analyses: int = MAX_ANALYSES
    leads: int = MAX_LEADS
    seconds: float = MAX_SECONDS

    def __post_init__(self):
        for value, maximum in (
            (self.input_bytes, MAX_INPUT), (self.member_bytes, MAX_MEMBER),
            (self.expanded_bytes, MAX_EXPANDED), (self.offered_bytes, MAX_OFFERED),
            (self.probes, MAX_PROBES), (self.members, MAX_MEMBERS),
            (self.depth, MAX_DEPTH), (self.analyses, MAX_ANALYSES), (self.leads, MAX_LEADS),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("invalid discovery limit")
        if type(self.seconds) not in (int, float) or not 0 < self.seconds <= MAX_SECONDS:
            raise ValueError("invalid discovery limit")


class LimitReached(Exception):
    pass


class Rejected(Exception):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _header(data, offset):
    """Bound optional fields without retaining their names or comments."""
    if len(data) - offset < 10:
        raise Rejected("truncated")
    flags = data[offset + 3]
    if flags & 0xE0:
        raise Rejected("malformed")
    pos = offset + 10
    limit = min(len(data), offset + MAX_HEADER)

    def require(end):
        if end > offset + MAX_HEADER:
            raise LimitReached("header-bytes")
        if end > len(data):
            raise Rejected("truncated")

    if flags & 4:
        require(pos + 2)
        extra = int.from_bytes(data[pos:pos + 2], "little")
        pos += 2
        require(pos + extra)
        pos += extra
    for flag in (8, 16):
        if flags & flag:
            end = data.find(b"\0", pos, limit)
            if end < 0:
                if limit < len(data):
                    raise LimitReached("header-bytes")
                raise Rejected("truncated")
            pos = end + 1
    if flags & 2:
        require(pos + 2)
        expected = int.from_bytes(data[pos:pos + 2], "little")
        if zlib.crc32(data[offset:pos]) & 0xFFFF != expected:
            raise Rejected("malformed")
        pos += 2
    return pos


class _Budget:
    def __init__(self, limits, clock):
        self.limits = limits
        self.clock = clock
        self.deadline = clock() + limits.seconds
        self.probes = 0
        self.expanded = 0
        self.offered = 0
        self.analyses = 0
        self.leads = 0
        self.rejected = {"malformed": 0, "truncated": 0}
        self.members = []

    def check(self):
        if self.clock() >= self.deadline:
            raise LimitReached("deadline")

    def decompress(self, parent, offset):
        _header(parent, offset)
        decoder = zlib.decompressobj(wbits=31)
        cursor = offset
        pending = b""
        expanded = bytearray()
        while True:
            self.check()
            if not pending and cursor < len(parent):
                pending = parent[cursor:cursor + CHUNK]
                cursor += len(pending)
            if len(pending) > self.limits.offered_bytes - self.offered:
                raise LimitReached("offered-bytes")
            self.offered += len(pending)
            remaining = min(
                self.limits.member_bytes - len(expanded),
                self.limits.expanded_bytes - self.expanded,
            )
            try:
                output = decoder.decompress(pending, min(CHUNK, remaining + 1))
            except zlib.error:
                raise Rejected("malformed") from None
            self.expanded += len(output)
            if len(output) > remaining:
                if self.expanded > self.limits.expanded_bytes:
                    raise LimitReached("aggregate-expanded-bytes")
                raise LimitReached("member-expanded-bytes")
            expanded.extend(output)
            if decoder.eof:
                end = cursor - len(decoder.unused_data)
                if not offset + 18 <= end <= len(parent):
                    raise Rejected("malformed")
                self.check()
                return end, bytes(expanded)
            tail = decoder.unconsumed_tail
            if not output and tail == pending and (tail or cursor == len(parent)):
                raise Rejected("truncated")
            pending = tail

    def analyze(self, member, expanded):
        if len(expanded) > source_flow.MAX_BYTES:
            member["source_flow"] = {"status": "input-limit", "leads": []}
            return
        if self.analyses == self.limits.analyses:
            member["source_flow"] = {"status": "analysis-limit", "leads": []}
            return
        self.check()
        self.analyses += 1
        result = source_flow.inspect_source(expanded)
        self.check()
        if len(result["leads"]) > self.limits.leads - self.leads:
            member["source_flow"] = {"status": "analysis-limit", "leads": []}
            return
        self.leads += len(result["leads"])
        member["source_flow"] = result

    def scan(self, parent, parent_id, parent_digest, depth):
        pos = 0
        while True:
            self.check()
            offset = parent.find(MAGIC, pos)
            self.check()
            if offset < 0:
                return
            if depth > self.limits.depth:
                raise LimitReached("depth")
            if self.probes >= self.limits.probes:
                raise LimitReached("probes")
            if len(self.members) >= self.limits.members:
                raise LimitReached("members")
            self.probes += 1
            try:
                end, expanded = self.decompress(parent, offset)
            except Rejected as error:
                self.rejected[str(error)] += 1
                pos = offset + 1
                continue
            digest = sha256(expanded)
            member = {
                "id": len(self.members) + 1,
                "parent_member": parent_id,
                "parent_sha256": parent_digest,
                "depth": depth,
                "compressed": {
                    "offset": offset, "length": end - offset,
                    "sha256": sha256(memoryview(parent)[offset:end]),
                },
                "expanded": {"length": len(expanded), "sha256": digest},
                "source_flow": {"status": "not-inspected", "leads": []},
            }
            self.members.append(member)
            self.analyze(member, expanded)
            self.scan(expanded, member["id"], digest, depth + 1)
            pos = end


def inspect(data, limits=Limits(), *, clock=time.monotonic):
    if not isinstance(data, bytes) or len(data) > limits.input_bytes:
        raise ValueError("input limit")
    budget = _Budget(limits, clock)
    digest = sha256(data)
    reason = None
    try:
        budget.scan(data, None, digest, 1)
    except LimitReached as error:
        reason = str(error)
    analysis_incomplete = any(
        item.get("source_flow", {}).get("status") in ("input-limit", "analysis-limit", "limit", "not-inspected")
        for item in budget.members
    )
    return {
        "schema_version": 1,
        "profile": "embedded-gzip-members-v1",
        "input_sha256": digest,
        "input_bytes": len(data),
        "status": "limit" if reason else "complete_within_profile",
        "limit_reason": reason,
        "source_analysis_limit_hit": analysis_incomplete,
        "probes": budget.probes,
        "rejected": budget.rejected,
        "attempted_expanded_bytes": budget.expanded,
        "offered_compressed_bytes": budget.offered,
        "members": budget.members,
        "runtime_behavior": "untested",
        "data_transfer": "unestablished",
    }


def read_regular(path, maximum):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
        raise ValueError("unsupported input")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
            != (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        ):
            raise ValueError("unsupported input")
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
        if len(data) != opened.st_size or len(data) > maximum or (
            after.st_size, after.st_mtime_ns
        ) != (opened.st_size, opened.st_mtime_ns):
            raise ValueError("unsupported input")
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file")
    parser.add_argument("--max-input-bytes", type=int, default=MAX_INPUT)
    args = parser.parse_args(argv)
    try:
        limits = Limits(input_bytes=args.max_input_bytes)
        result = inspect(read_regular(args.file, limits.input_bytes), limits)
    except (OSError, ValueError):
        print("gzip discovery input refused", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 1 if result["status"] == "limit" else 0


if __name__ == "__main__":
    raise SystemExit(main())
