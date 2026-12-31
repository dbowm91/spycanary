"""Normalize a bounded synthetic behavioral fixture; never execute an artifact."""
import argparse
import hashlib
import json
import re
import sys

MAX_BYTES = 1024 * 1024
MAX_EVENTS = 2048
MAX_GAP = 32
MAX_VALUE = (1 << 31) - 1
HEX = re.compile(r"[0-9a-f]{64}")
CATEGORIES = {"synthetic_private_file", "synthetic_project_file", "synthetic_public_file"}
ENDPOINTS = {"controlled_local", "nonlocal_denied"}
OUTCOMES = {"succeeded", "denied", "failed"}


def object_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate key")
        value[key] = item
    return value


def fields(value, expected):
    if type(value) is not dict or set(value) != expected:
        raise ValueError("unexpected or missing fields")


def integer(value, low=0):
    if type(value) is not int or not low <= value <= MAX_VALUE:
        raise ValueError("invalid integer")
    return value


def choice(value, choices):
    if type(value) is not str or value not in choices:
        raise ValueError("invalid enum value")
    return value


def sha256(value):
    if type(value) is not str or HEX.fullmatch(value) is None:
        raise ValueError("invalid SHA-256")
    return value


def normalize(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("fixture byte limit exceeded")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid fixture encoding or nesting") from exc
    fields(doc, {"schema_version", "source_kind", "declared_subject_sha256", "events"})
    if integer(doc["schema_version"]) != 1 or doc["source_kind"] != "synthetic_fixture":
        raise ValueError("unsupported fixture version or kind")
    subject = sha256(doc["declared_subject_sha256"])
    events = doc["events"]
    if type(events) is not list or not 1 <= len(events) <= MAX_EVENTS:
        raise ValueError("invalid fixture event count")

    live, seen, recent, leads = set(), set(), {}, []
    for seq, event in enumerate(events, 1):
        if type(event) is not dict:
            raise ValueError("invalid event")
        kind = choice(event.get("kind"), {"process_start", "process_exit", "file_read", "connect"})
        keys = {"seq", "kind", "process"}
        if kind == "process_start":
            keys.add("parent")
        elif kind == "file_read":
            keys.update({"category", "outcome", "bytes_read"})
        elif kind == "connect":
            keys.update({"endpoint", "outcome"})
        fields(event, keys)
        if integer(event["seq"], 1) != seq:
            raise ValueError("event sequence must be contiguous")
        process = integer(event["process"], 1)
        if kind == "process_start":
            parent = event["parent"]
            if process in seen or (seq == 1 and parent is not None):
                raise ValueError("invalid root or reused process identity")
            if seq != 1 and integer(parent, 1) not in live:
                raise ValueError("parent must be live")
            seen.add(process)
            live.add(process)
            continue
        if process not in live:
            raise ValueError("event requires a live process")
        if kind == "process_exit":
            live.remove(process)
            recent.pop(process, None)
        elif kind == "file_read":
            category = choice(event["category"], CATEGORIES)
            outcome = choice(event["outcome"], OUTCOMES)
            count = integer(event["bytes_read"])
            if outcome != "succeeded" and count != 0:
                raise ValueError("unsuccessful read cannot report bytes")
            if category != "synthetic_public_file" and outcome == "succeeded" and count > 0:
                recent[process] = seq
        elif kind == "connect":
            endpoint = choice(event["endpoint"], ENDPOINTS)
            outcome = choice(event["outcome"], OUTCOMES)
            if endpoint == "nonlocal_denied" and outcome != "denied":
                raise ValueError("nonlocal fixture connections must be denied")
            read = recent.get(process)
            if read is not None and seq - read <= MAX_GAP:
                leads.append({
                    "kind": "read_then_connect_temporal_lead",
                    "process": process,
                    "read_seq": read,
                    "connect_seq": seq,
                    "connect_outcome": outcome,
                })

    return {
        "schema_version": 1,
        "source_kind": "synthetic_fixture",
        "fixture_sha256": hashlib.sha256(raw).hexdigest(),
        "declared_subject_sha256": subject,
        "capture_status": "not_collected",
        "runtime_behavior": "untested",
        "data_transfer": "not_established",
        "events": events,
        "temporal_leads": leads,
        "max_event_gap": MAX_GAP,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        report = normalize(sys.stdin.buffer.read(MAX_BYTES + 1))
    except (ValueError, OSError):
        print("invalid synthetic behavioral fixture", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
