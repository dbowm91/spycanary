"""Offline composition of independently pinned, normalized synthetic comparison receipts."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

LIMIT = 64 * 1024
CHANNELS = ("linked_capability", "possible_capability", "file_io", "socket",
            "file_effect", "policy_deviation")
CLASSES = {"file_open", "file_read", "file_close", "file_write", "console_output",
           "socket_create", "socket_connect"}
FILES = {"synthetic_public_file", "synthetic_project_file", "synthetic_private_file"}
OUTCOMES = {"opened", "denied", "failed"}
IO = ({f"file_open:{category}" for category in FILES}
      | {f"file_open:{category}:{mode}:{outcome}" for category in FILES
         for mode in ("read", "write", "read_write") for outcome in OUTCOMES}
      | {f"open_{flag}:{category}:{outcome}" for category in FILES
         for flag in ("append", "truncate") for outcome in OUTCOMES}
      | {f"file_{op}:{category}:{outcome}" for category in FILES
         for op in ("read", "write") for outcome in ("succeeded", "denied", "failed")}
      | {f"file_{op}_bytes:{category}" for category in FILES for op in ("read", "write")})
SOCKET = {"socket_create"} | {f"connect:controlled_local:{outcome}"
                               for outcome in ("succeeded", "failed", "denied")}
METRICS = {"linked_capability": CLASSES, "possible_capability": CLASSES,
           "file_io": IO, "socket": SOCKET, "file_effect": FILES,
           "policy_deviation": IO | SOCKET}
PROVENANCE = {"collector_sha256", "scenario_sha256", "policy_sha256", "source_receipt_sha256"}
STATUSES = {"complete", "unsupported", "incomplete", "error"}


def require(ok):
    if not ok:
        raise ValueError("incompatible synthetic evidence")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def no_constant(_):
    raise ValueError("nonfinite value")


def decode(raw):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=no_constant)


def exact(value, keys):
    return type(value) is dict and set(value) == set(keys)


def sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def version(value):
    return type(value) is int and value == 1


def pair(value):
    require(exact(value, {"baseline", "candidate"})
            and all(sha(v) for v in value.values())
            and value["baseline"] != value["candidate"])
    return value


def provenance(value, keys):
    require(exact(value, keys) and all(sha(v) for v in value.values()))


def delta(channel, value):
    require(type(value) is dict and len(value) <= len(METRICS[channel]))
    for key, amount in value.items():
        if channel in {"linked_capability", "possible_capability"}:
            bound = 1
        elif channel == "file_effect":
            bound = 4
        elif "_bytes:" in key:
            bound = 1048576
        else:
            bound = 4096
        require(key in METRICS[channel] and type(amount) is int and 0 < abs(amount) <= bound)


def contract_identity(contract):
    require(exact(contract, {"schema_version", "artifact_sha256", "channels"})
            and version(contract["schema_version"]))
    pair(contract["artifact_sha256"])
    require(exact(contract["channels"], CHANNELS))
    for expected in contract["channels"].values():
        if expected is not None:
            provenance(expected, PROVENANCE | {"receipt_sha256"})
    return digest(contract)


def validate_receipt(receipt, name, artifact, expected):
    require(expected is not None
            and exact(receipt, {"schema_version", "channel", "artifact_sha256", "provenance",
                                "coverage", "delta"})
            and version(receipt["schema_version"]) and receipt["channel"] == name
            and pair(receipt["artifact_sha256"]) == artifact)
    provenance(receipt["provenance"], PROVENANCE)
    require(receipt["provenance"] == {key: expected[key] for key in PROVENANCE}
            and digest(receipt) == expected["receipt_sha256"])
    coverage = receipt["coverage"]
    require(type(coverage) is str and coverage in STATUSES)
    if coverage == "complete":
        delta(name, receipt["delta"])
    else:
        require(receipt["delta"] is None)
    return {"expected": True, "coverage": coverage, "delta": receipt["delta"],
            "receipt_sha256": expected["receipt_sha256"],
            "provenance": receipt["provenance"]}


def compose(contract, envelope):
    identity = contract_identity(contract)
    require(exact(envelope, {"schema_version", "receipts"}) and version(envelope["schema_version"])
            and type(envelope["receipts"]) is dict
            and set(envelope["receipts"]) <= set(CHANNELS))
    artifact = contract["artifact_sha256"]
    channels = {}
    for name in CHANNELS:
        if name in envelope["receipts"]:
            channels[name] = validate_receipt(envelope["receipts"][name], name, artifact,
                                              contract["channels"][name])
        else:
            channels[name] = {"expected": contract["channels"][name] is not None,
                              "coverage": "not_collected", "delta": None,
                              "receipt_sha256": None, "provenance": None}
    # Complete only means all declared channel receipts have complete coverage
    # within their own scopes. No joint execution or causal inference follows.
    return {"schema_version": 1, "source_kind": "synthetic_comparison",
            "artifact_sha256": artifact, "contract_sha256": identity,
            "channels": channels, "whole_artifact_coverage": "not_established",
            "malicious_intent": "not_established", "path_feasibility": "not_established",
            "data_transfer": "not_established"}


def refuse():
    return {"schema_version": 1, "status": "incomplete_or_refused",
            "channels": None, "whole_artifact_coverage": "not_established",
            "malicious_intent": "not_established", "path_feasibility": "not_established",
            "data_transfer": "not_established"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract", required=True, type=Path,
                        help="independently trusted local comparison contract")
    args = parser.parse_args()
    try:
        with args.contract.open("rb") as owner:
            contract = decode(owner.read(LIMIT + 1))
        envelope = decode(sys.stdin.buffer.read(LIMIT + 1))
        report = compose(contract, envelope)
        sys.stdout.buffer.write(canonical(report) + b"\n")
        return 0
    except (ValueError, TypeError, KeyError, OSError, UnicodeError, RecursionError, OverflowError):
        sys.stdout.buffer.write(canonical(refuse()) + b"\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
