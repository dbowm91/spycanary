"""Offline review of approved synthetic strace logs and retained historical receipts."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from types import ModuleType

from behavior_compare import canonical, digest, observation, policy_contract
from behavior_fixture import sha256

ROOT = Path(__file__).resolve().parents[1]
MAX_TRACE = 256 * 1024
# Reuse the exact already-qualified parsers; do not fork their grammar.
PARSERS = {
    "read-connect": ("tests/structural-behavior/trace_fixture.py",
                     "01f847af55295563d0ef2ddbbcf9ffea3df7dad3fb81492e57498265c5e09cdb"),
    "file-write": ("tests/file-write-capture/trace_writes.py",
                   "f0b2bedbb8360276f97cf635aaf1b6b86211f13b20e6e8681696ba8eacf140a8"),
}
READ_POLICY = {"expected_file_classes": ["synthetic_public_file"], "expected_connection_classes": []}


def pinned_module(path, expected, name):
    source = ROOT / path
    with source.open("rb") as handle:
        raw = handle.read(MAX_TRACE + 1)
    if len(raw) > MAX_TRACE or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("parser identity mismatch")
    # Execute only the exact, pinned repository parser bytes, never trace input.
    module = ModuleType(name)
    module.__file__ = str(source)
    exec(compile(raw, str(source), "exec"), module.__dict__)
    return module


def trace_report(raw, args):
    trace_hash = hashlib.sha256(raw).hexdigest()
    if not 0 < len(raw) <= MAX_TRACE or trace_hash != sha256(args.trace_sha256):
        raise ValueError("trace identity mismatch")
    artifact = sha256(args.artifact_sha256)
    collector = sha256(args.collector_sha256)
    scenario = sha256(args.scenario_sha256)
    path, pin = PARSERS[args.profile]
    parser = pinned_module(path, pin, "qualified_strace_parser")
    if args.profile == "read-connect":
        result = parser.parse(raw, args.subject)
        fixture = {"schema_version": 1, "source_kind": "synthetic_fixture",
                   "declared_subject_sha256": artifact, "events": result["events"]}
        reads, connects, policy = policy_contract(READ_POLICY)
        declared = {"artifact_sha256": artifact, "version": "1.0",
                    "scenario_sha256": scenario, "collector_sha256": collector, "policy_sha256": policy,
                    "coverage": {"status": "incomplete", "channels": ["process", "file_read", "connect"],
                                 "lost_events": None}, "fixture": fixture}
        normalized = observation(declared, policy, reads, connects)
        counts = normalized["counts"]
        counts.update({f"file_open:{k}": n for k, n in Counter(result["marker_open_classes"]).items()})
        counts["socket_create"] = result["socket_creates"]
        deviations = normalized["policy_deviation_counts"]
        temporal = normalized["temporal_lead_count"]
    else:
        result = parser.summary(parser.normalize(raw, args.subject))
        counts, deviations = result["counts"], result["policy_deviation_counts"]
        policy, temporal = digest(parser.POLICY), None
    return {"schema_version": 1, "source_kind": "declared_synthetic_strace",
            "artifact_sha256": artifact, "collector_sha256": collector, "scenario_sha256": scenario,
            "policy_sha256": policy, "trace_sha256": trace_hash, "parser_sha256": pin,
            "profile": args.profile, "parser_status": "supported_trace",
            "capture_coverage": "unverified", "lost_events": None,
            "counts": counts, "policy_deviation_counts": deviations, "temporal_lead_count": temporal,
            "data_transfer": "not_established", "whole_artifact_coverage": "not_established",
            "runtime_behavior": "declared_not_independently_verified"}


def historical_report(case):
    # The existing reference adapter verifies the retained normalized receipt
    # and the immutable source contract; original raw traces are not retained.
    compose = pinned_module("tests/evidence-composition/compose.py",
                            "07db1b39d7c9d51a4569e01989a3d42281ec983f95194ca62083821b07344ebd",
                            "compose")
    sys.modules["compose"] = compose
    history = pinned_module("tests/evidence-composition/history.py",
                            "8c95cebbec1fe0d6be3569d4647a6415cddcec63c9fb526be856ac3c5335ad78",
                            "qualified_history")
    contract, envelope = history.joint() if case == "read-connect" else history.writes(case)
    report = compose.compose(contract, envelope)
    report["source_kind"] = "historical_normalized_synthetic_receipt"
    report["raw_trace_retained"] = False
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    trace = commands.add_parser("trace", help="parse bounded strace log from stdin; capture not verified")
    trace.add_argument("--profile", choices=PARSERS, required=True)
    trace.add_argument("--subject", required=True)
    for name in ("artifact-sha256", "trace-sha256", "collector-sha256", "scenario-sha256"):
        trace.add_argument("--" + name, required=True)
    historical = commands.add_parser("historical", help="review independently pinned prior normalized receipts")
    historical.add_argument("case", choices=("read-connect", "same_behavior", "actual_private_write",
                                            "intent_only", "denied_open", "zero_bytes", "unsupported_descriptor"))
    args = parser.parse_args()
    try:
        report = (trace_report(sys.stdin.buffer.read(MAX_TRACE + 1), args) if args.command == "trace"
                  else historical_report(args.case))
    except (ValueError, OSError, TypeError, KeyError, RecursionError):
        print('{"schema_version":1,"status":"incomplete_or_refused","counts":null,"data_transfer":"not_established"}')
        return 1
    print(canonical(report).decode("ascii"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
