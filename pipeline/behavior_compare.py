"""Compare synthetic behavioral evidence under one declared local policy."""
import argparse
from collections import Counter
import hashlib
import json
import re
import sys

from behavior_fixture import (
    CATEGORIES, ENDPOINTS, MAX_BYTES, OUTCOMES, fields, integer,
    normalize, object_pairs, sha256,
)

MAX_INPUT = 2 * MAX_BYTES + 16384
CHANNELS = {"process", "file_read", "connect"}
VERSION = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){1,3}\Z")
STATUSES = {"complete", "incomplete", "error", "not_collected"}


def require(value, message):
    if not value:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def subset(value, allowed):
    require(type(value) is list and len(value) <= len(allowed) and
            all(type(item) is str and item in allowed for item in value),
            "invalid categorical list")
    require(len(set(value)) == len(value), "duplicate category")
    return set(value)


def policy_contract(raw):
    fields(raw, {"expected_file_classes", "expected_connection_classes"})
    reads = subset(raw["expected_file_classes"], CATEGORIES)
    connects = subset(raw["expected_connection_classes"], ENDPOINTS)
    normalized = {"expected_file_classes": sorted(reads),
                  "expected_connection_classes": sorted(connects)}
    return reads, connects, digest(normalized)


def observation(raw, expected_policy, allowed_reads, allowed_connects):
    fields(raw, {"artifact_sha256", "version", "scenario_sha256", "collector_sha256",
                 "policy_sha256", "coverage", "fixture"})
    artifact = sha256(raw["artifact_sha256"])
    scenario = sha256(raw["scenario_sha256"])
    collector = sha256(raw["collector_sha256"])
    require(sha256(raw["policy_sha256"]) == expected_policy, "policy mismatch")
    version = raw["version"]
    require(type(version) is str and VERSION.fullmatch(version), "invalid release version")
    coverage = raw["coverage"]
    fields(coverage, {"status", "channels", "lost_events"})
    status = coverage["status"]
    require(type(status) is str and status in STATUSES, "invalid coverage status")
    channels = subset(coverage["channels"], CHANNELS)
    lost = coverage["lost_events"]
    if lost is not None:
        integer(lost)
    fixture = raw["fixture"]
    if fixture is None:
        require(status in {"not_collected", "error"} and not channels and lost is None,
                "missing fixture contradicts coverage")
        counts = None
        deviations = None
        temporal = None
        fixture_hash = None
    else:
        require(status != "not_collected" and type(fixture) is dict,
                "unexpected fixture")
        evidence = normalize(canonical(fixture))
        require(evidence["declared_subject_sha256"] == artifact, "artifact mismatch")
        fixture_hash = evidence["fixture_sha256"]
        events = evidence["events"]
        live = set()
        counter = Counter()
        unexpected = Counter()
        for event in events:
            kind = event["kind"]
            if kind == "process_start":
                live.add(event["process"])
                counter["process_start"] += 1
                require("process" in channels, "observed undeclared channel")
            elif kind == "process_exit":
                live.remove(event["process"])
                counter["process_exit"] += 1
                require("process" in channels, "observed undeclared channel")
            else:
                require(kind in channels, "observed undeclared channel")
                category = event["category"] if kind == "file_read" else event["endpoint"]
                key = f"{kind}:{category}:{event['outcome']}"
                counter[key] += 1
                if category not in (allowed_reads if kind == "file_read" else allowed_connects):
                    unexpected[key] += 1
        if status == "complete":
            require(channels == CHANNELS and lost == 0 and not live,
                    "complete capture requires all channels, no known loss and closed processes")
        counts = dict(sorted(counter.items()))
        deviations = dict(sorted(unexpected.items()))
        temporal = len(evidence["temporal_leads"])
    return {
        "artifact_sha256": artifact,
        "version": version,
        "scenario_sha256": scenario,
        "collector_sha256": collector,
        "policy_sha256": expected_policy,
        "coverage": {"status": status, "channels": sorted(channels), "lost_events": lost},
        "fixture_sha256": fixture_hash,
        "counts": counts,
        "policy_deviation_counts": deviations,
        "temporal_lead_count": temporal,
    }


def difference(before, after):
    return {key: after.get(key, 0) - before.get(key, 0)
            for key in sorted(set(before) | set(after))
            if before.get(key, 0) != after.get(key, 0)}


def compare(raw):
    require(type(raw) is bytes and len(raw) <= MAX_INPUT, "input limit")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                         parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid number")))
        fields(doc, {"schema_version", "source_kind", "policy", "baseline", "candidate"})
        require(integer(doc["schema_version"]) == 1 and
                doc["source_kind"] == "synthetic_fixture_comparison", "unsupported comparison")
        reads, connects, policy_hash = policy_contract(doc["policy"])
        before = observation(doc["baseline"], policy_hash, reads, connects)
        after = observation(doc["candidate"], policy_hash, reads, connects)
    except (UnicodeError, RecursionError, OverflowError) as exc:
        raise ValueError("invalid comparison") from exc
    require(before["scenario_sha256"] == after["scenario_sha256"] and
            before["collector_sha256"] == after["collector_sha256"],
            "incomparable scenario or collector")
    require(before["artifact_sha256"] != after["artifact_sha256"] and
            before["version"] != after["version"], "distinct releases required")
    complete = all(item["coverage"]["status"] == "complete" for item in (before, after))
    # Do not convert absent observations into zeros or claim decreases
    # when one side is incomplete.
    delta = difference(before["counts"], after["counts"]) if complete else None
    policy_delta = difference(before["policy_deviation_counts"],
                              after["policy_deviation_counts"]) if complete else None
    assessment = ("incomplete_comparison" if not complete else
                  "policy_deviation_observed" if after["policy_deviation_counts"] else
                  "no_policy_deviation_observed")
    return {
        "schema_version": 1,
        "source_kind": "synthetic_fixture_comparison",
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "policy_sha256": policy_hash,
        "baseline": before,
        "candidate": after,
        "count_delta": delta,
        "policy_deviation_delta": policy_delta,
        "assessment": assessment,
        "runtime_behavior": "untested",
        "data_transfer": "not_established",
        "limitations": ["declared_provenance_not_verified", "synthetic_observations_only",
                        "connection_attempt_not_transfer", "temporal_lead_not_data_flow",
                        "not_a_clean_or_malicious_verdict"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        result = compare(sys.stdin.buffer.read(MAX_INPUT + 1))
    except (ValueError, OSError):
        print("invalid synthetic comparison", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
