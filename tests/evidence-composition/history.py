"""Adapt only the already-qualified normalized first-party CI receipt lines."""
from pathlib import Path
import hashlib

import compose as c

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FIXTURES = HERE / "fixtures"
PROVENANCE_SHA256 = "e2dff3880f2bedb413b5f822e36acdc461aaaed42616324ef7c519714106b806"


def read(path):
    with path.open("rb") as source:
        return c.decode(source.read(c.LIMIT + 1))


def historical_source(kind):
    meta = read(FIXTURES / "provenance.json")
    c.require(c.digest(meta) == PROVENANCE_SHA256 and set(meta) == {"joint", "writes"})
    source = meta[kind]
    receipt = read(FIXTURES / (kind + ".json"))
    c.require(c.digest(receipt) == source["normalized_sha256"]
              and receipt["status"] == "complete"
              and receipt["data_transfer"] == "not_established")
    # Compare every cited source against the separately pinned known source
    # contract. This is not the original runtime tool-binary identity, which was
    # not retained in the normalized historical output.
    for name, expected in source["sources"].items():
        with (ROOT / name).open("rb") as file:
            raw = file.read(1024 * 1024 + 1)
        c.require(0 < len(raw) <= 1024 * 1024 and hashlib.sha256(raw).hexdigest() == expected)
    return receipt, {
        "collector_sha256": c.digest(source["sources"]),
        "scenario_sha256": source["scenario_sha256"],
        "policy_sha256": source["policy_sha256"],
        "source_receipt_sha256": source["normalized_sha256"],
    }


def receipt(channel, artifact, provenance, coverage, delta):
    return {"schema_version": 1, "channel": channel, "artifact_sha256": artifact,
            "provenance": provenance, "coverage": coverage, "delta": delta}


def bundle(artifact, provenance, values):
    receipts = {name: receipt(name, artifact, provenance, coverage, delta)
                for name, (coverage, delta) in values.items()}
    # Pins come only from independently frozen first-party receipt inputs, never
    # from a supplied composition envelope.
    channels = {name: None for name in c.CHANNELS}
    for name, item in receipts.items():
        channels[name] = {**provenance, "receipt_sha256": c.digest(item)}
    return ({"schema_version": 1, "artifact_sha256": artifact, "channels": channels},
            {"schema_version": 1, "receipts": receipts})


def joint():
    report, provenance = historical_source("joint")
    c.require(report["path_feasibility"] == "not_established"
              and report["scope"] == "fixed_marker_open_read_and_refused_loopback_socket")
    possible = report["possible_delta"]
    c.require(set(possible["added"]).isdisjoint(possible["removed"]))
    possible_delta = {**{name: 1 for name in possible["added"]},
                      **{name: -1 for name in possible["removed"]}}
    observed = report["observed_delta"]
    files = {f"file_open:{name}": count for name, count in report["observed_open_delta"].items()}
    files.update({name: count for name, count in observed.items() if name.startswith("file_read:")})
    sockets = {name: count for name, count in observed.items() if name.startswith("connect:")}
    c.require(len(observed) == sum(name.startswith(("file_read:", "connect:")) for name in observed))
    if report["observed_socket_create_delta"]:
        sockets["socket_create"] = report["observed_socket_create_delta"]
    return bundle(report["artifact_sha256"], provenance, {
        "linked_capability": ("complete", {}),
        "possible_capability": ("complete", possible_delta),
        "file_io": ("complete", files),
        "socket": ("complete", sockets),
        "policy_deviation": ("complete", report["policy_deviation_delta"]),
    })


def writes(case):
    report, provenance = historical_source("writes")
    c.require(report["scope"] == "declared_synthetic_file_intent_and_effect"
              and report["malicious_intent"] == "not_established")
    manifest = read(ROOT / "tests/file-write-capture/corpus.json")
    cases = [pair for pair in manifest["pairs"] if pair["id"] == case]
    c.require(len(cases) == 1)
    case = cases[0]
    artifact = {role: report["artifact_sha256"][case[role]] for role in ("baseline", "candidate")}
    result = report["results"][case["id"]]
    if result["status"] == "incomplete_or_refused":
        c.require(case["candidate"] in report["refusals"]
                  and result["count_delta"] is None and result["changed_file_delta"] is None
                  and result["policy_deviation_delta"] is None)
        coverage = "unsupported"
    else:
        c.require(result["status"] == "complete")
        coverage = "complete"
    return bundle(artifact, provenance, {
        "file_io": (coverage, result["count_delta"]),
        "file_effect": (coverage, result["changed_file_delta"]),
        "policy_deviation": (coverage, result["policy_deviation_delta"]),
    })
