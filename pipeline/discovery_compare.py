"""Compose analyst-owned, normalized synthetic discovery evidence; never run an artifact."""
import argparse
import json
from pathlib import Path
import sys

from behavior_compare import canonical, digest, require
from behavior_fixture import CATEGORIES, fields, integer, object_pairs, sha256
import static_receipt

LIMIT = 64 * 1024
CHANNELS = ("static", "syscall", "packet")
ROLES = ("baseline", "candidate")
ORIGINS = {"analyst_declared", "reconstructed_sanitized_metadata"}
SYSCALL_COUNTS = ({"process_start", "process_exit", "socket_create", "connect:controlled_local:failed"}
                  | {f"file_open:{c}" for c in CATEGORIES}
                  | {f"file_read:{c}:succeeded" for c in CATEGORIES})
SYSCALL_DEVIATIONS = {"connect:controlled_local:failed"} | {f"file_read:{c}:succeeded" for c in CATEGORIES}


def decode(raw, limit=LIMIT):
    require(0 < len(raw) <= limit, "input bound")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid number")))


def counts(raw, allowed, bound):
    require(type(raw) is dict and set(raw) <= allowed, "unexpected count")
    require(all(type(v) is int and 0 <= v <= bound for v in raw.values()), "count bound")
    return dict(raw)


def delta(before, after):
    return {key: after.get(key, 0) - before.get(key, 0)
            for key in sorted(before.keys() | after.keys()) if before.get(key, 0) != after.get(key, 0)}


def static(report):
    if report.get("source_kind") == static_receipt.ORIGIN:
        return static_receipt.observation(report)
    fields(report, {"source_sha256", "collector_sha256", "scope", "direct_named_call_sites"})
    sha256(report["source_sha256"])
    require(report["scope"] == "direct_symbolized_calls_in_declared_function", "static scope")
    if report["collector_sha256"] is not None:
        sha256(report["collector_sha256"])
    n = integer(report["direct_named_call_sites"])
    require(n <= 16384, "static count bound")
    return {"direct_named_call_sites": n}, {"scope": report["scope"],
            "collector_identity": "declared" if report["collector_sha256"] else "not_retained"}


def syscall(report, artifact, scenario):
    fields(report, {"schema_version", "source_kind", "artifact_sha256", "collector_sha256",
                    "scenario_sha256", "policy_sha256", "trace_sha256", "parser_sha256", "profile",
                    "parser_status", "capture_coverage", "lost_events", "counts",
                    "policy_deviation_counts", "temporal_lead_count", "data_transfer",
                    "whole_artifact_coverage", "runtime_behavior"})
    require(type(report["schema_version"]) is int and report["schema_version"] == 1
            and report["source_kind"] == "declared_synthetic_strace"
            and report["artifact_sha256"] == artifact and report["scenario_sha256"] == scenario
            and report["profile"] == "read-connect" and report["parser_status"] == "supported_trace"
            and report["capture_coverage"] == "unverified" and report["lost_events"] is None
            and report["data_transfer"] == report["whole_artifact_coverage"] == "not_established"
            and report["runtime_behavior"] == "declared_not_independently_verified", "syscall scope")
    for name in ("collector_sha256", "policy_sha256", "trace_sha256", "parser_sha256"):
        sha256(report[name])
    c = counts(report["counts"], SYSCALL_COUNTS, 64)
    d = counts(report["policy_deviation_counts"], SYSCALL_DEVIATIONS, 64)
    require(c.get("process_start") == c.get("process_exit") == 1
            and all(v <= c.get(k, 0) for k, v in d.items()), "receipt consistency")
    temporal = integer(report["temporal_lead_count"])
    require(temporal <= 64, "lead bound")
    return {**c, **{f"policy_deviation:{k}": v for k, v in d.items()},
            "temporal_lead": temporal}, {"capture_coverage": "unverified",
                                        "lost_events": None,
                                        "policy_sha256": report["policy_sha256"]}


def packet(value):
    fields(value, {"report", "collector_report", "independent_control_udp_packets"})
    report = value["report"]
    fields(report, {"schema_version", "source_kind", "capture_sha256", "collector", "coverage",
                    "observations", "ipv4_tcp_flag_packets", "connection_outcome", "dns_resolution",
                    "data_transfer", "privacy_verdict"})
    require(type(report["schema_version"]) is int and report["schema_version"] == 1
            and report["source_kind"] == "offline_packet_capture"
            and all(report[k] == "not_established" for k in ("connection_outcome", "dns_resolution",
                                                          "data_transfer", "privacy_verdict")), "packet scope")
    sha256(report["capture_sha256"])
    collector = report["collector"]
    fields(collector, {"tool", "version", "libpcap_version"})
    require(collector["tool"] == "tcpdump" and all(type(collector[k]) is str
            and 0 < len(collector[k]) <= 24 and all(c in "0123456789." for c in collector[k])
            for k in ("version", "libpcap_version")), "collector format")
    coverage = report["coverage"]
    fields(coverage, {"packets", "snapshot_truncated_packets", "link_type", "decoded_tcp_udp_packets",
                      "unclassified_packets", "decoder_status", "capture_loss", "process_attribution",
                      "ipv4_tcp_flag_filter_status"})
    total = integer(coverage["packets"])
    require(total <= 2048 and coverage == {"packets": total, "snapshot_truncated_packets": 0,
            "link_type": "ethernet", "decoded_tcp_udp_packets": total, "unclassified_packets": 0,
            "decoder_status": "all_packet_lines_classified", "capture_loss": "unknown",
            "process_attribution": "not_established", "ipv4_tcp_flag_filter_status": "parsed"}, "packet coverage")
    stats = value["collector_report"]
    fields(stats, {"captured", "received", "dropped"})
    require(all(type(v) is int and 0 <= v <= 8192 for v in stats.values())
            and stats["captured"] == total and stats["received"] >= total and stats["dropped"] == 0, "collector counts")
    observations = report["observations"]
    require(type(observations) is list and len(observations) <= 2, "observation bound")
    result = {"tcp_packets": 0, "udp_packets": 0}
    for row in observations:
        fields(row, {"family", "protocol", "service_port_hint", "endpoint_classes", "packets",
                     "distinct_bidirectional_flows"})
        require(row["family"] == "ip" and row["protocol"] in {"tcp", "udp"}
                and row["service_port_hint"] == "other_port"
                and row["endpoint_classes"] == ["loopback", "loopback"], "packet scope")
        n = integer(row["packets"], 1)
        require(1 <= integer(row["distinct_bidirectional_flows"]) <= n <= total, "packet count")
        key = row["protocol"] + "_packets"
        require(result[key] == 0, "duplicate packet class")
        result[key] = n
    control = integer(value["independent_control_udp_packets"])
    require(sum(result.values()) == total and control == result["udp_packets"] == 1, "control marker")
    flags = counts(report["ipv4_tcp_flag_packets"], {"syn_without_ack", "syn_with_ack", "reset"}, 2048)
    require(set(flags) == {"syn_without_ack", "syn_with_ack", "reset"}
            and all(v <= result["tcp_packets"] for v in flags.values()), "flag consistency")
    return {"tcp_packets": result["tcp_packets"], **flags}, {
        "capture_loss": "unknown", "reported_kernel_drops": 0,
        "independent_control_udp_packets": control, "process_attribution": "not_established"}


def compare(contract, envelope):
    fields(contract, {"schema_version", "source_kind", "artifact_sha256", "scenario_sha256", "receipt_sha256"})
    require(type(contract["schema_version"]) is int and contract["schema_version"] == 1
            and contract["source_kind"] in ORIGINS, "contract version")
    artifacts = contract["artifact_sha256"]
    fields(artifacts, set(ROLES))
    require(sha256(artifacts["baseline"]) != sha256(artifacts["candidate"]), "distinct artifacts")
    scenario = sha256(contract["scenario_sha256"])
    pins = contract["receipt_sha256"]
    fields(pins, set(CHANNELS))
    fields(envelope, {"schema_version", "receipts"})
    require(type(envelope["schema_version"]) is int and envelope["schema_version"] == 1
            and type(envelope["receipts"]) is dict and set(envelope["receipts"]) <= set(CHANNELS), "envelope")
    output = {}
    for channel in CHANNELS:
        fields(pins[channel], set(ROLES))
        for pin in pins[channel].values():
            if pin is not None:
                sha256(pin)
        pair = envelope["receipts"].get(channel, {})
        require(type(pair) is dict and set(pair) <= set(ROLES), "receipt roles")
        normalized = {}
        for role, receipt in pair.items():
            require(pins[channel][role] is not None and digest(receipt) == pins[channel][role], "receipt mismatch")
            fields(receipt, {"artifact_sha256", "scenario_sha256", "report"})
            require(receipt["artifact_sha256"] == artifacts[role]
                    and receipt["scenario_sha256"] == scenario, "receipt attribution")
            report = receipt["report"]
            if channel == "static" and report.get("source_kind") == static_receipt.ORIGIN:
                if report["scope"] == "package_changed_leaf_analysis":
                    require(role == "candidate" and report["comparison_baseline_sha256"] == artifacts["baseline"],
                            "package comparison baseline mismatch")
            normalized[role] = (static(report) if channel == "static" else
                                syscall(report, artifacts[role], scenario) if channel == "syscall" else packet(report))
        if channel == "static":
            modern = [r["report"].get("source_kind") == static_receipt.ORIGIN for r in pair.values()]
            if any(modern):
                comparable = (set(normalized) == set(ROLES) and all(modern) and
                              all(r["report"]["coverage"] == "scoped" for r in pair.values()) and
                              all(pair["baseline"]["report"][k] == pair["candidate"]["report"][k]
                                  for k in ("scope", "profile_sha256", "collectors")))
                if not comparable:
                    output[channel] = {"status": "incomplete", "delta": None,
                                       "observations": {role: v[0] for role, v in normalized.items()},
                                       "coverage": {role: v[1] for role, v in normalized.items()}}
                    continue
        if set(normalized) != set(ROLES):
            output[channel] = {"status": "incomplete", "delta": None}
            continue
        if channel == "static":
            if not any(modern):
                require(pair["baseline"]["report"]["collector_sha256"] == pair["candidate"]["report"]["collector_sha256"], "static mismatch")
        elif channel == "syscall":
            require(all(pair["baseline"]["report"][k] == pair["candidate"]["report"][k]
                        for k in ("collector_sha256", "parser_sha256", "policy_sha256")), "syscall mismatch")
        elif channel == "packet":
            require(pair["baseline"]["report"]["report"]["collector"] ==
                    pair["candidate"]["report"]["report"]["collector"], "packet decoder mismatch")
        output[channel] = {"status": "scoped_observations", "delta": delta(normalized["baseline"][0], normalized["candidate"][0]),
                           "coverage": {role: normalized[role][1] for role in ROLES}}
    all_observed = all(value["status"] == "scoped_observations" for value in output.values())
    lead = None
    if all_observed and output["static"]["coverage"]["baseline"]["scope"] in {
            "direct_symbolized_calls_in_declared_function", "macho_import_branches"}:
        s, t, p = (output[channel]["delta"] for channel in CHANNELS)
        lead = ("matching_scoped_changes" if s.get("direct_named_call_sites", 0) > 0
                and t.get("temporal_lead", 0) > 0 and t.get("connect:controlled_local:failed", 0) > 0
                and p.get("syn_without_ack", 0) > 0 and p.get("reset", 0) > 0
                else "no_matching_scoped_change_observed")
    return {"schema_version": 1, "source_kind": contract["source_kind"],
            "contract_sha256": digest(contract), "artifact_sha256": artifacts, "scenario_sha256": scenario,
            "channels": output, "discovery_lead": lead, "provenance": "declared_not_independently_attested",
            "whole_artifact_coverage": "not_established", "data_transfer": "not_established",
            "malicious_intent": "not_established", "privacy_verdict": "not_established"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--contract", type=Path, help="trusted analyst-owned comparison pins")
    mode.add_argument("--static-report-sha256", help="expected digest of retained normalized report from stdin")
    parser.add_argument("--scenario-sha256", help="declared scenario digest for a static receipt")
    parser.add_argument("--role", choices=ROLES, help="role for a single JavaScript report")
    args = parser.parse_args()
    if bool(args.static_report_sha256) != bool(args.scenario_sha256) or (args.contract and args.role):
        parser.error("static receipt requires a scenario digest; role applies only to receipt mode")
    try:
        if args.static_report_sha256:
            raw = sys.stdin.buffer.read(static_receipt.MAX_REPORT + 1)
            receipts = static_receipt.produce(decode(raw, static_receipt.MAX_REPORT), raw,
                                              args.static_report_sha256, args.scenario_sha256, args.role)
            result = {"schema_version": 1, "receipts": {"static": receipts}}
        else:
            with args.contract.open("rb") as f:
                contract = decode(f.read(LIMIT + 1))
            envelope = decode(sys.stdin.buffer.read(LIMIT + 1))
            result = compare(contract, envelope)
    except (ValueError, OSError, TypeError, KeyError, AttributeError, IndexError, RecursionError, OverflowError):
        print('{"schema_version":1,"status":"incomplete_or_refused","channels":null,"discovery_lead":null,"privacy_verdict":"not_established"}')
        return 1
    print(canonical(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
