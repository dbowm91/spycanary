"""Compose analyst-owned, normalized synthetic discovery evidence; never run an artifact."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

from behavior_compare import CHANNELS as BEHAVIOR_CHANNELS, STATUSES, VERSION, canonical, digest, require, subset
from behavior_fixture import CATEGORIES, ENDPOINTS, OUTCOMES, fields, integer, object_pairs, sha256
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


# Existing behavior comparisons already retain outcome-specific counts per role.
BEHAVIOR_COUNTS = ({"process_start", "process_exit"} |
                   {f"file_read:{c}:{o}" for c in CATEGORIES for o in OUTCOMES} |
                   {f"connect:{c}:{o}" for c in ENDPOINTS for o in OUTCOMES
                    if c != "nonlocal_denied" or o == "denied"})


def behavior_summary(report, artifact, scenario):
    fields(report, {"source_kind", "artifact_sha256", "version", "scenario_sha256", "collector_sha256",
                    "policy_sha256", "coverage", "fixture_sha256", "counts", "policy_deviation_counts",
                    "temporal_lead_count"})
    require(report["artifact_sha256"] == artifact and report["scenario_sha256"] == scenario,
            "behavior attribution")
    for key in ("collector_sha256", "policy_sha256"):
        sha256(report[key])
    require(type(report["version"]) is str and VERSION.fullmatch(report["version"]), "behavior version")
    cov = report["coverage"]
    fields(cov, {"status", "channels", "lost_events"})
    require(cov["status"] in STATUSES, "behavior coverage")
    channels = subset(cov["channels"], BEHAVIOR_CHANNELS)
    if cov["lost_events"] is not None:
        integer(cov["lost_events"])
    if report["counts"] is None:
        require(cov["status"] in {"error", "not_collected"} and not channels and cov["lost_events"] is None
                and all(report[k] is None for k in ("fixture_sha256", "policy_deviation_counts", "temporal_lead_count")),
                "missing behavior observations")
        return None, cov, False
    sha256(report["fixture_sha256"])
    c = counts(report["counts"], BEHAVIOR_COUNTS, 2048)
    d = counts(report["policy_deviation_counts"], BEHAVIOR_COUNTS - {"process_start", "process_exit"}, 2048)
    temporal = integer(report["temporal_lead_count"])
    require(sum(c.values()) <= 2048 and all(v <= c.get(k, 0) for k, v in d.items())
            and temporal <= sum(v for k, v in c.items() if k.startswith("connect:"))
            and c.get("process_exit", 0) <= c.get("process_start", 0)
            and all(("process" if k.startswith("process_") else k.split(":")[0]) in channels for k in c)
            and cov["status"] != "not_collected", "behavior counts")
    complete = cov["status"] == "complete"
    require(not complete or (channels == BEHAVIOR_CHANNELS and cov["lost_events"] == 0
                             and c.get("process_start", 0) == c.get("process_exit", 0) > 0), "behavior lifecycle")
    return {**c, **{f"policy_deviation:{k}": v for k, v in d.items()}, "temporal_lead": temporal}, cov, complete


def packet_summary(report):
    fields(report, {"schema_version", "source_kind", "capture_sha256", "collector", "coverage",
                    "observations", "ipv4_tcp_flag_packets", "connection_outcome", "dns_resolution",
                    "data_transfer", "privacy_verdict"})
    require(integer(report["schema_version"]) == 1 and report["source_kind"] == "offline_packet_capture"
            and all(report[k] == "not_established" for k in ("connection_outcome", "dns_resolution",
                                                            "data_transfer", "privacy_verdict")), "packet scope")
    sha256(report["capture_sha256"])
    tool = report["collector"]
    fields(tool, {"tool", "version", "libpcap_version"})
    require(tool["tool"] == "tcpdump" and all(type(tool[k]) is str and 0 < len(tool[k]) <= 24
            and all(c in "0123456789." for c in tool[k]) for k in ("version", "libpcap_version")), "packet collector")
    cov = report["coverage"]
    fields(cov, {"packets", "snapshot_truncated_packets", "link_type", "decoded_tcp_udp_packets",
                 "unclassified_packets", "decoder_status", "capture_loss", "process_attribution",
                 "ipv4_tcp_flag_filter_status"})
    total, decoded, omitted, truncated = (integer(cov[k]) for k in ("packets", "decoded_tcp_udp_packets",
                                                                     "unclassified_packets", "snapshot_truncated_packets"))
    require(total <= 2048 and decoded + omitted == total and truncated <= total
            and cov["link_type"] == "ethernet" and cov["capture_loss"] == "unknown"
            and cov["process_attribution"] == "not_established"
            and cov["decoder_status"] in {"partial", "all_packet_lines_classified"}
            and cov["ipv4_tcp_flag_filter_status"] in {"partial", "parsed"}
            and (cov["decoder_status"] != "all_packet_lines_classified" or
                 (not omitted and not truncated and cov["ipv4_tcp_flag_filter_status"] == "parsed")), "packet coverage")
    result = {}
    rows = report["observations"]
    require(type(rows) is list and len(rows) <= decoded, "packet observations")
    endpoint_classes = {"loopback", "link_local", "multicast", "documentation", "private", "global", "other"}
    ipv4_tcp = 0
    for row in rows:
        fields(row, {"family", "protocol", "service_port_hint", "endpoint_classes", "packets", "distinct_bidirectional_flows"})
        ends = row["endpoint_classes"]
        require(row["family"] in {"ip", "ip6"} and row["protocol"] in {"tcp", "udp"}
                and row["service_port_hint"] in {"dns_port_53", "web_tls_or_quic_port_443", "web_port_80", "other_port"}
                and type(ends) is list and len(ends) == 2 and all(e in endpoint_classes for e in ends)
                and ends == sorted(ends), "packet class")
        key = ":".join((row["family"], row["protocol"], row["service_port_hint"], *ends))
        n = integer(row["packets"], 1)
        require(key not in result and 1 <= integer(row["distinct_bidirectional_flows"]) <= n <= decoded, "packet counts")
        result[key] = n
        if row["family"] == "ip" and row["protocol"] == "tcp":
            ipv4_tcp += n
    require(sum(result.values()) == decoded, "packet accounting")
    flags = counts(report["ipv4_tcp_flag_packets"], {"syn_without_ack", "syn_with_ack", "reset"}, total)
    require(set(flags) == {"syn_without_ack", "syn_with_ack", "reset"}, "flag scope")
    if cov["ipv4_tcp_flag_filter_status"] == "parsed" and cov["decoder_status"] == "all_packet_lines_classified":
        require(all(v <= ipv4_tcp for v in flags.values()), "flag accounting")
    return {**result, **flags}, cov, False


def retained_dynamic(channel, report, artifact, scenario):
    sha256(report["source_sha256"])
    source = {k: v for k, v in report.items() if k != "source_sha256"}
    if channel == "syscall" and source.get("source_kind") == "synthetic_fixture_comparison":
        obs, cov, complete = behavior_summary(source, artifact, scenario)
        profile = [source["source_kind"], source["collector_sha256"], source["policy_sha256"]]
    elif channel == "syscall":
        obs, cov = syscall(source, artifact, scenario)
        complete = False
        profile = [source["profile"], source["collector_sha256"], source["parser_sha256"], source["policy_sha256"]]
    else:
        obs, cov, complete = packet_summary(source)
        profile = [source["source_kind"], source["collector"]]
    return obs, {**cov, "source_sha256": report["source_sha256"], "profile_sha256": digest(profile),
                 "underlying_evidence_sha256": source.get("fixture_sha256", source.get("trace_sha256", source.get("capture_sha256"))),
                 "attribution": "declared_not_independently_verified" if channel == "syscall" else "capture_scope_only"}, complete


def dynamic_receipts(doc, raw, expected, scenario, role, artifact):
    require(hashlib.sha256(raw).hexdigest() == sha256(expected), "dynamic report identity")
    sha256(scenario)
    kind = doc.get("source_kind")
    if kind == "synthetic_fixture_comparison":
        require(not role and not artifact and integer(doc["schema_version"]) == 1
                and doc["data_transfer"] == "not_established" and doc["runtime_behavior"] == "untested", "behavior comparison scope")
        rows = {r: {**doc[r], "source_kind": kind} for r in ROLES}
        channel = "syscall"
    elif kind == "declared_synthetic_strace":
        require(role and not artifact, "syscall receipt role")
        rows, channel = {role: doc}, "syscall"
    elif kind == "offline_packet_capture":
        require(role and artifact, "unattributed packet receipt requires declared role/artifact")
        sha256(artifact)
        rows, channel = {role: doc}, "packet"
    else:
        raise ValueError("unsupported retained dynamic report")
    receipts = {}
    for r, row in rows.items():
        subject = sha256(row.get("artifact_sha256", artifact))
        report = {**row, "source_sha256": expected}
        retained_dynamic(channel, report, subject, scenario)
        receipts[r] = {"artifact_sha256": subject, "scenario_sha256": scenario, "report": report}
    return {channel: receipts}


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
        retained = {}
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
            if channel != "static" and "source_sha256" in report:
                retained[role] = retained_dynamic(channel, report, artifacts[role], scenario)
                continue
            normalized[role] = (static(report) if channel == "static" else
                                syscall(report, artifacts[role], scenario) if channel == "syscall" else packet(report))
        if retained:
            require(not normalized, "mixed dynamic receipt profiles")
            comparable = (set(retained) == set(ROLES) and all(v[2] for v in retained.values())
                          and retained["baseline"][1]["profile_sha256"] == retained["candidate"][1]["profile_sha256"])
            output[channel] = {"status": "scoped_observations" if comparable else "incomplete",
                               "delta": delta(retained["baseline"][0], retained["candidate"][0]) if comparable else None,
                               "observations": {r: v[0] for r, v in retained.items()},
                               "coverage": {r: v[1] for r, v in retained.items()}}
            continue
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
    if all_observed and not any("observations" in output[c] for c in ("syscall", "packet")) and output["static"]["coverage"]["baseline"]["scope"] in {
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
    mode.add_argument("--dynamic-report-sha256", help="expected digest of retained normalized dynamic report from stdin")
    parser.add_argument("--scenario-sha256", help="declared scenario digest for a receipt")
    parser.add_argument("--artifact-sha256", help="declared subject digest for an unattributed packet report")
    parser.add_argument("--role", choices=ROLES, help="role for an individual retained report")
    args = parser.parse_args()
    if bool(args.static_report_sha256 or args.dynamic_report_sha256) != bool(args.scenario_sha256) or (args.contract and args.role) or (args.artifact_sha256 and not args.dynamic_report_sha256):
        parser.error("receipt mode requires scenario digest; declared artifact only for packet summaries")
    try:
        if args.static_report_sha256:
            raw = sys.stdin.buffer.read(static_receipt.MAX_REPORT + 1)
            receipts = static_receipt.produce(decode(raw, static_receipt.MAX_REPORT), raw,
                                              args.static_report_sha256, args.scenario_sha256, args.role)
            result = {"schema_version": 1, "receipts": {"static": receipts}}
        elif args.dynamic_report_sha256:
            raw = sys.stdin.buffer.read(LIMIT + 1)
            receipts = dynamic_receipts(decode(raw), raw, args.dynamic_report_sha256,
                                        args.scenario_sha256, args.role, args.artifact_sha256)
            result = {"schema_version": 1, "receipts": receipts}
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
