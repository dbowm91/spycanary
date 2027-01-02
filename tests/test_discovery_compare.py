import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


class DiscoveryCompare(unittest.TestCase):
    def test_static_only_missing_channels_and_pin_mismatch(self):
        artifacts = {"baseline": "a" * 64, "candidate": "b" * 64}
        scenario = "c" * 64
        receipts = {"static": {role: {"artifact_sha256": artifact, "scenario_sha256": scenario,
                                     "report": {"source_sha256": "d" * 64, "collector_sha256": None,
                                                "scope": "direct_symbolized_calls_in_declared_function",
                                                "direct_named_call_sites": 1 if role == "baseline" else 2}}
                               for role, artifact in artifacts.items()}}
        contract = {"schema_version": 1, "source_kind": "reconstructed_sanitized_metadata",
                    "artifact_sha256": artifacts, "scenario_sha256": scenario,
                    "receipt_sha256": {channel: {role: hashlib.sha256(canonical(receipts[channel][role])).hexdigest()
                                                  if channel in receipts else None for role in artifacts}
                                       for channel in ("static", "syscall", "packet")}}
        envelope = {"schema_version": 1, "receipts": receipts}
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "contract.json"
            path.write_bytes(canonical(contract))
            argv = [sys.executable, str(ROOT / "pipeline/discovery_compare.py"), "--contract", str(path)]
            result = json.loads(subprocess.run(argv, input=canonical(envelope), capture_output=True,
                                               check=True, timeout=10).stdout)
            self.assertEqual(result["channels"]["static"]["delta"], {"direct_named_call_sites": 1})
            self.assertEqual(result["channels"]["syscall"], {"status": "incomplete", "delta": None})
            self.assertIsNone(result["discovery_lead"])
            self.assertEqual(result["privacy_verdict"], "not_established")
            receipts["static"]["candidate"]["report"]["direct_named_call_sites"] = 3
            refused = subprocess.run(argv, input=canonical(envelope), capture_output=True, timeout=10)
            self.assertEqual(refused.returncode, 1)
            self.assertIsNone(json.loads(refused.stdout)["discovery_lead"])

    def test_retained_reports_share_the_existing_contract(self):
        scenario = "c" * 64
        tool = "d" * 64
        artifact = {"baseline": "a" * 64, "candidate": "b" * 64}
        def capa(role, n):
            return {"artifact_sha256": artifact[role], "tool_sha256": tool,
                    "native_format": "pe", "coverage": "analyzer_completed", "reason": None,
                    "limitations": [], "runtime_behavior": "untested", "data_transfer": "not_established",
                    "findings": [{"rule": "generic file write", "namespace": "host-interaction/file-system/write", "matches": n}]}

        argv = [sys.executable, str(ROOT / "pipeline/discovery_compare.py")]
        def produce(doc, pin=None):
            raw = canonical(doc)
            return subprocess.run(argv + ["--scenario-sha256", scenario, "--static-report-sha256",
                                          pin or hashlib.sha256(raw).hexdigest()], input=raw,
                                  capture_output=True, timeout=10)

        report = {"schema_version": 1, "analyzer": "capa", "version": "10.0.0", "backend": "vivisect",
                  "baseline": capa("baseline", 1), "candidate": capa("candidate", 2)}
        result = produce(report)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(produce(report, "0" * 64).returncode, 1)
        receipts = json.loads(result.stdout)["receipts"]["static"]
        with tempfile.TemporaryDirectory() as d:
            def compare(receipts, artifacts):
                contract = {"schema_version": 1, "source_kind": "analyst_declared", "artifact_sha256": artifacts,
                            "scenario_sha256": scenario, "receipt_sha256": {channel: {
                                role: hashlib.sha256(canonical(receipts[role])).hexdigest() if channel == "static" and role in receipts else None
                                for role in artifacts} for channel in ("static", "syscall", "packet")}}
                path = Path(d) / "contract.json"
                path.write_bytes(canonical(contract))
                result = subprocess.run(argv + ["--contract", str(path)], input=canonical({"schema_version": 1, "receipts": {"static": receipts}}),
                                        capture_output=True, timeout=10)
                return result.returncode, json.loads(result.stdout)
            code, result = compare(receipts, artifact)
            self.assertEqual(code, 0)
            self.assertEqual(result["channels"]["static"]["delta"], {"capability_match_locations": 1, "file_write_match_locations": 1})
            self.assertIsNone(result["discovery_lead"])
            report["candidate"].pop("native_format")
            mixed = json.loads(produce(report).stdout)["receipts"]["static"]
            code, result = compare(mixed, artifact)
            self.assertEqual(code, 0)
            self.assertIsNone(result["channels"]["static"]["delta"])

            # A router report has candidate-only new-leaf evidence, including aliases
            # and an unsupported changed component; a baseline scan is not implied.
            leaf = "e" * 64
            def row(n, physical, sha):
                return {"id": n, "physical_id": physical, "parent_id": 0 if n else None, "sha256": sha}
            def inventory(rows):
                return {"schema": 1, "profile": "stream-xz-v1", "components": rows,
                        "coverage": [{"container": 0, "complete": True}]}
            evidence = capa("candidate", 2)
            evidence["artifact_sha256"] = leaf
            package = {"schema_version": 1, "profile": "changed_leaf_static_v1", "runtime_behavior": "untested",
                       "data_transfer": "not_established", "whole_artifact_coverage": "not_established",
                       "baseline": inventory([row(0, 0, artifact["baseline"]), row(1, 1, "f" * 64)]),
                       "candidate": inventory([row(0, 0, artifact["candidate"]), row(1, 1, leaf),
                                               row(2, 1, leaf), row(3, 3, "1" * 64)]),
                       "changed_leaf_analysis": [{"component_sha256": leaf, "component_ids": [1, 2], "route": "capa",
                                                  "status": "analyzer_completed", "evidence": evidence},
                                                 {"component_sha256": "1" * 64, "component_ids": [3], "route": None,
                                                  "status": "unrouted", "evidence": None}]}
            candidate = json.loads(produce(package).stdout)["receipts"]["static"]
            code, result = compare(candidate, artifact)
            self.assertEqual(code, 0)
            static = result["channels"]["static"]
            self.assertIsNone(static["delta"])
            counts = static["observations"]["candidate"]
            self.assertEqual(counts["changed_leaf_digests"], 2)
            self.assertEqual(counts["changed_leaf_additional_references"], 1)
            self.assertEqual(counts["unknown_changed_leaf_digests"], 1)
            self.assertEqual(counts["file_write_match_locations"], 2)
            self.assertNotIn("direct_named_call_sites", counts)
            self.assertNotIn("baseline", static["observations"])
            self.assertIsNone(result["discovery_lead"])
            self.assertEqual(compare(candidate, {**artifact, "baseline": "0" * 64})[0], 1)
            package["changed_leaf_analysis"][0]["component_ids"] = [1]
            self.assertEqual(produce(package).returncode, 1)

    def test_retained_dynamic_outcomes_and_independent_packet_scope(self):
        from test_behavior_compare import fixture, MOD
        doc = fixture()
        doc["candidate"]["fixture"]["events"][2].update(endpoint="nonlocal_denied", outcome="denied")
        scenario = doc["baseline"]["scenario_sha256"]
        artifacts = {r: doc[r]["artifact_sha256"] for r in ("baseline", "candidate")}
        argv = [sys.executable, str(ROOT / "pipeline/discovery_compare.py")]

        def produce(report, *options, pin=None):
            raw = canonical(report)
            return subprocess.run(argv + ["--dynamic-report-sha256", pin or hashlib.sha256(raw).hexdigest(),
                                          "--scenario-sha256", scenario, *options], input=raw, capture_output=True, timeout=10)

        def compare(receipts):
            contract = {"schema_version": 1, "source_kind": "analyst_declared", "artifact_sha256": artifacts,
                        "scenario_sha256": scenario, "receipt_sha256": {channel: {role:
                            hashlib.sha256(canonical(receipts[channel][role])).hexdigest() if role in receipts.get(channel, {}) else None
                            for role in artifacts} for channel in ("static", "syscall", "packet")}}
            with tempfile.TemporaryDirectory() as d:
                path = Path(d) / "contract.json"
                path.write_bytes(canonical(contract))
                return json.loads(subprocess.run(argv + ["--contract", str(path)], input=canonical({"schema_version": 1, "receipts": receipts}),
                                                 capture_output=True, check=True, timeout=10).stdout)

        summary = MOD.compare(canonical(doc))
        self.assertEqual(produce(summary, pin="0" * 64).returncode, 1)
        receipts = json.loads(produce(summary).stdout)["receipts"]
        result = compare(receipts)
        self.assertEqual(result["channels"]["syscall"]["delta"]["connect:nonlocal_denied:denied"], 1)
        self.assertEqual(result["channels"]["syscall"]["delta"]["connect:controlled_local:succeeded"], -1)
        packet = {"schema_version": 1, "source_kind": "offline_packet_capture", "capture_sha256": "f" * 64,
                  "collector": {"tool": "tcpdump", "version": "4.99.1", "libpcap_version": "1.10.1"},
                  "coverage": {"packets": 1, "decoded_tcp_udp_packets": 1, "unclassified_packets": 0,
                               "snapshot_truncated_packets": 0, "link_type": "ethernet", "decoder_status": "all_packet_lines_classified",
                               "capture_loss": "unknown", "process_attribution": "not_established", "ipv4_tcp_flag_filter_status": "parsed"},
                  "observations": [{"family": "ip", "protocol": "tcp", "endpoint_classes": ["documentation", "documentation"],
                                    "service_port_hint": "web_tls_or_quic_port_443", "packets": 1, "distinct_bidirectional_flows": 1}],
                  "ipv4_tcp_flag_packets": {"syn_without_ack": 0, "syn_with_ack": 1, "reset": 0},
                  **dict.fromkeys(("connection_outcome", "dns_resolution", "data_transfer", "privacy_verdict"), "not_established")}
        opts = ["--role", "candidate", "--artifact-sha256", artifacts["candidate"]]
        self.assertEqual(produce(packet).returncode, 1)
        receipts.update(json.loads(produce(packet, *opts).stdout)["receipts"])
        result = compare(receipts)
        self.assertEqual(result["channels"]["packet"]["observations"]["candidate"]["syn_with_ack"], 1)
        self.assertIsNone(result["channels"]["packet"]["delta"])
        self.assertEqual(result["channels"]["packet"]["coverage"]["candidate"]["attribution"], "capture_scope_only")
        self.assertIsNone(result["discovery_lead"])
        self.assertEqual(result["data_transfer"], "not_established")
        doc["candidate"]["coverage"].update(status="incomplete", lost_events=1)
        receipts = json.loads(produce(MOD.compare(canonical(doc))).stdout)["receipts"]
        self.assertIsNone(compare(receipts)["channels"]["syscall"]["delta"])

    def test_local_preview_uses_exact_record_and_receipt_pins_without_enabling_queue(self):
        import base64
        from test_behavior_compare import fixture, MOD
        from public_audit import canonical as record_bytes, write_data, REGISTRY
        from discovery_compare import dynamic_receipts
        doc = fixture()
        doc["candidate"]["fixture"]["events"][1]["category"] = "synthetic_private_file"
        doc["candidate"]["fixture"]["events"][2].update(endpoint="nonlocal_denied", outcome="denied")
        artifact = {r: doc[r]["artifact_sha256"] for r in ("baseline", "candidate")}
        scenario = doc["baseline"]["scenario_sha256"]
        summary = MOD.compare(canonical(doc))
        raw = canonical(summary)
        receipts = dynamic_receipts(summary, raw, hashlib.sha256(raw).hexdigest(), scenario, None, None)
        contract = {"schema_version": 1, "source_kind": "analyst_declared", "artifact_sha256": artifact,
                    "scenario_sha256": scenario, "receipt_sha256": {channel: {role:
                        hashlib.sha256(canonical(receipts[channel][role])).hexdigest() if role in receipts.get(channel, {}) else None
                        for role in artifact} for channel in ("static", "syscall", "packet")}}
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            rows, pins = {}, {}
            for role, version in (("baseline", "1.0.0"), ("candidate", "1.1.0")):
                row = {"schema_version": 1, "artifact_id": "fictional-discovery-demo", "version": version,
                       "package": "fictional-discovery-demo", "os": "linux", "cpu": "x64",
                       "source_url": REGISTRY + "fictional-discovery-demo/-/fictional-discovery-demo-" + version + ".tgz",
                       "archive_sha256": artifact[role], "artifact_sha256": artifact[role], "report_sha256": "a" * 64,
                       "registry_integrity": "sha512-" + base64.b64encode(bytes(64)).decode(),
                       "scope": "verified-tgz-all-regular-members", "scanner_version": "1", "ruleset_version": "1",
                       "limits_sha256": "e" * 64, "released_at": None, "release_source_url": None,
                       "scanned_at": "2026-01-01T00:00:00Z", "coverage": {"complete": True, "scanned_files": 1,
                           "scanned_bytes": 12, "skipped_count": 0}, "observations": []}
                blob = record_bytes(row)
                pins[role] = hashlib.sha256(blob).hexdigest()
                rows[row["artifact_id"] + "--" + version + ".json"] = (row, blob)
            write_data(root / "data", rows, {})
            (root / "contract.json").write_bytes(canonical(contract))
            (root / "receipts.json").write_bytes(canonical({"schema_version": 1, "receipts": receipts}))
            args = [sys.executable, str(ROOT / "pipeline/discovery_preview.py"), "--synthetic-preview",
                    "--data", str(root / "data"), "--contract", str(root / "contract.json"),
                    "--receipts", str(root / "receipts.json"), "--review-profile", "local-fixture",
                    "--baseline-record-sha256", pins["baseline"], "--candidate-record-sha256"]
            result = subprocess.run(args + [pins["candidate"], "--output", str(root / "preview")],
                                    capture_output=True, check=True, timeout=10)
            queue = json.loads(result.stdout)
            self.assertFalse(queue["enabled"])
            self.assertEqual(queue["job_count"], 0)
            self.assertEqual(queue["proposed_selection"]["record_sha256"], pins["candidate"])
            self.assertIsNotNone(queue["would_be_job_id"])
            html = (root / "preview/index.html").read_text()
            self.assertIn("SYNTHETIC DEMONSTRATION", html)
            self.assertIn("Review recommended", html)
            self.assertIn("Likelihood: not assessed", html)
            self.assertIn("Not comparable", html)
            for path in (root / "preview/receipts").glob("*.json"):
                self.assertIn(path.name, html)
                self.assertEqual(path.stem, hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertFalse((root / "preview/api").exists())
            rejected = subprocess.run(args + ["0" * 64, "--output", str(root / "refused")],
                                      capture_output=True, timeout=10)
            self.assertEqual(rejected.returncode, 1)
            self.assertFalse((root / "refused").exists())


if __name__ == "__main__":
    unittest.main()
