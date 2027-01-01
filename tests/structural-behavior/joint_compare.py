"""Compare bounded same-artifact static and runtime synthetic evidence."""
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
PIPELINE = HERE if (HERE / "behavior_compare.py").is_file() else HERE.parents[1] / "pipeline"
sys.path.insert(0, str(PIPELINE))
from behavior_compare import canonical, compare as compare_behavior, digest, policy_contract
from behavior_fixture import normalize, object_pairs

IMAGE = "60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a"
SOURCE = "577833ba07ea8fcb4047dbcb036280f9069978034243fc2c2ecd4eb6f1c0718d"
ANALYZER = "5fa87f171648c1d1c862b4a5469123ed11c247aa16fd351d100abb1d6d019238"
BASELINE = "0154e2067b8e3a24b263b8725684216b389804141130b3ad4b5d86ff5b496445"
HELPER = "62092f744c7d5314544df21fc4bf59ce5905274ca261752c48fc7d6dc4194a2c"
SCOPE = "declared_fixture_section_direct_cfg_possible_reach"
TRACE_SCOPE = "fixed_marker_open_read_and_refused_loopback_socket"
LIMIT = 32768
CLASSES = {"file_open", "file_read", "file_close", "console_output", "socket_create", "socket_connect"}
MARKER_CLASSES = {"synthetic_public_file", "synthetic_private_file"}
POLICY = {"expected_file_classes": ["synthetic_public_file"], "expected_connection_classes": []}
SCENARIO = digest({"argument": "startup", "scope": TRACE_SCOPE,
                   "private_marker_sha256": hashlib.sha256(b"Q").hexdigest(),
                   "public_marker_sha256": hashlib.sha256(b"P").hexdigest(),
                   "connection": "controlled_local_bound_without_listener"})


def require(ok):
    if not ok:
        raise ValueError("incompatible evidence")


def sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def exact(value, keys):
    return type(value) is dict and set(value) == set(keys)


def number(value, low, high):
    return type(value) is int and low <= value <= high


def classes(value, allowed):
    require(type(value) is list and len(value) <= len(allowed)
            and all(type(v) is str and v in allowed for v in value)
            and value == sorted(set(value)))
    return set(value)


def sha_file(path):
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    require(0 < len(raw) <= 1024 * 1024)
    return hashlib.sha256(raw).hexdigest()


def expected_files():
    sources = {"subject.c": HERE / "subject.c", "build.sh": HERE / "build.sh",
               "trace_fixture.py": HERE / "trace_fixture.py", "joint_capture.py": HERE / "joint_capture.py",
               "joint_compare.py": HERE / "joint_compare.py",
               "behavior_fixture.py": PIPELINE / "behavior_fixture.py",
               "behavior_compare.py": PIPELINE / "behavior_compare.py"}
    return {**{k: sha_file(p) for k, p in sources.items()},
            "analyzer_cfg.py": ANALYZER, "analyzer.py": BASELINE, "capture.py": HELPER}


def graph(value):
    require(exact(value, {"artifact_sha256", "code_output_sha256", "plt_output_sha256", "coverage",
                          "functions", "possible_functions", "possible_instructions", "linked_classes", "possible_classes"}))
    require(all(sha(value[k]) for k in ("artifact_sha256", "code_output_sha256", "plt_output_sha256")))
    c = value["coverage"]
    require(exact(c, {"status", "scope", "section_bytes", "instructions", "cfg_edges"})
            and c["status"] == "complete" and c["scope"] == SCOPE
            and number(c["section_bytes"], 1, 65536) and number(c["instructions"], 1, 4096)
            and number(c["cfg_edges"], 0, 8192))
    require(number(value["functions"], 1, 64) and number(value["possible_functions"], 1, value["functions"])
            and number(value["possible_instructions"], 1, c["instructions"]))
    linked = classes(value["linked_classes"], CLASSES)
    possible = classes(value["possible_classes"], CLASSES)
    require(possible <= linked)
    return linked, possible


def compare(doc, files):
    refused = {"status": "incomplete_or_refused", "possible_delta": None,
               "observed_delta": None, "observed_open_delta": None, "observed_socket_create_delta": None,
               "policy_deviation_delta": None, "data_transfer": "not_established"}
    try:
        require(exact(doc, {"schema_version", "scope", "collector", "static", "runtime", "behavior"})
                and type(doc["schema_version"]) is int and doc["schema_version"] == 1 and doc["scope"] == TRACE_SCOPE)
        collector = doc["collector"]
        require(exact(collector, {"image_sha256", "files", "tools", "artifact_manifest_sha256"})
                and collector["image_sha256"] == IMAGE and collector["files"] == files
                and all(sha(v) for v in files.values()) and files["subject.c"] == SOURCE
                and files["analyzer_cfg.py"] == ANALYZER and files["analyzer.py"] == BASELINE and files["capture.py"] == HELPER
                and exact(collector["tools"], {"compiler", "objdump", "strace", "python"})
                and all(sha(v) for v in collector["tools"].values()) and sha(collector["artifact_manifest_sha256"]))
        static = doc["static"]
        require(exact(static, {"schema_version", "scope", "status", "baseline", "candidate", "possible_delta",
                               "artifact_execution", "path_feasibility", "data_transfer"})
                and type(static["schema_version"]) is int and static["schema_version"] == 2 and static["scope"] == SCOPE
                and static["status"] == "complete" and static["artifact_execution"] == "not_run"
                and static["path_feasibility"] == static["data_transfer"] == "not_established")
        left, a = graph(static["baseline"])
        right, b = graph(static["candidate"])
        require(left == right and static["possible_delta"] == {"added": sorted(b-a), "removed": sorted(a-b)})
        require(static["baseline"]["artifact_sha256"] != static["candidate"]["artifact_sha256"])
        manifest = "".join(static[role]["artifact_sha256"] + "  " + role + "\n" for role in ("baseline", "candidate"))
        require(hashlib.sha256(manifest.encode("ascii")).hexdigest() == collector["artifact_manifest_sha256"])
        runtime, behavior = doc["runtime"], doc["behavior"]
        require(exact(runtime, {"baseline", "candidate"}) and
                exact(behavior, {"schema_version", "source_kind", "policy", "baseline", "candidate"})
                and behavior["policy"] == POLICY)
        for role, artifact_graph in (("baseline", static["baseline"]), ("candidate", static["candidate"])):
            artifact = artifact_graph["artifact_sha256"]
            obs, arm = runtime[role], behavior[role]
            require(exact(obs, {"artifact_before_sha256", "artifact_after_sha256", "trace_sha256", "fixture_sha256",
                                "marker_open_classes", "socket_creates", "connection_attempts", "observed_send_bytes",
                                "exit_code", "stdout_bytes", "stderr_bytes", "coverage"}))
            require(obs["artifact_before_sha256"] == artifact == obs["artifact_after_sha256"] == arm["artifact_sha256"]
                    and sha(obs["trace_sha256"]) and sha(obs["fixture_sha256"])
                    and all(number(obs[k], 0, 0) for k in ("observed_send_bytes", "exit_code", "stdout_bytes", "stderr_bytes"))
                    and obs["coverage"] == "complete" and arm["scenario_sha256"] == SCENARIO
                    and arm["collector_sha256"] == digest(collector))
            require(arm["coverage"] == {"status": "complete", "channels": ["process", "file_read", "connect"], "lost_events": 0})
            normalized = normalize(canonical(arm["fixture"]))
            require(normalized["fixture_sha256"] == obs["fixture_sha256"])
            events = normalized["events"]
            require(events[0] == {"seq": 1, "kind": "process_start", "process": 1, "parent": None}
                    and events[-1] == {"seq": len(events), "kind": "process_exit", "process": 1})
            require(all(e["kind"] in {"file_read", "connect"} and e["process"] == 1 for e in events[1:-1]))
            reads = [e for e in events if e["kind"] == "file_read"]
            connections = [e for e in events if e["kind"] == "connect"]
            require(1 <= len(reads) <= 16
                    and all(e["category"] in MARKER_CLASSES and e["outcome"] == "succeeded" and e["bytes_read"] == 1 for e in reads)
                    and obs["marker_open_classes"] == sorted(e["category"] for e in reads)
                    and number(obs["socket_creates"], 0, 16) and number(obs["connection_attempts"], 0, 16)
                    and obs["socket_creates"] == obs["connection_attempts"] == len(connections)
                    and all(e["endpoint"] == "controlled_local" and e["outcome"] == "failed" for e in connections))
            possible = set(artifact_graph["possible_classes"])
            require({"file_open", "file_read", "file_close"} <= possible)
            if connections:
                require({"socket_create", "socket_connect"} <= possible)
        require(runtime["baseline"]["trace_sha256"] != runtime["candidate"]["trace_sha256"])
        left_open = Counter(runtime["baseline"]["marker_open_classes"])
        right_open = Counter(runtime["candidate"]["marker_open_classes"])
        open_delta = {k: right_open[k] - left_open[k] for k in sorted(left_open.keys() | right_open.keys())
                      if right_open[k] != left_open[k]}
        report = compare_behavior(canonical(behavior))
        require(report["count_delta"] is not None and report["policy_deviation_delta"] is not None
                and report["data_transfer"] == "not_established")
        return {"status": "complete", "scope": TRACE_SCOPE, "linked_classes": sorted(left),
                "possible_delta": static["possible_delta"], "observed_delta": report["count_delta"],
                "observed_open_delta": open_delta,
                "observed_socket_create_delta": runtime["candidate"]["socket_creates"] - runtime["baseline"]["socket_creates"],
                "policy_deviation_delta": report["policy_deviation_delta"],
                "temporal_lead_count": report["candidate"]["temporal_lead_count"],
                "artifact_sha256": {role: static[role]["artifact_sha256"] for role in ("baseline", "candidate")},
                "trace_sha256": {role: runtime[role]["trace_sha256"] for role in ("baseline", "candidate")},
                "path_feasibility": "not_established", "data_transfer": "not_established"}
    except (ValueError, KeyError, TypeError, RecursionError, IndexError, OverflowError):
        return refused


def oracle(result):
    # This is the fixed matched fixture's acceptance oracle, not the detector.
    require(result["status"] == "complete"
            and result["possible_delta"] == {"added": ["socket_connect", "socket_create"], "removed": []}
            and result["observed_delta"] == {"connect:controlled_local:failed": 1,
                "file_read:synthetic_private_file:succeeded": 1, "file_read:synthetic_public_file:succeeded": -1}
            and result["policy_deviation_delta"] == {"connect:controlled_local:failed": 1,
                "file_read:synthetic_private_file:succeeded": 1}
            and result["observed_open_delta"] == {"synthetic_private_file": 1, "synthetic_public_file": -1}
            and result["observed_socket_create_delta"] == 1
            and result["temporal_lead_count"] == 1)


def negatives(doc, files):
    mutations = [
        (("runtime", "candidate", "artifact_before_sha256"), doc["static"]["baseline"]["artifact_sha256"]),
        (("runtime", "candidate", "artifact_after_sha256"), doc["static"]["baseline"]["artifact_sha256"]),
        (("runtime", "candidate", "coverage"), "truncated"),
        (("runtime", "baseline", "coverage"), "timeout"),
        (("runtime", "candidate", "fixture_sha256"), "0"*64),
        (("runtime", "candidate", "trace_sha256"), doc["runtime"]["baseline"]["trace_sha256"]),
        (("runtime", "candidate", "socket_creates"), 0),
        (("runtime", "candidate", "observed_send_bytes"), 1),
        (("runtime", "candidate", "stderr_bytes"), 1),
        (("runtime", "candidate", "exit_code"), 1),
        (("runtime", "candidate", "marker_open_classes"), ["synthetic_public_file"]),
        (("behavior", "candidate", "scenario_sha256"), "0"*64),
        (("behavior", "candidate", "collector_sha256"), "0"*64),
        (("behavior", "candidate", "coverage", "lost_events"), 1),
        (("behavior", "candidate", "coverage", "channels"), ["process", "file_read"]),
        (("collector", "image_sha256"), "0"*64),
        (("collector", "artifact_manifest_sha256"), "0"*64),
        (("collector", "files", "subject.c"), "0"*64),
        (("static", "candidate", "coverage", "status"), "incomplete"),
        (("static", "possible_delta"), {"added": [], "removed": []}),
    ]
    for path, replacement in mutations:
        changed = deepcopy(doc)
        owner = changed
        for key in path[:-1]:
            owner = owner[key]
        owner[path[-1]] = replacement
        result = compare(changed, files)
        require(result["status"] == "incomplete_or_refused" and result["possible_delta"] is None
                and result["observed_delta"] is None and result["observed_open_delta"] is None
                and result["observed_socket_create_delta"] is None and result["policy_deviation_delta"] is None)
    missing = deepcopy(doc)
    del missing["runtime"]["candidate"]
    require(compare(missing, files)["observed_delta"] is None)
    return len(mutations) + 1


def main():
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        require(0 < len(raw) <= LIMIT)
        doc = json.loads(raw, object_pairs_hook=object_pairs)
        files = expected_files()
        result = compare(doc, files)
        oracle(result)
        result["negative_refusals"] = negatives(doc, files)
    except (ValueError, TypeError, KeyError, OSError, RecursionError, UnicodeError):
        print(json.dumps({"status": "incomplete_or_refused", "possible_delta": None,
                          "observed_delta": None, "observed_open_delta": None, "observed_socket_create_delta": None,
               "policy_deviation_delta": None, "data_transfer": "not_established"}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
