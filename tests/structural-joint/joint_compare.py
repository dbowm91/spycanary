"""Compare normalized evidence for the one fixed benign fixture, never execute it."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys

LIMIT = 16384
SOURCE = "e74ad57ed0a613bf1b50c9a7817bbb53efc59f7de00699e0fc13a49bb13e9413"
FLOW = "ff4eb0384409b10fdd9c4a09684c2aaf864079d0d3910800091b46230b187be1"
HELPER = "62092f744c7d5314544df21fc4bf59ce5905274ca261752c48fc7d6dc4194a2c"
IMAGE = "60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a"
CLASSES = ["console_output", "file_close", "file_open", "file_read"]
NAMES = {"main", "read_demo", "relay_demo", "emit_demo"}


def sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def exact_keys(value, names):
    return isinstance(value, dict) and set(value) == set(names)


def demand(ok):
    if not ok:
        raise ValueError("incompatible evidence")


def compare(pair, runner_sha256):
    """An absent, incomplete or incompatible input never produces a delta."""
    refused = {"status": "incomplete_or_refused", "joint_delta": None,
               "data_transfer": "not_established"}
    try:
        demand(sha(runner_sha256) and exact_keys(pair, {"static", "runtime"}))
        static, runtime = pair["static"], pair["runtime"]
        demand(exact_keys(static, {"schema_version", "scope", "source_sha256", "collector",
                                   "baseline", "candidate", "same_imports", "reachable_delta",
                                   "negative_refusals", "artifact_execution", "runtime_behavior",
                                   "data_transfer"}))
        demand(type(static["schema_version"]) is int and static["schema_version"] == 1
               and static["scope"] == "fixed_branchless_named_direct_calls_from_main"
               and static["source_sha256"] == SOURCE and static["same_imports"] is True
               and static["reachable_delta"] == ["console_output"]
               and type(static["negative_refusals"]) is int and static["negative_refusals"] == 5
               and static["artifact_execution"] == "not_run"
               and static["runtime_behavior"] == "untested"
               and static["data_transfer"] == "not_established")
        collector = static["collector"]
        demand(exact_keys(collector, {"image_sha256", "objdump_sha256", "readelf_sha256",
                                     "compiler_sha256", "fixture_sha256", "helper_sha256"})
               and all(sha(v) for v in collector.values()) and collector["image_sha256"] == IMAGE
               and collector["fixture_sha256"] == FLOW and collector["helper_sha256"] == HELPER)
        demand(exact_keys(runtime, {"scope", "collector", "baseline", "candidate"})
               and runtime["scope"] == "fixed_benign_console_stdout_only")
        owner = runtime["collector"]
        demand(exact_keys(owner, {"image_sha256", "source_sha256", "runner_sha256", "python_sha256"})
               and all(sha(v) for v in owner.values()) and owner["image_sha256"] == IMAGE
               and owner["source_sha256"] == SOURCE and owner["runner_sha256"] == runner_sha256)
        results = {}
        for name in ("baseline", "candidate"):
            graph, obs = static[name], runtime[name]
            candidate = name == "candidate"
            demand(exact_keys(graph, {"artifact_sha256", "import_output_sha256", "function_output_sha256",
                                     "functions", "reachable_functions", "linked_direct_call_classes",
                                     "reachable_direct_call_classes"})
                   and sha(graph["artifact_sha256"]) and sha(graph["import_output_sha256"])
                   and exact_keys(graph["function_output_sha256"], NAMES)
                   and all(sha(v) for v in graph["function_output_sha256"].values())
                   and type(graph["functions"]) is int and graph["functions"] == 4
                   and type(graph["reachable_functions"]) is int
                   and graph["reachable_functions"] == (4 if candidate else 2)
                   and graph["linked_direct_call_classes"] == CLASSES
                   and graph["reachable_direct_call_classes"] == (CLASSES if candidate else CLASSES[1:]))
            demand(exact_keys(obs, {"coverage", "artifact_before_sha256", "artifact_after_sha256",
                                   "stdout_bytes", "marker_seen", "stderr_bytes", "exit_code"})
                   and obs["coverage"] == "complete"
                   and obs["artifact_before_sha256"] == graph["artifact_sha256"]
                   and obs["artifact_after_sha256"] == graph["artifact_sha256"]
                   and type(obs["stdout_bytes"]) is int and obs["stdout_bytes"] == (17 if candidate else 0)
                   and obs["marker_seen"] is candidate
                   and type(obs["stderr_bytes"]) is int and obs["stderr_bytes"] == 0
                   and type(obs["exit_code"]) is int and obs["exit_code"] == 0)
            results[name] = {"artifact_sha256": graph["artifact_sha256"],
                             "reachable_functions": graph["reachable_functions"],
                             "stdout_bytes": obs["stdout_bytes"], "marker_seen": obs["marker_seen"]}
        demand(results["baseline"]["artifact_sha256"] != results["candidate"]["artifact_sha256"])
        return {"status": "complete", "scope": runtime["scope"], "source_sha256": SOURCE,
                "static_collector": collector, "runtime_collector": owner,
                **results, "joint_delta": ["console_output"], "data_transfer": "not_established"}
    except (ValueError, TypeError, KeyError):
        return refused


def parse_record(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            demand(key not in result)
            result[key] = value
        return result
    demand(0 < len(raw) <= LIMIT)
    return json.loads(raw, object_pairs_hook=unique)


def controls(pair, runner_sha256):
    """Refuse alterations of the real captured pair, not another subject run."""
    alterations = [
        ("runtime", "candidate", "artifact_before_sha256", pair["static"]["baseline"]["artifact_sha256"]),
        ("runtime", "candidate", "artifact_after_sha256", pair["static"]["baseline"]["artifact_sha256"]),
        ("runtime", "collector", "image_sha256", "0" * 64),
        ("runtime", "collector", "source_sha256", "0" * 64),
        ("static", "collector", "fixture_sha256", "0" * 64),
        ("runtime", "collector", "runner_sha256", "0" * 64),
        ("runtime", "candidate", "coverage", "missing"),
        ("runtime", "candidate", "coverage", "timeout"),
        ("runtime", "candidate", "coverage", "truncated"),
        ("runtime", "candidate", "exit_code", 1),
        ("runtime", "candidate", "stdout_bytes", 0),
        ("runtime", "candidate", "marker_seen", False),
        ("runtime", "baseline", "stderr_bytes", 1),
    ]
    for scope, owner, field, value in alterations:
        altered = deepcopy(pair)
        altered[scope][owner][field] = value
        result = compare(altered, runner_sha256)
        demand(result["status"] == "incomplete_or_refused" and result["joint_delta"] is None)
    absent = deepcopy(pair)
    del absent["runtime"]["candidate"]
    demand(compare(absent, runner_sha256)["joint_delta"] is None)
    return len(alterations) + 1


def main():
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        pair = parse_record(raw)
        runner = hashlib.sha256(Path(__file__).with_name("joint_capture.py").read_bytes()).hexdigest()
        result = compare(pair, runner)
        if result["status"] == "complete":
            result["negative_refusals"] = controls(pair, runner)
    except (ValueError, TypeError, OSError, RecursionError):
        result = {"status": "incomplete_or_refused", "joint_delta": None, "data_transfer": "not_established"}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
