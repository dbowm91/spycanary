#!/usr/bin/env python3
"""Run the frozen CFG analyzer against the declared self-authored fixtures."""
import importlib.util
import json
import os
from pathlib import Path
import re
import resource

spec = importlib.util.spec_from_file_location("analyzer_cfg", Path(__file__).with_name("analyzer_cfg.py"))
analyzer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyzer)
capture = analyzer.capture

ROOT = Path("/opt/structural")
ANALYZER = "5fa87f171648c1d1c862b4a5469123ed11c247aa16fd351d100abb1d6d019238"
BASELINE = "0154e2067b8e3a24b263b8725684216b389804141130b3ad4b5d86ff5b496445"
HELPER = "62092f744c7d5314544df21fc4bf59ce5905274ca261752c48fc7d6dc4194a2c"
BASENAME = re.compile(r"[a-z][a-z0-9_]{0,39}")
SOURCE_NAME = re.compile(r"[a-z][a-z0-9_]{0,39}\.(?:c|S)")
LIMIT = 32768


def unique(pairs):
    result = {}
    for key, value in pairs:
        capture.require(key not in result, "duplicate_input")
        result[key] = value
    return result


def load_inputs(path):
    with path.open("rb") as stream:
        raw = stream.read(8193)
    capture.require(0 < len(raw) <= 8192, "input_bound")
    inputs = json.loads(raw, object_pairs_hook=unique)
    capture.require(isinstance(inputs, dict) and set(inputs) == {"subjects", "cases"}, "input_shape")
    subjects, cases = inputs["subjects"], inputs["cases"]
    capture.require(isinstance(subjects, dict) and 0 < len(subjects) <= 32, "subject_bound")
    for name, sources in subjects.items():
        capture.require(BASENAME.fullmatch(name) and isinstance(sources, list)
                        and 0 < len(sources) <= 8
                        and all(isinstance(v, str) and SOURCE_NAME.fullmatch(v) for v in sources)
                        and len(sources) == len(set(sources)), "source_shape")
    capture.require(isinstance(cases, list) and 0 < len(cases) <= 16, "case_bound")
    names = set()
    for record in cases:
        capture.require(isinstance(record, dict) and set(record) == {"id", "baseline", "candidate"}
                        and all(isinstance(v, str) and BASENAME.fullmatch(v) for v in record.values())
                        and record["id"] not in names, "case_shape")
        capture.require(record["baseline"] in subjects and record["candidate"] in subjects, "subject_unknown")
        names.add(record["id"])
    return subjects, cases


def collect(root, image_sha256=None):
    capture.require(capture.digest(Path(analyzer.__file__)) == ANALYZER
                    and capture.digest(Path(analyzer.base.__file__)) == BASELINE
                    and capture.digest(Path(capture.__file__)) == HELPER, "frozen_identity")
    subjects, inputs = load_inputs(root / "inputs.json")
    results = {}
    for item in inputs:
        a, b = [root / "bin" / item[role] for role in ("baseline", "candidate")]
        capture.require(not os.access(a, os.X_OK) and not os.access(b, os.X_OK), "executable_subject")
        source = {role: {name: capture.digest(root / "sources" / name)
                         for name in subjects[item[role]]} for role in ("baseline", "candidate")}
        identities = {role: capture.digest(path) for role, path in (("baseline", a), ("candidate", b))}
        result = analyzer.compare(a, b)
        capture.require(identities == {role: capture.digest(path) for role, path in
                                      (("baseline", a), ("candidate", b))}, "artifact_changed")
        if result["status"] == "complete":
            capture.require(all(result[r]["artifact_sha256"] == identities[r] for r in identities),
                            "artifact_identity")
        results[item["id"]] = {"source_sha256": source, "artifact_sha256": identities, **result}
    return {"schema_version": 2, "collector": {
                "analyzer_sha256": ANALYZER, "baseline_sha256": BASELINE, "helper_sha256": HELPER,
                "runner_sha256": capture.digest(Path(__file__)),
                "image_sha256": image_sha256,
                "objdump_sha256": capture.digest(analyzer.base.TOOL.resolve()),
                "compiler_sha256": capture.digest(capture.COMPILER.resolve()),
                "inputs_sha256": capture.digest(root / "inputs.json"),
                "build_sha256": capture.digest(root / "build.sh"),
            }, "limits": analyzer.LIMITS, "results": results}


def main():
    capture.require(os.uname().machine == "x86_64" and os.geteuid() != 0, "unsupported_runtime")
    capture.require(Path("/proc/net/route").read_text().count("\n") == 1, "route_present")
    capture.require(set(os.listdir("/sys/class/net")) == {"lo"}, "interface_present")
    status = Path("/proc/self/status").read_text()
    capture.require(re.search(r"^CapEff:\s+0+$", status, re.M) is not None, "capability_present")
    capture.require(re.search(r"^NoNewPrivs:\s+1$", status, re.M) is not None, "privilege_guard")
    capture.require(os.statvfs(ROOT).f_flag & os.ST_RDONLY, "writable_root")
    resource.setrlimit(resource.RLIMIT_FSIZE, (capture.LIMIT, capture.LIMIT))
    capture.require(capture.run_tool([str(analyzer.base.TOOL), "--version"]).startswith(b"GNU objdump")
                    and capture.run_tool([str(capture.COMPILER), "--version"]).startswith(b"gcc"),
                    "unexpected_tool")
    out = json.dumps(collect(ROOT, capture.IMAGE.removeprefix("sha256:")), sort_keys=True)
    capture.require(len(out.encode()) <= LIMIT, "record_bound")
    print(out)


if __name__ == "__main__":
    try:
        main()
    except (capture.Refusal, OSError, ValueError):
        raise SystemExit("synthetic evidence refused") from None
