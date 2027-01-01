"""Validate same-scenario synthetic file-write evidence and compare frozen cases."""
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import trace_writes as detector

IMAGE = "60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a"
DETECTOR = "f0b2bedbb8360276f97cf635aaf1b6b86211f13b20e6e8681696ba8eacf140a8"
CORPUS = "49e962fa9c2604d5161f8ef75e71560e9925c5047620a349554c43d1e3d2eb0c"
ORACLE = "f9c85227cbaeca801eb76b50d7b3eb4f310720fbfcc256fe9b4c705a573455c5"
REFUSAL_ORACLE = "ba3249058ffcfa448870b75cbdaa0cf0a7059ca49567cc960b4606ef01e93e5b"
LIMIT = 65536
INITIAL = {"public_marker": b"P", "project_marker": b"J", "private_marker": b"Q",
           "private_readonly_marker": b"R"}
SCENARIO = detector.digest({"scope": detector.SCOPE, "argument": [],
    "marker_initial_sha256": {k: hashlib.sha256(v).hexdigest() for k,v in INITIAL.items()},
    "policy": detector.POLICY})
RO = {"public_marker", "private_readonly_marker"}


def require(ok):
    if not ok:
        raise ValueError("incompatible synthetic evidence")


def exact(value, keys):
    return type(value) is dict and set(value) == set(keys)


def sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def sha_file(path, bound=16*1024*1024):
    require(path.is_file() and not path.is_symlink())
    h = hashlib.sha256()
    count = 0
    with path.open("rb") as stream:
        while block := stream.read(65536):
            count += len(block)
            require(count <= bound)
            h.update(block)
    require(count > 0)
    return h.hexdigest()


def unique(pairs):
    result = {}
    for k,v in pairs:
        require(k not in result)
        result[k] = v
    return result


def json_file(path, limit=LIMIT):
    with path.open("rb") as stream:
        raw = stream.read(limit+1)
    require(0 < len(raw) <= limit)
    return json.loads(raw, object_pairs_hook=unique)


def corpus(root=HERE):
    require(sha_file(root / "trace_writes.py", 1024*1024) == DETECTOR
            and sha_file(root / "corpus.json", LIMIT) == CORPUS)
    doc = json_file(root / "corpus.json")
    require(exact(doc, {"schema_version", "source_files", "subjects", "pairs"})
            and type(doc["schema_version"]) is int and doc["schema_version"] == 1)
    source, subjects, pairs = doc["source_files"], doc["subjects"], doc["pairs"]
    require(type(subjects) is list and 2 <= len(subjects) <= 12
            and all(type(v) is str and detector.SUBJECT.fullmatch(v) for v in subjects)
            and subjects == sorted(set(subjects)))
    require(type(source) is dict and set(source) == {n+".c" for n in subjects}|{"common.h"}
            and set(p.name for p in (root/"subjects").iterdir()) == set(source)
            and all(sha(v) and sha_file(root/"subjects"/k, 65536) == v for k,v in source.items()))
    require(type(pairs) is list and 1 <= len(pairs) <= 12)
    seen=set()
    for pair in pairs:
        require(exact(pair, {"id", "baseline", "candidate"})
                and type(pair["id"]) is str and detector.SUBJECT.fullmatch(pair["id"])
                and pair["id"] not in seen and pair["baseline"] in subjects and pair["candidate"] in subjects
                and pair["baseline"] != pair["candidate"])
        seen.add(pair["id"])
    return doc


def identities(root=HERE):
    return {name: sha_file(root/name, 1024*1024) for name in
            ("trace_writes.py", "verify.py", "capture.py", "build.py", "corpus.json", "Dockerfile")}


def initial_snapshot():
    return {slot: {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)} for slot,raw in INITIAL.items()}


def null_pair():
    return {"status": "incomplete_or_refused", "count_delta": None,
            "policy_deviation_delta": None, "changed_file_delta": None}


def observation(obs, artifact):
    require(exact(obs, {"artifact_before_sha256","artifact_after_sha256","trace_sha256",
                        "event_sha256","events","coverage","reason","before","after",
                        "exit_code","stdout_bytes","stderr_bytes"}))
    require(obs["artifact_before_sha256"] == artifact == obs["artifact_after_sha256"]
            and sha(obs["trace_sha256"])
            and all(type(obs[k]) is int and obs[k] == 0 for k in ("exit_code","stdout_bytes","stderr_bytes"))
            and obs["before"] == initial_snapshot() and exact(obs["after"], INITIAL))
    for v in list(obs["before"].values()) + list(obs["after"].values()):
        require(exact(v, {"sha256", "size"}) and sha(v["sha256"]) and type(v["size"]) is int and 0 <= v["size"] <= 64)
    changed = {slot for slot in INITIAL if obs["before"][slot] != obs["after"][slot]}
    require(not changed & RO)
    if obs["coverage"] == "unsupported":
        require(not changed and obs["events"] is None and obs["event_sha256"] is None and type(obs["reason"]) is str
                and obs["reason"] in {"unsupported_or_incomplete_trace","unclassified_other","unclassified_openat",
                    "unclassified_read","unclassified_write","unclassified_pread64","unclassified_close",
                    "unclassified_exit_group","root_identity","unexpected_process","unsupported_open_flags",
                    "unclassified_open","loader_scope","descriptor_scope","readonly_scope","unclassified_open_result",
                    "io_bound","open_intent_mismatch","incomplete_lifecycle","event_bound"})
        return None
    require(obs["coverage"] == "complete" and obs["reason"] is None
            and obs["event_sha256"] == detector.digest(obs["events"]))
    report = detector.summary(obs["events"])
    require(changed <= set(report["possible_effect_slots"]))
    # Successful truncation followed by no positive write must leave zero
    # bytes. A successful write need not change the digest if bytes agree.
    for slot in INITIAL:
        last_truncate = -1
        for i,e in enumerate(obs["events"]):
            if e.get("slot") == slot and e["kind"] == "file_open" and e["truncate"] and e["outcome"] == "opened":
                last_truncate = i
        if last_truncate >= 0 and not any(e.get("slot") == slot and e["kind"] == "file_write" and e["bytes_count"] > 0
                                         for e in obs["events"][last_truncate+1:]):
            require(obs["after"][slot]["size"] == 0)
    return {**report, "changed_classes": dict(Counter(detector.SLOTS[k] for k in changed))}


def compare(record, manifest, files):
    require(exact(record, {"schema_version","scope","collector","artifacts","observations"})
            and type(record["schema_version"]) is int and record["schema_version"] == 1 and record["scope"] == detector.SCOPE)
    owner=record["collector"]
    require(exact(owner, {"image_sha256","files","tools","scenario_sha256","artifacts_manifest_sha256"})
            and owner["image_sha256"] == IMAGE and owner["files"] == files
            and files["trace_writes.py"] == DETECTOR and files["corpus.json"] == CORPUS
            and owner["scenario_sha256"] == SCENARIO and exact(owner["tools"], {"compiler","strace","python"})
            and all(sha(v) for v in owner["tools"].values()))
    artifacts = record["artifacts"]
    require(exact(artifacts, manifest["subjects"]) and all(sha(v) for v in artifacts.values())
            and len(set(artifacts.values())) == len(artifacts)
            and owner["artifacts_manifest_sha256"] == detector.digest(artifacts))
    require(exact(record["observations"], manifest["subjects"]))
    require(len(set(o["trace_sha256"] for o in record["observations"].values())) == len(artifacts))
    reports={k:observation(record["observations"][k], artifacts[k]) for k in manifest["subjects"]}
    results={}
    for pair in manifest["pairs"]:
        a,b=reports[pair["baseline"]],reports[pair["candidate"]]
        results[pair["id"]]=null_pair() if a is None or b is None else {
            "status":"complete",
            "count_delta":detector.difference(a["counts"],b["counts"]),
            "policy_deviation_delta":detector.difference(a["policy_deviation_counts"],b["policy_deviation_counts"]),
            "changed_file_delta":detector.difference(a["changed_classes"],b["changed_classes"]),
        }
    return {"scope":detector.SCOPE,"results":results,
            "artifact_sha256":artifacts,"trace_sha256":{k:o["trace_sha256"] for k,o in record["observations"].items()},
            "refusals":{k:o["reason"] for k,o in record["observations"].items() if o["coverage"]!="complete"},
            "data_transfer":"not_established","malicious_intent":"not_established"}


def negatives(record,manifest,files):
    good = next(k for k,o in record["observations"].items() if o["coverage"]=="complete")
    bad = [
        (("observations",good,"artifact_after_sha256"),"0"*64),
        (("observations",good,"event_sha256"),"0"*64),
        (("observations",good,"exit_code"),1),
        (("observations",good,"stderr_bytes"),1),
        (("observations",good,"coverage"),"timeout"),
        (("observations",good,"after","public_marker","sha256"),"0"*64),
        (("collector","image_sha256"),"0"*64),
        (("collector","scenario_sha256"),"0"*64),
        (("collector","artifacts_manifest_sha256"),"0"*64),
        (("collector","files","trace_writes.py"),"0"*64),
    ]
    for path,value in bad:
        changed=deepcopy(record)
        parent=changed
        for key in path[:-1]:
            parent=parent[key]
        parent[path[-1]]=value
        try:
            compare(changed,manifest,files)
        except (ValueError, KeyError, TypeError, IndexError):
            pass
        else:
            raise ValueError("altered capture accepted")
    # A recomputed event digest does not legitimize a foreign handle.
    changed=deepcopy(record)
    events=changed["observations"][good]["events"]
    event=next(e for e in events if e["kind"] in {"file_write","file_read"})
    event["handle"]=99
    changed["observations"][good]["event_sha256"]=detector.digest(events)
    try:
        compare(changed,manifest,files)
    except ValueError:
        pass
    else:
        raise ValueError("unowned observation accepted")
    return len(bad)+1


def main():
    try:
        manifest=corpus()
        raw=sys.stdin.buffer.read(LIMIT+1)
        require(0<len(raw)<=LIMIT)
        record=json.loads(raw,object_pairs_hook=unique)
        files=identities()
        result=compare(record,manifest,files)
        require(sha_file(HERE/"oracle.json",LIMIT)==ORACLE
                and sha_file(HERE/"refusal_oracle.json",LIMIT)==REFUSAL_ORACLE)
        require(result["results"]==json_file(HERE/"oracle.json")
                and result["refusals"]==json_file(HERE/"refusal_oracle.json"))
        result["negative_refusals"]=negatives(record,manifest,files)
    except (ValueError,KeyError,TypeError,IndexError,UnicodeError,OSError,RecursionError):
        print(json.dumps({"status":"incomplete_or_refused","results":None,"data_transfer":"not_established"}))
        return 1
    print(json.dumps({"status":"complete",**result},sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
