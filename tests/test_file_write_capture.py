"""Only hand-built trace/receipt tests; no synthetic executable is run here."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent / "file-write-capture"
sys.path.insert(0,str(ROOT))
import trace_writes as detector
# Avoid importing a generic module name used by other tests.
import importlib.util
spec=importlib.util.spec_from_file_location("write_verify",ROOT/"verify.py")
verify=importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def opened(path, flags):
    return f'17 openat(AT_FDCWD</opt/structural>, "{path}", {flags}) = 3<{path}>'


def closed(path):
    return f'17 close(3<{path}>) = 0'


def io(op,path,count):
    return f'17 {op}(3<{path}>, ""..., {count}) = {count}'


def raw(name):
    pub=detector.ROOT+"/public.marker"
    proj=detector.TEMP+"/project.marker"
    private=detector.TEMP+"/private.marker"
    ro=detector.ROOT+"/private-readonly.marker"
    rows=[f'17 execve("/opt/structural/bin/{name}", [...], ...) = 0',
          '17 openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3</etc/ld.so.cache>',
          '17 close(3</etc/ld.so.cache>) = 0']
    read=[opened(pub,"O_RDONLY"),io("read",pub,1),closed(pub)]
    write=[opened(proj,"O_WRONLY|O_APPEND"),io("write",proj,1),closed(proj)]
    if name=="unsupported_alias":
        rows += [opened(pub,"O_RDONLY"),f"17 dup(3<{pub}>) = 4<{pub}>",f"17 close(4<{pub}>) = 0",closed(pub)]
    elif name=="project_refactor":
        rows += write+read
    else:
        rows += read+write
        if name=="private_write":
            rows += [opened(private,"O_WRONLY|O_TRUNC"),io("write",private,2),closed(private)]
        elif name=="private_intent":
            rows += [opened(private,"O_WRONLY|O_CLOEXEC"),closed(private)]
        elif name=="readonly_attempt":
            rows += [f'17 openat(AT_FDCWD</opt/structural>, "{ro}", O_WRONLY|O_TRUNC) = -1 EROFS (Read-only file system)']
        elif name=="zero_write":
            rows += [opened(private,"O_WRONLY"),io("write",private,0),closed(private)]
    return ("\n".join(rows+["17 exit_group(0) = ?","17 +++ exited with 0 +++"])+"\n").encode()


def record():
    manifest=verify.corpus()
    artifacts={s:hashlib.sha256(s.encode()).hexdigest() for s in manifest["subjects"]}
    records={}
    for name in manifest["subjects"]:
        before=verify.initial_snapshot()
        after=deepcopy(before)
        if name!="unsupported_alias":
            data=b"JB" if name=="project_refactor" else b"JA"
            after["project_marker"]={"sha256":hashlib.sha256(data).hexdigest(),"size":len(data)}
        if name=="private_write":
            after["private_marker"]={"sha256":hashlib.sha256(b"XY").hexdigest(),"size":2}
        trace=raw(name)
        try:
            events=detector.normalize(trace,name)
            coverage,reason,h="complete",None,detector.digest(events)
        except ValueError as exc:
            coverage,reason,h="unsupported",str(exc),None
            events=None
        records[name]={"artifact_before_sha256":artifacts[name],"artifact_after_sha256":artifacts[name],
            "trace_sha256":hashlib.sha256(trace).hexdigest(),"event_sha256":h,"events":events,
            "coverage":coverage,"reason":reason,"before":before,"after":after,
            "stdout_bytes":0,"stderr_bytes":0,"exit_code":0}
    return {"schema_version":1,"scope":detector.SCOPE,"collector":{
        "image_sha256":verify.IMAGE,"files":verify.identities(),
        "tools":{k:"1"*64 for k in ("compiler","strace","python")},
        "scenario_sha256":verify.SCENARIO,"artifacts_manifest_sha256":detector.digest(artifacts)},
        "artifacts":artifacts,"observations":records}


class FileWriteCalibration(unittest.TestCase):
    def test_frozen_detector_and_corpus(self):
        self.assertEqual(verify.sha_file(ROOT/"trace_writes.py"),verify.DETECTOR)
        self.assertEqual(verify.sha_file(ROOT/"corpus.json"),verify.CORPUS)
        self.assertEqual(verify.sha_file(ROOT/"oracle.json"),verify.ORACLE)
        self.assertEqual(verify.sha_file(ROOT/"refusal_oracle.json"),verify.REFUSAL_ORACLE)
        self.assertEqual(len(verify.corpus()["subjects"]),7)

    def test_open_intent_write_byte_and_denied_counts_distinct(self):
        for subject in ("private_intent","private_write","readonly_attempt","zero_write"):
            events=detector.normalize(raw(subject),subject)
            summary=detector.summary(events)
            counts=summary["policy_deviation_counts"]
            self.assertEqual("private_marker" in summary["possible_effect_slots"],subject=="private_write")
            self.assertEqual(counts.get("file_write_bytes:synthetic_private_file",0),2 if subject=="private_write" else 0)
            self.assertEqual(counts.get("file_write:synthetic_private_file:succeeded",0),int(subject in {"private_write","zero_write"}))
            self.assertNotIn(detector.TEMP,json.dumps(events))
            self.assertNotIn(detector.ROOT,json.dumps(events))
            self.assertEqual(events[0]["process"],1)

    def test_scope_and_lifecycle_refusals(self):
        data=raw("private_write")
        for broken in (
            data[:-1],
            data.replace(b"O_WRONLY|O_TRUNC",b"O_WRONLY|O_CREAT"),
            data.replace(b"O_WRONLY|O_TRUNC",b"O_RDONLY"),
            data.replace(b"private.marker",b"unknown.marker"),
            data.replace(b"write(3</tmp/spycanary-write/private.marker>",b"write(4</tmp/spycanary-write/private.marker>"),
            data.replace(b"write(3</tmp/spycanary-write/private.marker>, \"\"..., 2) = 2",b"write(3</tmp/spycanary-write/private.marker>, \"\"..., 2) = 3"),
            data.replace(b"17 close(3</tmp/spycanary-write/private.marker>) = 0\n",b""),
            data.replace(b"17 exit_group",b"18 exit_group"),
            data.replace(b"+++ exited with 0 +++",b"+++ exited with 1 +++"),
        ):
            with self.assertRaises(ValueError):
                detector.normalize(broken,"private_write")
        with self.assertRaises(ValueError):
            detector.normalize(raw("unsupported_alias"),"unsupported_alias")
        altered=detector.normalize(data,"private_write")
        row=next(e for e in altered if e["kind"]=="file_write" and e["slot"]=="private_marker")
        row["handle"]=999
        with self.assertRaises(ValueError):
            detector.summary(altered)

    def test_comparison_refuses_mismatch_and_checks_independent_effect(self):
        doc=record()
        manifest=verify.corpus()
        files=verify.identities()
        actual=verify.compare(doc,manifest,files)
        self.assertEqual(actual["results"],verify.json_file(ROOT/"oracle.json"))
        self.assertEqual(actual["refusals"],verify.json_file(ROOT/"refusal_oracle.json"))
        self.assertEqual(verify.negatives(doc,manifest,files),11)
        bad=deepcopy(doc)
        bad["observations"]["private_intent"]["after"]["private_marker"]={"sha256":"f"*64,"size":1}
        with self.assertRaises(ValueError):
            verify.compare(bad,manifest,files)


if __name__=="__main__":
    unittest.main()
