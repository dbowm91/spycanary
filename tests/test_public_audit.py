import base64
import hashlib
import io
import json
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"pipeline"))
from public_audit import (audit,load_data,verify_extension,render_public,validate_record,
                          canonical,resolve,REGISTRY,latest,set_status,write_data,validate_status,project)
from discover_npm import candidate

DATA=ROOT/"docs/data"
ALLOW=ROOT/"pipeline/public-variants.json"
SCANNER=ROOT/"target/release/spycanary"


def existing_candidate(row):
    records,_=load_data(DATA)
    entries=[r for r,_ in records.values() if r["artifact_id"]==row["artifact_id"]]
    newest=max(entries,key=lambda r:r["released_at"])
    return {k:newest[k] for k in ("artifact_id","package","os","cpu","version","source_url","registry_integrity","scope")}


class Tests(unittest.TestCase):
    def test_public_schema_render_and_immutable_extension(self):
        records,status=load_data(DATA)
        self.assertGreaterEqual(len(records),7)
        self.assertEqual(len(status),len(json.loads(ALLOW.read_text())["variants"]))
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);copy=root/"copy";shutil.copytree(DATA,copy)
            verify_extension(DATA,copy,ALLOW)
            render_public(copy,root/"site")
            html=(root/"site/index.html").read_text()
            self.assertIn("Latest recorded release:",html)
            self.assertIn("Runtime behavior is untested",html)
            self.assertNotIn("package/vendor/",html)
            p=next((copy/"records").glob("*.json"))
            v=json.loads(p.read_text());v["scanned_at"]="2026-01-01T00:00:00Z"
            p.write_bytes(canonical(v))
            with self.assertRaises(ValueError):verify_extension(DATA,copy,ALLOW)
            v["private_details"]="secret"
            with self.assertRaises(ValueError):validate_record(v)

    def test_unchanged_and_error_transition(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            records,statuses=load_data(DATA)
            for r in json.loads(ALLOW.read_text())["variants"]:
                set_status(statuses,r["artifact_id"],"healthy",latest(records,r["artifact_id"]))
            baseline=root/"baseline";write_data(baseline,records,statuses)
            with patch("public_audit.resolve",side_effect=existing_candidate),patch("public_audit.record") as scanned:
                audit(baseline,root/"noop",ALLOW,SCANNER)
                self.assertFalse(scanned.called)
            self.assertEqual(load_data(baseline),load_data(root/"noop"))
            with patch("public_audit.resolve",side_effect=OSError("external private error")):
                audit(baseline,root/"stale",ALLOW,SCANNER)
                audit(root/"stale",root/"stale2",ALLOW,SCANNER)
            records,status=load_data(root/"stale")
            self.assertEqual(records,load_data(DATA)[0])
            self.assertTrue(all(r["state"]=="stale_error" for r,_ in status.values()))
            self.assertEqual(load_data(root/"stale"),load_data(root/"stale2"))
            verify_extension(DATA,root/"stale",ALLOW)

    def test_daily_freshness_and_transition_dates(self):
        statuses={};artifact="fixture-platform"
        last={"version":"1.2.3","scanned_at":"2026-01-01T00:00:00Z"}
        set_status(statuses,artifact,"healthy",last,"2026-01-02T01:00:00Z")
        name=artifact+".json"
        first,first_bytes=statuses[name]
        set_status(statuses,artifact,"healthy",last,"2026-01-02T23:59:59Z")
        self.assertEqual(statuses[name][1],first_bytes)
        set_status(statuses,artifact,"healthy",last,"2026-01-03T00:00:00Z")
        following=statuses[name][0]
        self.assertEqual(following["changed_at"],first["changed_at"])
        self.assertEqual(following["last_checked_on"],"2026-01-03")
        self.assertEqual(following["last_successful_check_on"],"2026-01-03")
        set_status(statuses,artifact,"stale_error",last,"2026-01-04T01:00:00Z")
        stale,stale_bytes=statuses[name]
        self.assertEqual(stale["last_checked_on"],"2026-01-04")
        self.assertEqual(stale["last_successful_check_on"],"2026-01-03")
        self.assertEqual(stale["changed_at"],"2026-01-04T01:00:00Z")
        set_status(statuses,artifact,"stale_error",last,"2026-01-04T23:59:59Z")
        self.assertEqual(statuses[name][1],stale_bytes)
        set_status(statuses,artifact,"healthy",last,"2026-01-05T01:00:00Z")
        recovered=statuses[name][0]
        self.assertEqual(recovered["last_successful_check_on"],"2026-01-05")
        self.assertEqual(recovered["changed_at"],"2026-01-05T01:00:00Z")
        for field,value in (("last_checked_on","2026-02-31"),("last_successful_check_on","2026-01-06"),("last_successful_check_on","2026-01-04")):
            with self.assertRaises(ValueError):validate_status({**recovered,field:value})
        with self.assertRaises(ValueError):
            set_status(statuses,artifact,"healthy",last,"2026-01-04T00:00:00Z")
        with self.assertRaises(ValueError):
            set_status(statuses,artifact,"stale_error",last,"2026-01-05T00:00:00Z")
        set_status(statuses,"untested","untested_error",None,"2026-01-05T00:00:00Z")
        self.assertIsNone(statuses["untested.json"][0]["last_successful_check_on"])

    def test_registry_rollback_retains_newest_record(self):
        records,_=load_data(DATA)
        target="claude-code-linux-x64-package-members"
        prior=records[target+"--2.1.357.json"][0]
        older={k:prior[k] for k in ("artifact_id","package","os","cpu","version","source_url","registry_integrity","scope")}
        def lookup(row):
            return older if row["artifact_id"]==target else existing_candidate(row)
        with tempfile.TemporaryDirectory() as t:
            out=Path(t)/"rollback"
            with patch("public_audit.resolve",side_effect=lookup),patch("public_audit.record") as scanned:
                audit(DATA,out,ALLOW,SCANNER)
                self.assertFalse(scanned.called)
            now,status=load_data(out)
            self.assertEqual(records,now)
            actual=status[target+".json"][0]
            self.assertEqual(actual["state"],"stale_error")
            self.assertEqual(actual["last_good_version"],latest(records,target)["version"])

    def test_new_release_actual_scanner_sanitizes(self):
        self.assertTrue(SCANNER.is_file())
        rows=json.loads(ALLOW.read_text())["variants"]
        target=rows[0]
        archive=io.BytesIO()
        with tarfile.open(fileobj=archive,mode="w:gz",format=tarfile.USTAR_FORMAT) as t:
            payload=b"opentelemetry PRIVATE_CONTENT_NOT_PUBLIC"
            info=tarfile.TarInfo("package/private-filename");info.size=len(payload);t.addfile(info,io.BytesIO(payload))
        raw=archive.getvalue()
        version="99.0.0"
        meta={"name":target["package"],"os":[target["os"]],"cpu":[target["cpu"]],"version":version,"dist":{"tarball":REGISTRY+target["package"]+"/-/"+target["package"].split("/")[-1]+"-"+version+".tgz","integrity":"sha512-"+base64.b64encode(hashlib.sha512(raw).digest()).decode()}}
        fresh=candidate(target,meta)
        def lookup(row):
            return fresh if row["artifact_id"]==target["artifact_id"] else existing_candidate(row)
        def fetch(c,p):
            p.write_bytes(raw)
            return hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);out=root/"out"
            with patch("public_audit.resolve",side_effect=lookup),patch("public_audit.release_time",return_value=("2026-12-30T00:00:00Z","https://registry.npmjs.org/@anthropic-ai%2Fclaude-code-linux-x64")),patch("discover_npm.fetch_archive",side_effect=fetch):
                audit(DATA,out,ALLOW,SCANNER)
            verify_extension(DATA,out,ALLOW)
            p=out/"records"/(target["artifact_id"]+"--"+version+".json")
            self.assertTrue(p.is_file())
            self.assertNotIn("private-filename",p.read_text())
            self.assertNotIn("PRIVATE_CONTENT",p.read_text())
            v=json.loads(p.read_text())
            self.assertEqual(v["observations"],[{"rule_id":"capability.telemetry.api","category":"telemetry","kind":"static_indicator","files_with_rule":1}])
            self.assertEqual(v["artifact_sha256"],hashlib.sha256(raw).hexdigest())
            self.assertEqual(set(out.iterdir()),{out/"records",out/"status"})
            def incomplete(*args):
                result=project(*args)
                result["coverage"]["complete"]=False
                result["coverage"]["skipped_count"]=1
                return result
            blocked=root/"incomplete"
            with patch("public_audit.resolve",side_effect=lookup),patch("public_audit.release_time",return_value=("2026-12-30T00:00:00Z","https://registry.npmjs.org/@anthropic-ai%2Fclaude-code-linux-x64")),patch("discover_npm.fetch_archive",side_effect=fetch),patch("public_audit.project",side_effect=incomplete):
                audit(DATA,blocked,ALLOW,SCANNER)
            blocked_records,blocked_status=load_data(blocked)
            self.assertEqual(blocked_records,load_data(DATA)[0])
            self.assertEqual(blocked_status[target["artifact_id"]+".json"][0]["state"],"stale_error")
            verify_extension(DATA,blocked,ALLOW)
            self.assertFalse((blocked/"records"/p.name).exists())
            empty=root/"empty"
            write_data(empty,{}, {})
            one=root/"allow.json"
            one.write_bytes(canonical({"schema_version":1,"variants":[target]}))
            first_error=root/"first-error"
            with patch("public_audit.resolve",side_effect=lookup),patch("public_audit.release_time",return_value=("2026-12-30T00:00:00Z","https://registry.npmjs.org/@anthropic-ai%2Fclaude-code-linux-x64")),patch("discover_npm.fetch_archive",side_effect=fetch),patch("public_audit.project",side_effect=incomplete):
                audit(empty,first_error,one,SCANNER)
            first_records,first_status=load_data(first_error)
            self.assertEqual(first_records,{})
            status=first_status[target["artifact_id"]+".json"][0]
            self.assertEqual(status["state"],"untested_error")
            self.assertIsNone(status["last_successful_check_on"])
            verify_extension(empty,first_error,one)

    def test_alias_requires_exact_wrapper_mapping(self):
        row=json.loads(ALLOW.read_text())["variants"][-1]
        wrapper={"name":"@openai/codex","version":"0.180.0","optionalDependencies":{"@openai/codex-linux-x64":"npm:@openai/codex@0.180.0-linux-x64"}}
        changed={**wrapper,"optionalDependencies":{"@openai/codex-linux-x64":"npm:@openai/codex@0.180.1-linux-x64"}}
        with patch("public_audit.metadata",side_effect=[wrapper,changed]):
            with self.assertRaises(ValueError):resolve(row)
        for value in (None,12,{},[]):
            malformed={**wrapper,"optionalDependencies":{"@openai/codex-linux-x64":value}}
            with patch("public_audit.metadata",side_effect=[malformed,malformed]):
                with self.assertRaises(ValueError):resolve(row)
        for parent in (None,[]):
            with patch("public_audit.metadata",return_value=parent):
                with self.assertRaises(ValueError):resolve(row)


if __name__=="__main__":unittest.main()
