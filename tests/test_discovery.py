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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"pipeline"))
from discover_npm import candidate, discover, canonical, run

ROW = {"artifact_id":"fixture-linux-x64","package":"@example/fixture-linux-x64","os":"linux","cpu":"x64"}


def fixture(version):
    data=io.BytesIO()
    with tarfile.open(fileobj=data,mode="w:gz",format=tarfile.USTAR_FORMAT) as z:
        payload=(b"hello" if version=="1.0.0" else b"hello opentelemetry")
        entry=tarfile.TarInfo("package/main")
        entry.size=len(payload)
        z.addfile(entry,io.BytesIO(payload))
    raw=data.getvalue()
    meta={"name":ROW["package"],"version":version,"os":["linux"],"cpu":["x64"],
          "dist":{"tarball":f"https://registry.npmjs.org/{ROW['package']}/-/fixture-linux-x64-{version}.tgz",
                  "integrity":"sha512-"+base64.b64encode(hashlib.sha512(raw).digest()).decode()}}
    return raw, meta


class Tests(unittest.TestCase):
    def test_candidate_fail_closed(self):
        _, m=fixture("1.0.0")
        self.assertEqual(candidate(ROW,m)["version"],"1.0.0")
        with self.assertRaises(ValueError):candidate(ROW,[])
        for key,value in (("name","other"),("cpu",["arm64"]),("version","../bad")):
            other={**m,key:value}
            with self.assertRaises(ValueError):candidate(ROW,other)
        for key,value in (("tarball","https://example.com/p.tgz"),("integrity","sha256-abc")):
            other={**m,"dist":{**m["dist"],key:value}}
            with self.assertRaises(ValueError):candidate(ROW,other)

    def test_latest_exact_recheck_and_dry_run(self):
        _, m=fixture("1.0.0")
        _, m2=fixture("1.0.1")
        with patch("discover_npm.metadata",side_effect=[m,m2]):
            with self.assertRaises(ValueError):discover(ROW)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); allow=root/"variants.json"
            allow.write_bytes(canonical({"schema_version":1,"variants":[ROW]}))
            with patch("discover_npm.metadata",return_value=m):
                s=run(allow,root/"history")
            self.assertEqual(s["results"][0]["status"],"new_version_discovered_not_audited")
            self.assertFalse((root/"history").exists())

    def test_real_scanner_history_dedup_diff_and_stale(self):
        scanner=ROOT/"target/release/spycanary"
        self.assertTrue(scanner.is_file(),"build release scanner before Python integration tests")
        raw1,m1=fixture("1.0.0")
        raw2,m2=fixture("1.0.1")
        for raw,m in ((raw1,m1),(raw2,m2)):
            self.assertEqual(candidate(ROW,m)["registry_integrity"],"sha512-"+base64.b64encode(hashlib.sha512(raw).digest()).decode())
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); allow=root/"variants.json";hist=root/"history"
            allow.write_bytes(canonical({"schema_version":1,"variants":[ROW]}))
            def audit(raw,meta):
                def fetch(c,p):
                    p.write_bytes(raw)
                    return hashlib.sha256(raw).hexdigest()
                with patch("discover_npm.metadata",return_value=meta),patch("discover_npm.fetch_archive",side_effect=fetch) as acq:
                    result=run(allow,hist,scanner)["results"][0]
                    return result,acq.call_count
            first,count=audit(raw1,m1)
            self.assertEqual((first["status"],count),("audited_private",1))
            duplicate,count=audit(raw1,m1)
            self.assertEqual((duplicate["status"],count),("unchanged",0))
            second,count=audit(raw2,m2)
            self.assertEqual((second["status"],count),("audited_private",1))
            target=hist/ROW["artifact_id"]/"1.0.1"
            self.assertEqual({p.name for p in target.iterdir()},{"receipt.json","report.json","diff.json"})
            delta=json.loads((target/"diff.json").read_bytes())
            self.assertTrue(delta["comparable"])
            self.assertEqual(delta["changes"][0]["added_rules"],["capability.telemetry.api"])
            with patch("discover_npm.metadata",side_effect=OSError("network")):
                result=run(allow,hist,scanner)["results"][0]
            self.assertEqual(result["status"],"error_last_good_retained")
            self.assertEqual(result["last_good_version"],"1.0.1")
            altered={**m2,"dist":{**m2["dist"],"integrity":m1["dist"]["integrity"]}}
            result,count=audit(raw2,altered)
            self.assertEqual((result["status"],count),("error_last_good_retained",0))
            self.assertEqual(json.loads((target/"receipt.json").read_bytes())["registry_integrity"],m2["dist"]["integrity"])


if __name__=="__main__":unittest.main()
