import json
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"pipeline"))
from public_audit import load_data
from review_queue import compile_queue, validate_queue, encode_queue, job_identity

DATA=ROOT/"docs/data"
POLICY=ROOT/"pipeline/review-policy.json"
EXAMPLE=ROOT/"pipeline/review-policy.example.json"
MANIFEST=ROOT/"docs/api/v1/review-jobs.json"


class Tests(unittest.TestCase):
    def test_checked_in_manifest_is_exact_generator_output(self):
        policy=json.loads(POLICY.read_text())
        raw=compile_queue(DATA,policy)
        self.assertEqual(raw,MANIFEST.read_bytes())
        jobs=validate_queue(raw,DATA,{policy["review_profile_id"]},set(policy["artifact_ids"]))
        if not policy["enabled"]:
            self.assertEqual(jobs,[])

    def test_disabled_example_is_canonical_empty(self):
        policy=json.loads(EXAMPLE.read_text())
        self.assertFalse(policy["enabled"])
        self.assertEqual(compile_queue(DATA,policy),encode_queue([]))

    def test_enabled_allowlist_exact_record_binding(self):
        policy=json.loads(EXAMPLE.read_text())
        artifact=policy["artifact_ids"][0]
        policy={**policy,"enabled":True,"artifact_ids":[artifact]}
        raw=compile_queue(DATA,policy)
        self.assertEqual(raw,compile_queue(DATA,policy))
        jobs=validate_queue(raw,DATA,{policy["review_profile_id"]},{artifact})
        records,_=load_data(DATA)
        matching=[r for r,_ in records.values() if r["artifact_id"]==artifact and
                  r["scope"]=="verified-tgz-all-regular-members" and r["coverage"]["complete"]]
        self.assertEqual({j["version"] for j in jobs},{r["version"] for r in matching})
        self.assertTrue(jobs)
        for job in jobs:
            self.assertEqual(job["artifact_id"],artifact)
            record=records[artifact+"--"+job["version"]+".json"][0]
            self.assertEqual(job["requested_at"],record["scanned_at"])
        changed={**jobs[0],"record_sha256":"0"*64}
        changed["job_id"]=job_identity({k:v for k,v in changed.items() if k!="job_id"})
        with self.assertRaises(ValueError):validate_queue(encode_queue([changed]),DATA,{policy["review_profile_id"]},{artifact})
        with self.assertRaises(ValueError):compile_queue(DATA,{**policy,"artifact_ids":["unreviewed-package"]})


if __name__=="__main__":unittest.main()
