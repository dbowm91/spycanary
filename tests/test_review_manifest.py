import json
import hashlib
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

    def test_enabled_single_reviewed_record_excludes_adjacent_release(self):
        policy=json.loads(EXAMPLE.read_text())
        artifact="claude-code-linux-x64-package-members"
        records,_=load_data(DATA)
        row,raw_record=records[artifact+"--2.1.358.json"]
        self.assertIn(artifact+"--2.1.357.json",records)
        selection={"artifact_id":artifact,"version":row["version"],"record_sha256":hashlib.sha256(raw_record).hexdigest()}
        policy={**policy,"enabled":True,"artifact_ids":[artifact],"records":[selection]}
        raw=compile_queue(DATA,policy)
        self.assertEqual(raw,compile_queue(DATA,policy))
        jobs=validate_queue(raw,DATA,{policy["review_profile_id"]},{artifact})
        self.assertEqual(len(jobs),1)
        self.assertEqual(jobs[0]["version"],"2.1.358")
        self.assertEqual(jobs[0]["requested_at"],row["scanned_at"])
        self.assertEqual(compile_queue(DATA,{**policy,"enabled":False}),encode_queue([]))
        changed={**jobs[0],"record_sha256":"0"*64}
        changed["job_id"]=job_identity({k:v for k,v in changed.items() if k!="job_id"})
        with self.assertRaises(ValueError):validate_queue(encode_queue([changed]),DATA,{policy["review_profile_id"]},{artifact})
        for invalid in ({**selection,"record_sha256":"0"*64},{**selection,"version":"99.0.0"}):
            with self.assertRaises(ValueError):compile_queue(DATA,{**policy,"records":[invalid]})
        with self.assertRaises(ValueError):compile_queue(DATA,{**policy,"records":[selection,selection]})
        with self.assertRaises(ValueError):compile_queue(DATA,{**policy,"records":[]})
        with self.assertRaises(ValueError):compile_queue(DATA,{**policy,"artifact_ids":["codex-linux-x64-package-members"]})


if __name__=="__main__":unittest.main()
