import base64
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"pipeline"))
from public_audit import project,validate_record,write_data
from discover_npm import canonical
from review_queue import compile_queue,validate_queue,encode_queue,job_identity
import review_worker
from review_worker import Ledger,poll_once,run_fixture,bounded_process,config,prepare_fixture,scanner_output,prepare_verified_members
from review_daemon import SnapshotLedger, SnapshotRefresh, REF_URL, RAW_ROOT, run_supervised_fixture

PROFILE="owner-local-review-v1"
ARTIFACT="fixture-linux-x64-package-members"
SETTINGS={"schema_version":1,"repository":"dbowm91/spycanary","profiles":[PROFILE],"artifact_ids":[ARTIFACT]}
SCANNER=ROOT/"target/release/spycanary"
URL="https://registry.npmjs.org/@example/fixture/-/fixture-1.0.0.tgz"


def fixture(root):
    archive=root/"fixture.tgz"
    payload=b"ptrace opentelemetry PRIVATE_DO_NOT_EXPORT"
    with tarfile.open(archive,"w:gz",format=tarfile.USTAR_FORMAT) as t:
        item=tarfile.TarInfo("package/private-filename");item.size=len(payload);t.addfile(item,io.BytesIO(payload))
    raw=archive.read_bytes();digest=hashlib.sha256(raw).hexdigest()
    extracted=root/"tree/package";extracted.mkdir(parents=True);(extracted/"private-filename").write_bytes(payload)
    report=root/"report.json"
    result=subprocess.check_output([str(SCANNER),"scan",str(extracted.parent),"--artifact-id",ARTIFACT,"--version","1.0.0","--source-url",URL,"--archive-sha256",digest])
    report.write_bytes(result)
    manifest={"report":report.name,"report_sha256":hashlib.sha256(result).hexdigest(),"artifact_id":ARTIFACT,"version":"1.0.0","scanned_at":"2026-12-31T00:00:00Z","source_url":URL,"archive_sha256":digest,"scope":"verified-tgz-all-regular-members"}
    row=project(report,manifest,"@example/fixture","linux","x64","sha512-"+base64.b64encode(hashlib.sha512(raw).digest()).decode())
    data=root/"data";write_data(data,{validate_record(row):(row,canonical(row))},{})
    policy={"schema_version":1,"enabled":True,"review_profile_id":PROFILE,"artifact_ids":[ARTIFACT],"records":[{"artifact_id":ARTIFACT,"version":"1.0.0","record_sha256":hashlib.sha256(canonical(row)).hexdigest()}]}
    queue=compile_queue(data,policy)
    return data,policy,queue,archive


@unittest.skipUnless(os.name=="posix","POSIX fixture worker")
class ArchiveCheckpointTests(unittest.TestCase):
    def test_copy_and_extract_checkpoints_cleanup_and_limits(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve()
            archive=root/"source.tgz"
            payload=b"".join(hashlib.sha256(str(i).encode()).digest() for i in range(8192))
            with tarfile.open(archive,"w:gz",format=tarfile.USTAR_FORMAT) as t:
                item=tarfile.TarInfo("package/item");item.size=len(payload)
                t.addfile(item,io.BytesIO(payload))
            raw=archive.read_bytes()
            self.assertGreater(len(raw),65536)
            job={"archive_sha256":hashlib.sha256(raw).hexdigest(),
                 "registry_integrity":"sha512-"+base64.b64encode(hashlib.sha512(raw).digest()).decode()}
            private=root/"private";private.mkdir()
            copied=private/"release.tgz";member=private/"members/package/item"
            partial=[]
            def revoke_copy():
                if copied.exists() and copied.stat().st_size:
                    partial.append(copied.stat().st_size)
                    return False
                return True
            with self.assertRaisesRegex(ValueError,"reservation revoked"):
                prepare_verified_members(job,archive,private,revoke_copy)
            self.assertTrue(0<partial[0]<len(raw))
            self.assertEqual(list(private.iterdir()),[])
            partial.clear()
            def revoke_extract():
                if member.exists() and member.stat().st_size:
                    partial.append(member.stat().st_size)
                    return False
                return True
            with self.assertRaisesRegex(ValueError,"reservation revoked"):
                prepare_verified_members(job,archive,private,revoke_extract)
            self.assertTrue(0<partial[0]<len(payload))
            self.assertEqual(list(private.iterdir()),[])
            with patch("review_worker.MAX_ARCHIVE",65536):
                with self.assertRaisesRegex(ValueError,"archive byte limit"):
                    prepare_verified_members(job,archive,private,lambda:True)
            self.assertEqual(list(private.iterdir()),[])
            with patch("audit_allowlist.MAX_TOTAL",65536):
                with self.assertRaisesRegex(ValueError,"decompressed tar payload limit"):
                    prepare_verified_members(job,archive,private,lambda:True)
            self.assertEqual(list(private.iterdir()),[])
            with self.assertRaisesRegex(ValueError,"integrity mismatch"):
                prepare_verified_members({**job,"archive_sha256":"0"*64},archive,private)
            self.assertEqual(list(private.iterdir()),[])
            result,tree=prepare_verified_members(job,archive,private,lambda:True)
            self.assertEqual(result.read_bytes(),raw)
            self.assertEqual((tree/"package/item").read_bytes(),payload)

    def test_existing_destinations_are_not_removed(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve()
            archive=root/"source";archive.write_bytes(b"source")
            private=root/"private";private.mkdir()
            copied=private/"release.tgz";copied.write_bytes(b"existing")
            with self.assertRaises(FileExistsError):
                prepare_verified_members({},archive,private)
            self.assertEqual(copied.read_bytes(),b"existing")
            copied.unlink()
            members=private/"members";members.mkdir()
            existing=members/"existing";existing.write_bytes(b"preserve")
            job={"archive_sha256":hashlib.sha256(b"source").hexdigest(),
                 "registry_integrity":"sha512-"+base64.b64encode(hashlib.sha512(b"source").digest()).decode()}
            with self.assertRaises(FileExistsError):
                prepare_verified_members(job,archive,private)
            self.assertFalse(copied.exists())
            self.assertEqual(existing.read_bytes(),b"preserve")


@unittest.skipUnless(os.name=="posix","POSIX fixture worker")
class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name).resolve()
        self.data,self.policy,self.raw,self.archive=fixture(self.root)
        self.jobs=validate_queue(self.raw,self.data,{PROFILE},{ARTIFACT})
        self.ledger=Ledger(self.root/"state")
    def tearDown(self):
        self.ledger.close();self.temp.cleanup()

    def test_queue_canonical_identity_and_tamper(self):
        self.assertEqual(self.raw,compile_queue(self.data,self.policy))
        job=self.jobs[0]
        schema=json.loads((ROOT/"pipeline/review-queue.schema.json").read_text())
        self.assertEqual(set(schema["properties"]["jobs"]["items"]["required"]),set(job))
        self.assertEqual(job["job_id"],job_identity({k:v for k,v in job.items() if k!="job_id"}))
        self.assertEqual(validate_queue(compile_queue(self.data,{**self.policy,"enabled":False}),self.data,{PROFILE}),[])
        with self.assertRaises(ValueError):validate_queue(self.raw,self.data,{"unapproved"})
        with self.assertRaises(ValueError):validate_queue(self.raw,self.data,{PROFILE},{"other"})
        with self.assertRaises(ValueError):encode_queue([job,job])
        for field,value in (("source_url","https://evil.example/test"),("report_sha256","0"*64),("requested_at","2026-01-01T00:00:00Z"),("command","run this")):
            changed={**job,field:value}
            changed["job_id"]=job_identity({k:v for k,v in changed.items() if k!="job_id"})
            with self.assertRaises(ValueError):validate_queue(encode_queue([changed]),self.data,{PROFILE})
        with self.assertRaises(ValueError):validate_queue(self.raw+b" ",self.data,{PROFILE})

    def test_etag_backoff_and_work_leases(self):
        called=[]
        def first(url,etag):
            called.append((url,etag));return 200,'"first"',self.raw
        self.assertEqual(poll_once(self.ledger,SETTINGS,self.data,100,first),"updated")
        self.assertEqual(called,[("https://raw.githubusercontent.com/dbowm91/spycanary/main/docs/api/v1/review-jobs.json","")])
        self.assertEqual(poll_once(self.ledger,SETTINGS,self.data,101,first),"backoff")
        def second(url,etag):
            self.assertEqual(etag,'"first"');return 304,etag,b""
        self.assertEqual(poll_once(self.ledger,SETTINGS,self.data,400,second),"unchanged")
        def fail(url,etag):raise OSError("fake offline")
        self.assertEqual(poll_once(self.ledger,SETTINGS,self.data,700,fail),"stale_error")
        self.assertEqual(poll_once(self.ledger,SETTINGS,self.data,701,first),"backoff")
        with self.assertRaises(ValueError):poll_once(self.ledger,{**SETTINGS,"repository":"other/repo"},self.data,800,first)
        self.assertEqual(self.ledger.enqueue(self.jobs),0)
        first_lease=self.ledger.claim(1000);self.assertEqual(first_lease["attempt"],1)
        self.assertIsNone(self.ledger.claim(1001))
        self.assertIsNone(self.ledger.claim(2200))
        retry=self.ledger.claim(2260);self.assertEqual(retry["attempt"],2)
        with self.assertRaises(ValueError):self.ledger.finish(first_lease,2261,"bad")
        self.ledger.finish(retry,2261)
        self.assertIsNone(self.ledger.claim(10000))

    def test_real_cli_fake_harness_and_durable_noop(self):
        self.assertEqual(self.ledger.enqueue(self.jobs),1)
        self.assertEqual(run_fixture(self.ledger,self.archive,SCANNER,1000),"awaiting_human_review")
        final=self.ledger.root/"results"/self.jobs[0]["job_id"]
        self.assertEqual({p.name for p in final.iterdir()},{"packet.json","result.json","validation.json","worker.json"})
        packet=(final/"packet.json").read_text()
        self.assertNotIn("PRIVATE_DO_NOT_EXPORT",packet);self.assertNotIn("private-filename",packet)
        receipt=json.loads((final/"validation.json").read_text())
        self.assertTrue(receipt["human_review_required"])
        self.assertEqual(receipt["runtime_behavior"],"untested")
        worker=json.loads((final/"worker.json").read_text())
        self.assertEqual(worker["mode"],"synthetic_fixture");self.assertFalse(worker["publication"])
        self.ledger.close();self.ledger=Ledger(self.root/"state")
        self.assertEqual(self.ledger.enqueue(self.jobs),0)
        with patch("review_worker.bounded_process",side_effect=AssertionError("must not rerun")):
            self.assertEqual(run_fixture(self.ledger,self.archive,SCANNER,5000),"idle")

    def test_crash_after_result_retention_recovers_without_repeat(self):
        self.ledger.enqueue(self.jobs)
        self.assertEqual(run_fixture(self.ledger,self.archive,SCANNER,1000),"awaiting_human_review")
        jobid=self.jobs[0]["job_id"]
        # Simulate retained files and a process exit before its ledger commit.
        self.ledger.connection.execute("UPDATE jobs SET state='leased',lease_until=2200,nonce='expired',result_sha256=NULL WHERE id=?",(jobid,))
        self.assertIsNone(self.ledger.claim(2200))
        with patch("review_worker.bounded_process",side_effect=AssertionError("must recover without invoking")):
            self.assertEqual(run_fixture(self.ledger,self.archive,SCANNER,2260),"awaiting_human_review")

    def test_invalid_archive_never_invokes_fake_harness(self):
        self.ledger.enqueue(self.jobs)
        self.archive.write_bytes(b"altered")
        with patch("review_worker.bounded_process",side_effect=AssertionError("must not invoke")):
            self.assertEqual(run_fixture(self.ledger,self.archive,SCANNER,1000),"retry_or_failed")
            self.assertEqual(run_fixture(self.ledger,self.archive,SCANNER,1001),"idle")
            self.assertEqual(run_fixture(self.ledger,self.archive,SCANNER,1060),"retry_or_failed")
            self.assertEqual(run_fixture(self.ledger,self.archive,SCANNER,5000),"idle")

    def test_snapshot_fixture_completion_retains_exact_validated_bytes(self):
        job=self.jobs[0]
        args=(job["job_id"],"fixture-model-v1","1"*64,"2"*64)
        state=self.root/"snapshot"
        snapshot=SnapshotLedger(state,SETTINGS)
        snapshot.reconcile("a"*40,[job],100)
        lease=snapshot.claim_fixture(*args,101)
        self.assertTrue(snapshot.complete_fixture(lease,self.archive,SCANNER,102))
        receipt=snapshot.fixture_receipt(lease["execution_id"])
        self.assertEqual(receipt["contract"],lease["contract"])
        self.assertEqual(receipt["nonce"],lease["nonce"])
        self.assertEqual(receipt["report_sha256"],job["report_sha256"])
        self.assertEqual(receipt["archive_sha256"],job["archive_sha256"])
        self.assertFalse(receipt["publication"])
        packet,result,validation=snapshot.connection.execute(
            "SELECT packet,result,validation FROM fixture_receipts WHERE id=?",
            (lease["execution_id"],)).fetchone()
        for name,raw in (("packet",packet),("result",result),("validation",validation)):
            self.assertEqual(receipt[name+"_bytes_sha256"],hashlib.sha256(raw).hexdigest())
            self.assertNotIn(b"PRIVATE_DO_NOT_EXPORT",raw)
        self.assertEqual(receipt["packet_sha256"],json.loads(packet)["packet_sha256"])
        self.assertEqual(receipt["result_sha256"],json.loads(validation)["result_sha256"])
        self.assertTrue(json.loads(validation)["human_review_required"])
        snapshot.close()
        snapshot=SnapshotLedger(state,SETTINGS)
        try:
            snapshot.reconcile("b"*40,[job],400)
            self.assertEqual(snapshot.fixture_receipt(lease["execution_id"]),receipt)
            self.assertIsNone(snapshot.claim_fixture(*args,401))
            with patch("review_daemon.prepare_fixture",side_effect=AssertionError("must not rerun")):
                self.assertFalse(snapshot.complete_fixture(lease,self.archive,SCANNER,401))
        finally:
            snapshot.close()

    def test_scheduled_supervisor_refuses_clock_regression_before_claim(self):
        start=int(datetime(2027,1,4,tzinfo=timezone.utc).timestamp())
        schedule={"timezone":"UTC","windows":[
            {"days":["mon"],"start":"00:01","end":"00:02"}]}
        job=self.jobs[0]
        args=(job["job_id"],"fixture-model-v1","1"*64,"2"*64)
        snapshot=SnapshotLedger(self.root/"scheduled-clock-regression",SETTINGS,schedule=schedule)
        def no_fetch(*unused):
            raise AssertionError("fresh local snapshot must not fetch")
        refresh=SnapshotRefresh(snapshot,SETTINGS,no_fetch)
        ticks=iter((start+70,start+69))
        try:
            snapshot.reconcile("a"*40,[job],start+50)
            with patch.object(snapshot,"complete_fixture",side_effect=AssertionError("must not run")):
                self.assertFalse(run_supervised_fixture(
                    refresh,*args,self.archive,SCANNER,lambda:next(ticks)))
            self.assertEqual(snapshot.connection.execute(
                "SELECT COUNT(*) FROM execution_leases").fetchone()[0],0)
            self.assertIsNone(refresh.worker)
        finally:
            if refresh.worker:
                refresh.worker.join(5)
            snapshot.close()

    def test_supervised_fixture_admits_only_inside_window_and_finishes_after_close(self):
        start=int(datetime(2027,1,4,tzinfo=timezone.utc).timestamp())
        schedule={"timezone":"UTC","windows":[
            {"days":["mon"],"start":"00:01","end":"00:02"},
            {"days":["mon"],"start":"00:03","end":"00:04"}]}
        job=self.jobs[0]
        args=(job["job_id"],"fixture-model-v1","1"*64,"2"*64)
        snapshot=SnapshotLedger(self.root/"scheduled-supervisor",SETTINGS,schedule=schedule)
        ticks=[start+58]
        calls=[]

        def no_fetch(*unused):
            raise AssertionError("fresh local snapshot must not fetch")

        refresh=SnapshotRefresh(snapshot,SETTINGS,no_fetch)
        original_step=refresh.step
        original_archive=review_worker.prepare_verified_members

        def step(now):
            result=original_step(now)
            if now==start+59:
                ticks[0]=start+60
            return result

        def archive(*a,**kw):
            calls.append("archive")
            ticks[0]=start+120
            return original_archive(*a,**kw)

        try:
            snapshot.reconcile("a"*40,[job],start+50)
            with patch.object(refresh,"step",side_effect=step), \
                 patch("review_worker.prepare_verified_members",side_effect=archive):
                self.assertFalse(run_supervised_fixture(
                    refresh,*args,self.archive,SCANNER,lambda:ticks[0]))
                self.assertEqual(calls,[])
                self.assertEqual(snapshot.connection.execute(
                    "SELECT COUNT(*) FROM execution_leases").fetchone()[0],0)
                ticks[0]=start+59
                self.assertTrue(run_supervised_fixture(
                    refresh,*args,self.archive,SCANNER,lambda:ticks[0]))
            self.assertEqual(calls,["archive"])
            self.assertEqual(ticks[0],start+120)
            receipt=snapshot.connection.execute("SELECT receipt FROM fixture_receipts").fetchone()[0]
            self.assertEqual(json.loads(receipt)["report_sha256"],job["report_sha256"])
            self.assertEqual(snapshot.connection.execute(
                "SELECT attempts,nonce FROM execution_leases").fetchall(),[(1,None)])
            self.assertIsNone(snapshot.claim_fixture(*args,start+180))
            self.assertEqual(snapshot.connection.execute(
                "SELECT attempts,nonce FROM execution_leases").fetchall(),[(1,None)])
            self.assertIsNone(refresh.worker)
        finally:
            if refresh.worker:
                refresh.worker.join(5)
            snapshot.close()

    def test_supervised_fixture_refreshes_archive_and_fences_scanner(self):
        job=self.jobs[0]
        args=(job["job_id"],"fixture-model-v1","1"*64,"2"*64)
        record=(self.data/"records"/(ARTIFACT+"--1.0.0.json")).read_bytes()
        for mode in ("renew","revoke","stall","expire","pending"):
            with self.subTest(mode=mode):
                snapshot=SnapshotLedger(self.root/("supervisor-"+mode),SETTINGS)
                ticks=[160,0]
                release=threading.Event()
                entered=threading.Event()
                owner=threading.get_ident()
                calls=[]
                commit="b"*40
                root=RAW_ROOT+commit+"/"
                def fetch(url,maximum,deadline):
                    self.assertNotEqual(threading.get_ident(),owner)
                    calls.append(url)
                    entered.set()
                    if mode in ("stall","pending") and not release.wait(30):
                        raise TimeoutError()
                    if url==REF_URL:
                        return canonical({"ref":"refs/heads/main","object":{"type":"commit","sha":commit}})
                    values={
                        root+"docs/api/v1/review-jobs.json":
                            encode_queue([] if mode=="revoke" else [job]),
                        root+"pipeline/review-policy.json":
                            canonical({**self.policy,"enabled":mode!="revoke"}),
                        root+"docs/data/records/"+ARTIFACT+"--1.0.0.json":record,
                    }
                    return values[url]
                refresh=SnapshotRefresh(snapshot,SETTINGS,fetch,lambda:ticks[1])
                def clock():
                    if refresh.worker is not None:
                        if mode in ("renew","revoke"):
                            refresh.worker.join(5)
                            self.assertFalse(refresh.worker.is_alive())
                        elif mode=="stall":
                            self.assertTrue(entered.wait(5))
                            ticks[1]=181
                    return ticks[0]
                original_archive=review_worker.prepare_verified_members
                original_scanner=review_worker.scanner_output
                scanner_calls=[]
                def archive(*a,**kw):
                    if mode=="renew":
                        ticks[0]=190
                    return original_archive(*a,**kw)
                def scanner(*a,**kw):
                    scanner_calls.append(a[1][0])
                    if mode in ("revoke","stall","pending"):
                        ticks[0]=190
                    elif mode=="expire":
                        ticks[0]=400
                    if mode=="renew":
                        self.assertEqual(snapshot.meta("commit"),commit)
                        ticks[0]=251
                    return original_scanner(*a,**kw)
                try:
                    snapshot.reconcile("a"*40,[job],100)
                    with patch("review_worker.prepare_verified_members",side_effect=archive), \
                         patch("review_worker.scanner_output",side_effect=scanner):
                        accepted=run_supervised_fixture(refresh,*args,self.archive,SCANNER,clock)
                    self.assertEqual(accepted,mode=="renew")
                    count=snapshot.connection.execute("SELECT COUNT(*) FROM fixture_receipts").fetchone()[0]
                    self.assertEqual(count,int(accepted))
                    self.assertEqual(snapshot.connection.execute(
                        "SELECT COUNT(*) FROM execution_leases WHERE nonce IS NOT NULL").fetchone()[0],0)
                    self.assertEqual(list(snapshot.root.glob("snapshot-fixture-*")),[])
                    self.assertTrue(scanner_calls)
                    if accepted:
                        self.assertEqual(scanner_calls,["scan","review","review"])
                        self.assertEqual(snapshot.meta("checked_at"),"190")
                        receipt=snapshot.connection.execute(
                            "SELECT receipt FROM fixture_receipts").fetchone()[0]
                        self.assertEqual(json.loads(receipt)["report_sha256"],job["report_sha256"])
                    elif mode=="revoke":
                        self.assertEqual(snapshot.summary(190)["revoked"],1)
                    elif mode=="stall":
                        self.assertEqual(snapshot.meta("status"),"stale_error")
                        self.assertTrue(refresh.worker.is_alive())
                        worker=refresh.worker
                        self.assertEqual(refresh.step(191),"stale_error")
                        self.assertIs(refresh.worker,worker)
                    elif mode=="pending":
                        self.assertTrue(refresh.worker.is_alive())
                    if mode!="expire":
                        self.assertTrue(calls)
                finally:
                    release.set()
                    if refresh.worker:
                        refresh.worker.join(5)
                    snapshot.close()

    def test_snapshot_fixture_rejects_tampering_and_revocation(self):
        job=self.jobs[0]
        args=(job["job_id"],"fixture-model-v1","1"*64,"2"*64)
        snapshot=SnapshotLedger(self.root/"snapshot",SETTINGS)
        try:
            snapshot.reconcile("a"*40,[job],100)
            lease=snapshot.claim_fixture(*args,101)
            with patch("review_daemon.prepare_fixture",side_effect=AssertionError("must not invoke")):
                for changed in ({**lease,"nonce":"wrong"},
                                {**lease,"job":{**job,"archive_sha256":"0"*64}},
                                {**lease,"contract":{**lease["contract"],"skill_sha256":"0"*64}}):
                    self.assertFalse(snapshot.complete_fixture(changed,self.archive,SCANNER,102))
            bad=self.root/"bad.tgz"
            bad.write_bytes(b"altered")
            with self.assertRaises(ValueError):
                snapshot.complete_fixture(lease,bad,SCANNER,102)
            self.assertIsNone(snapshot.fixture_receipt(lease["execution_id"]))
            def revoke_after_validation(*a):
                value=prepare_fixture(*a)
                snapshot.reconcile("b"*40,[],103)
                snapshot.reconcile("c"*40,[job],104)
                return value
            with patch("review_daemon.prepare_fixture",side_effect=revoke_after_validation):
                self.assertFalse(snapshot.complete_fixture(lease,self.archive,SCANNER,105))
            self.assertIsNone(snapshot.fixture_receipt(lease["execution_id"]))
            retry=snapshot.claim_fixture(*args,164)
            self.assertIsNotNone(retry)
            snapshot.stale(165)
            with patch("review_daemon.prepare_fixture",side_effect=AssertionError("must not invoke")):
                self.assertFalse(snapshot.complete_fixture(retry,self.archive,SCANNER,166))
        finally:
            snapshot.close()

    def test_slow_pipe_and_closed_pipe_process_checkpoints(self):
        script=str(Path(sys.executable).resolve())
        calls=[]
        def keep():
            calls.append(time.monotonic())
            return True
        slow="import sys,time;sys.stdin.read();time.sleep(.35);print('ok')"
        result=bounded_process([script,"-I","-S","-c",slow],b"{}",self.root,checkpoint=keep)
        self.assertEqual(result.strip(),b"ok")
        self.assertGreaterEqual(len(calls),3)
        # Also check after EOF, while the child remains alive.
        closed="import os,sys,time;sys.stdin.read();os.close(1);time.sleep(20)"
        calls.clear()
        start=time.monotonic()
        with self.assertRaisesRegex(ValueError,"reservation revoked"):
            bounded_process([script,"-I","-S","-c",closed],b"{}",self.root,
                            timeout=10,checkpoint=lambda:keep() and len(calls)<5)
        self.assertLess(time.monotonic()-start,5)

    def test_pipe_checkpoint_observes_actual_snapshot_revocation(self):
        script=str(Path(sys.executable).resolve())
        child="import sys,time;sys.stdin.read();time.sleep(20)"
        job=self.jobs[0]
        snapshot=SnapshotLedger(self.root/"snapshot",SETTINGS)
        try:
            snapshot.reconcile("a"*40,[job],100)
            lease=snapshot.claim_fixture(job["job_id"],"fixture-model-v1","1"*64,"2"*64,101)
            calls=[]
            def refresh():
                now=102+len(calls)
                calls.append(now)
                if len(calls)==4:
                    snapshot.reconcile("b"*40,[],now)
                return snapshot.heartbeat_fixture(lease,now)
            with self.assertRaisesRegex(ValueError,"reservation revoked"):
                bounded_process([script,"-I","-S","-c",child],b"{}",self.root,
                                timeout=10,checkpoint=refresh)
            self.assertEqual(len(calls),4)
            self.assertFalse(snapshot.heartbeat_fixture(lease,110))
            self.assertIsNone(snapshot.fixture_receipt(lease["execution_id"]))
        finally:
            snapshot.close()

    def test_scanner_output_bounds_and_revokes_during_execution(self):
        script=Path(sys.executable).resolve()
        noisy="import sys,time;sys.stdout.write('x'*65536);sys.stdout.flush();time.sleep(20)"
        start=time.monotonic()
        with self.assertRaisesRegex(ValueError,"output limit"):
            scanner_output(script,["-I","-S","-c",noisy],self.root/"noisy.json",64,10)
        self.assertLess(time.monotonic()-start,5)
        self.assertEqual((self.root/"noisy.json").stat().st_size,0)
        calls=[]
        def keep():
            calls.append(time.monotonic())
            return len(calls)<4
        slow="import os,time;os.close(1);time.sleep(20)"
        start=time.monotonic()
        with self.assertRaisesRegex(ValueError,"reservation revoked"):
            scanner_output(script,["-I","-S","-c",slow],self.root/"slow.json",64,10,keep)
        self.assertLess(time.monotonic()-start,5)
        self.assertEqual((self.root/"slow.json").stat().st_size,0)

    def test_group_signal_exit_race_reaps_child_and_preserves_revocation(self):
        script=Path(sys.executable).resolve()
        spawn=subprocess.Popen
        children=[];calls=[]
        def launch(*args,**kwargs):
            child=spawn(*args,**kwargs)
            children.append(child)
            return child
        def keep():
            calls.append(True)
            return len(calls)<2
        def denied_after_exit(pid,sig):
            self.assertEqual(pid,children[0].pid)
            children[0].wait(timeout=2)
            raise PermissionError("simulated exited group")
        path=self.root/"exit-race.json"
        with patch("review_worker.subprocess.Popen",side_effect=launch),patch("review_worker.os.killpg",side_effect=denied_after_exit):
            with self.assertRaisesRegex(ValueError,"reservation revoked"):
                scanner_output(script,["-I","-S","-c","print('fixture')"],path,64,10,keep)
        self.assertIsNotNone(children[0].returncode)
        self.assertTrue(children[0].stdout.closed)
        self.assertEqual(path.stat().st_size,0)

    def test_group_signal_live_refusal_reaps_owned_child_and_fails_closed(self):
        script=Path(sys.executable).resolve()
        spawn=subprocess.Popen
        children=[];calls=[]
        def launch(*args,**kwargs):
            child=spawn(*args,**kwargs)
            children.append(child)
            return child
        def keep():
            calls.append(True)
            return len(calls)<2
        path=self.root/"group-refused.json"
        started=time.monotonic()
        with patch("review_worker.subprocess.Popen",side_effect=launch),patch("review_worker.os.killpg",side_effect=PermissionError("simulated live group refusal")):
            with self.assertRaisesRegex(RuntimeError,"process-group cleanup refused"):
                scanner_output(script,["-I","-S","-c","import time;time.sleep(20)"],path,64,10,keep)
        self.assertLess(time.monotonic()-started,5)
        self.assertIsNotNone(children[0].returncode)
        self.assertTrue(children[0].stdout.closed)
        self.assertEqual(path.stat().st_size,0)

    def test_real_scanner_checkpoint_preserves_bytes_and_fences_revocation(self):
        job=self.jobs[0]
        first=self.root/"first";first.mkdir()
        second=self.root/"second";second.mkdir()
        prepared,receipt=prepare_fixture(job,self.archive,SCANNER,first)
        calls=[]
        def keep():
            calls.append(True)
            return True
        archive_calls=[]
        def keep_archive():
            self.assertEqual(calls,[])
            archive_calls.append(True)
            return True
        checked,validated=prepare_fixture(job,self.archive,SCANNER,second,
                                          scanner_checkpoint=keep,archive_checkpoint=keep_archive)
        self.assertGreaterEqual(len(archive_calls),2)
        self.assertGreaterEqual(len(calls),8)
        self.assertEqual(validated,receipt)
        for name in ("packet.json","result.json","validation.json"):
            self.assertEqual((checked/name).read_bytes(),(prepared/name).read_bytes())
        self.assertEqual((second/"report.json").read_bytes(),(first/"report.json").read_bytes())
        snapshot=SnapshotLedger(self.root/"scanner-snapshot",SETTINGS)
        try:
            snapshot.reconcile("a"*40,[job],100)
            lease=snapshot.claim_fixture(job["job_id"],"fixture-model-v1","1"*64,"2"*64,101)
            calls.clear()
            def revoke():
                now=102+len(calls)
                calls.append(now)
                if len(calls)==2:
                    snapshot.reconcile("b"*40,[],now)
                return snapshot.heartbeat_fixture(lease,now)
            third=self.root/"third";third.mkdir()
            with self.assertRaisesRegex(ValueError,"reservation revoked"):
                prepare_fixture(job,self.archive,SCANNER,third,scanner_checkpoint=revoke)
            self.assertEqual((third/"report.json").stat().st_size,0)
            self.assertFalse(snapshot.heartbeat_fixture(lease,110))
            self.assertIsNone(snapshot.fixture_receipt(lease["execution_id"]))
        finally:
            snapshot.close()

    def test_process_output_timeout_and_env_scrub(self):
        script=str(Path(sys.executable).resolve())
        with self.assertRaises(ValueError):
            bounded_process([script,"-I","-S","-c","import sys;sys.stdin.read();sys.stdout.write('x'*65536)"],b"{}",self.root,max_output=64)
        with self.assertRaises(ValueError):
            bounded_process([script,"-I","-S","-c","import time;time.sleep(10)"],b"{}",self.root,timeout=.1)
        with patch.dict(os.environ,{"SPYCANARY_SECRET":"hidden"}):
            result=bounded_process([script,"-I","-S","-c","import os,sys;sys.stdin.read();print(os.environ.get('SPYCANARY_SECRET','not-present'))"],b"{}",self.root)
        self.assertEqual(result.strip(),b"not-present")


@unittest.skipUnless(os.name=="posix","private POSIX mcode contract")
class McodeContractTests(unittest.TestCase):
    def setUp(self):
        import review_mcode as adapter
        self.adapter=adapter
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        data,policy,queue,archive=fixture(self.root)
        job=validate_queue(queue,data,{PROFILE},{ARTIFACT})[0]
        private=self.root/"prepare";private.mkdir(mode=0o700)
        prepared,_=prepare_fixture(job,archive,SCANNER,private)
        self.packet=(prepared/"packet.json").read_bytes()
        self.result=(prepared/"result.json").read_bytes()
        self.private=self.root/"contract";self.private.mkdir(mode=0o700)
        self.cwd=self.root/"empty";self.cwd.mkdir(mode=0o700)
        self.data=self.root/"data-dir";self.data.mkdir(mode=0o700)
        self.executable=self.root/"never-launch"
        self.executable.write_text("#!/bin/sh\\nexit 91\\n")
        self.executable.chmod(0o700)
        self.profile=adapter.LocalProfile(
            self.executable,"custom_provider:fixture/selected-model",
            "fixture-reported-provider","fixture-reported-model",
            self.cwd,self.data,adapter.SCHEMA_PATH)
        self.plan=adapter.build_plan(self.profile,self.packet,SCANNER,self.private)
        self.wrapper={"schemaVersion":1,"type":"exec.result","runId":"run_fixture",
                      "sessionId":"session_fixture","turnId":"turn_fixture","status":"succeeded",
                      "output":self.result.decode(),"model":{"providerId":"fixture-reported-provider",
                      "modelId":"fixture-reported-model"},"durationMs":100,
                      "usage":{"totalTokens":3,"inputTokens":2,"outputTokens":1}}

    def complete(self,wrapper=None,code=0,raw=None,packet=None,checkpoint=None):
        if raw is None:
            raw=json.dumps(self.wrapper if wrapper is None else wrapper).encode()
        return self.adapter.parse_completion(
            self.plan,code,raw,self.packet if packet is None else packet,
            SCANNER,self.private,checkpoint)

    def test_immutable_fixed_argv_and_validated_synthetic_completion(self):
        a=self.adapter
        def synthetic_runner(plan):
            self.assertFalse(plan.execution_enabled)
            self.assertEqual(plan.argv,(str(self.executable),"exec","--cwd",str(self.cwd),
                "--input","-","--input-format","text","--model","custom_provider:fixture/selected-model",
                "--advisor","off","--permission","smart","--timeout","10m","--max-steps","12",
                "--output-format","json","--output-schema",str(a.SCHEMA_PATH),"--no-ptc"))
            self.assertEqual(plan.prompt,a.POLICY+self.packet)
            self.assertNotIn(b"PRIVATE_DO_NOT_EXPORT",plan.prompt)
            self.assertNotIn(b"private-filename",plan.prompt)
            self.assertEqual(plan.data_dir,self.data)
            return 0,json.dumps(self.wrapper).encode()
        code,raw=synthetic_runner(self.plan)
        receipt=self.complete(raw=raw,code=code)
        self.assertTrue(receipt["human_review_required"])
        self.assertEqual(receipt["result_sha256"],hashlib.sha256(self.result).hexdigest())
        self.assertEqual(receipt["runtime_behavior"],"untested")
        self.assertEqual(list(self.private.iterdir()),[])
        self.assertNotIn("fixture-reported",repr(self.plan))
        self.assertNotIn(str(self.executable),repr(self.profile))

    def test_fail_closed_wrapper_and_payload(self):
        a=self.adapter
        for key in self.wrapper.keys()-{"usage"}:
            bad=dict(self.wrapper);del bad[key]
            with self.subTest(missing=key),self.assertRaises(a.ContractError):
                self.complete(bad)
        for change in (
            {"unknown":"PRIVATE"},
            {"schemaVersion":True},
            {"schemaVersion":2},
            {"status":"failed"},
            {"status":"cancelled"},
            {"status":"timeout"},
            {"status":"limit_exceeded"},
            {"type":"exec.started"},
            {"durationMs":600001},
            {"model":{"providerId":"custom_provider:fixture","modelId":"selected-model"}},
            {"model":{"providerId":"fixture-reported-provider","modelId":"wrong"}},
            {"model":{"providerId":"fixture-reported-provider","modelId":"fixture-reported-model","extra":1}},
            {"usage":{"inputTokens":-1,"totalTokens":3,"outputTokens":1}},
            {"output":{"items":[]}},
            {"output":"x"*(a.MAX_RESULT+1)},
            {"output":'{"runtime_behavior":"untested","runtime_behavior":"tested"}'},
        ):
            with self.subTest(keys=list(change)),self.assertRaises(a.ContractError):
                self.complete({**self.wrapper,**change})
        for raw in (b"",b"\\xff",b"x"*(a.MAX_WRAPPER+1),
                    b'{"schemaVersion":1,"schemaVersion":1}',b'{"n":NaN}',
                    b"["*1200+b"]"*1200):
            with self.assertRaises(a.ContractError):
                self.complete(raw=raw)
        with self.assertRaises(a.ContractError):
            self.complete(code=6)
        with self.assertRaises(a.ContractError):
            self.complete(code=True)
        bad=json.loads(self.result);bad["report_sha256"]="0"*64
        with self.assertRaises(a.ContractError) as caught:
            self.complete({**self.wrapper,"output":json.dumps(bad)})
        self.assertNotIn("0"*64,str(caught.exception))
        bad=json.loads(self.result)
        bad["items"]=[{"evidence_ids":["0"*64],"classification":"unresolved",
                      "confidence":"low","rationale":"fixture"}]
        with self.assertRaises(a.ContractError):
            self.complete({**self.wrapper,"output":json.dumps(bad)})
        with self.assertRaises(a.ContractError):
            self.complete(packet=self.packet+b" ")
        self.assertEqual(list(self.private.iterdir()),[])

    def test_preflight_identity_paths_and_cancellation(self):
        from dataclasses import replace
        a=self.adapter
        for changes in (
            {"executable":Path("mcode")},
            {"model":"--permission/off"},
            {"expected_model":""},
            {"cwd":self.data},
            {"schema":self.executable},
        ):
            with self.assertRaises(a.ContractError):
                replace(self.profile,**changes)
        (self.cwd/"unexpected").touch()
        with self.assertRaises(a.ContractError):
            a.build_plan(self.profile,self.packet,SCANNER,self.private)
        (self.cwd/"unexpected").unlink()
        bad=json.loads(self.packet);bad["body"]["private"]="PRIVATE"
        with self.assertRaises(a.ContractError):
            a.build_plan(self.profile,json.dumps(bad).encode(),SCANNER,self.private)
        with self.assertRaises(a.ContractError):
            a.build_plan(self.profile,self.packet+b" ",SCANNER,self.private)
        with self.assertRaises(a.ContractError):
            self.complete(checkpoint=lambda:False)
        calls=[]
        def revoke_during_validation():
            calls.append(1)
            return len(calls)<4
        with self.assertRaises(a.ContractError):
            self.complete(checkpoint=revoke_during_validation)
        self.assertGreaterEqual(len(calls),4)
        self.assertEqual(list(self.private.iterdir()),[])

    def modern(self):
        from dataclasses import replace
        a=self.adapter
        profile=replace(self.profile,model="custom_provider:fixture/synthetic/fixture-model",
                        expected_provider="custom_provider:fixture",
                        expected_model="synthetic/fixture-model",
                        completion_format=a.MCODE_093_COMPLETION)
        self.plan=a.build_plan(profile,self.packet,SCANNER,self.private)
        identity={"providerId":"custom_provider:fixture","modelId":"synthetic/fixture-model",
                  "variant":"thinking","providerSource":"custom_provider",
                  "providerKind":"custom","protocol":"openai-completions"}
        return {**self.wrapper,"output":json.loads(self.result),
                "requestedModel":identity,
                "model":{**identity,"structuredOutputMode":"native_strict"},
                "usage":{"totalTokens":0,"inputTokens":0,"outputTokens":0},
                "usageSource":"completed_responses","usageIncomplete":False,
                "usageTotalIncludesCacheRead":True}

    def test_observed_mcode_093_exact_nested_selector_and_object(self):
        wrapper=self.modern()
        self.assertFalse(self.plan.execution_enabled)
        self.assertEqual(self.plan.completion_format,self.adapter.MCODE_093_COMPLETION)
        self.assertIn("custom_provider:fixture/synthetic/fixture-model",self.plan.argv)
        receipt=self.complete(wrapper)
        normalized=json.dumps(wrapper["output"],sort_keys=True,separators=(",",":"),
                              ensure_ascii=False,allow_nan=False).encode()
        self.assertEqual(receipt["result_sha256"],hashlib.sha256(normalized).hexdigest())
        self.assertTrue(receipt["human_review_required"])
        self.assertEqual(receipt["runtime_behavior"],"untested")
        wrapper["output"]=dict(reversed(list(wrapper["output"].items())))
        self.assertEqual(self.complete(wrapper)["result_sha256"],receipt["result_sha256"])
        self.assertEqual(list(self.private.iterdir()),[])

    def test_observed_mcode_093_refuses_mixed_extra_and_invalid_shapes(self):
        a=self.adapter
        wrapper=self.modern()
        for key in wrapper:
            bad=dict(wrapper);del bad[key]
            with self.subTest(missing=key),self.assertRaises(a.ContractError):
                self.complete(bad)
        for changes in (
            {"extra":"fixture"}, {"schemaVersion":True}, {"status":"failed"},
            {"type":"exec.started"}, {"durationMs":600001},
            {"output":self.result.decode()}, {"output":[]},
            {"output":{**wrapper["output"],"private":"x"*(a.MAX_RESULT+1)}},
            {"usageSource":"other"}, {"usageIncomplete":True},
            {"usageIncomplete":0}, {"usageTotalIncludesCacheRead":1},
            {"usage":{**wrapper["usage"],"extra":0}},
            {"usage":{**wrapper["usage"],"totalTokens":True}},
            {"usage":{**wrapper["usage"],"totalTokens":-1}},
            {"usage":{**wrapper["usage"],"totalTokens":2**63}},
            {"requestedModel":{**wrapper["requestedModel"],"modelId":"fixture-model"}},
            {"requestedModel":{**wrapper["requestedModel"],"providerId":"custom_provider:other"}},
            {"requestedModel":{**wrapper["requestedModel"],"variant":"default"}},
            {"requestedModel":{**wrapper["requestedModel"],"extra":True}},
            {"model":{**wrapper["model"],"modelId":"other"}},
            {"model":{**wrapper["model"],"providerKind":"oauth"}},
            {"model":{**wrapper["model"],"providerSource":"oauth"}},
            {"model":{**wrapper["model"],"protocol":"openai-responses"}},
            {"model":{**wrapper["model"],"structuredOutputMode":"fallback"}},
            {"model":{**wrapper["model"],"extra":True}},
            {"output":{**wrapper["output"],"report_sha256":"0"*64}},
            {"output":{**wrapper["output"],"items":[{"classification":"unresolved",
                        "confidence":"low","evidence_ids":["0"*64],"rationale":"fixture"}]}},
        ):
            with self.subTest(keys=list(changes)),self.assertRaises(a.ContractError):
                self.complete({**wrapper,**changes})
        for raw in (
            json.dumps(wrapper).replace('"schemaVersion": 1','"schemaVersion": 1,"schemaVersion": 1',1).encode(),
            json.dumps(wrapper).replace('"runtime_behavior": "untested"',
                '"runtime_behavior":"untested","runtime_behavior":"tested"',1).encode(),
            json.dumps(wrapper).replace('"durationMs": 100','"durationMs":NaN',1).encode(),
            b"x"*(a.MAX_WRAPPER+1),
        ):
            with self.assertRaises(a.ContractError):
                self.complete(raw=raw)
        with self.assertRaises(a.ContractError):
            self.complete(wrapper,code=4)
        with self.assertRaises(a.ContractError):
            self.complete(wrapper,code=True)
        with self.assertRaises(a.ContractError):
            self.complete(self.wrapper)
        self.assertEqual(list(self.private.iterdir()),[])

    def test_observed_mcode_093_local_identity_and_lease_checks(self):
        from dataclasses import replace
        a=self.adapter
        wrapper=self.modern()
        with self.assertRaises(a.ContractError):
            replace(self.profile,completion_format=a.MCODE_093_COMPLETION)
        for model in ("custom_provider:fixture/--option",
                      "custom_provider:fixture/one/two/three"):
            with self.assertRaises(a.ContractError):
                replace(self.profile,model=model,expected_provider="custom_provider:fixture",
                        expected_model=model.split("/",1)[1],completion_format=a.MCODE_093_COMPLETION)
        with self.assertRaises(a.ContractError):
            self.complete(wrapper,packet=self.packet+b" ")
        with self.assertRaises(a.ContractError):
            self.complete(wrapper,checkpoint=lambda:False)
        calls=[]
        def revoke_during_validation():
            calls.append(1)
            return len(calls)<4
        with self.assertRaises(a.ContractError):
            self.complete(wrapper,checkpoint=revoke_during_validation)
        self.assertGreaterEqual(len(calls),4)
        self.assertEqual(list(self.private.iterdir()),[])


if __name__=="__main__":unittest.main()
