#!/usr/bin/env python3
"""Local fixture-only queue consumer. No model, credential or publication integration."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.error import HTTPError
from urllib.request import Request, build_opener

from audit_allowlist import MAX_ARCHIVE, extract_tgz, NoRedirect
from discover_npm import canonical, candidate, metadata, fetch_archive
from review_queue import MAX_QUEUE_BYTES, JOB_FIELDS, POLICY_ID, job_identity, validate_queue, exact_fields
from build import require, token, sha

MAX_ATTEMPTS = 2
LEASE_SECONDS = 1200
POLL_SECONDS = 300
MAX_PACKET = 48 * 1024
MAX_RESULT = 16 * 1024
MAX_REPORT = 64 * 1024 * 1024
MAX_LEDGER_JOBS = 5000
FAKE_ADAPTER = "fixture-no-model-v1"


def config(path):
    with path.open("rb") as f:
        raw=f.read(64*1024+1)
    require(len(raw)<=64*1024,"worker config size limit")
    value=json.loads(raw)
    exact_fields(value,("schema_version","repository","profiles","artifact_ids"))
    require(value["schema_version"]==1 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}",value["repository"]),"invalid trusted repository")
    for field in ("profiles","artifact_ids"):
        rows=value[field]
        require(isinstance(rows,list) and 0<len(rows)<=20 and len(set(rows))==len(rows),"invalid worker allowlist")
        for row in rows:token(row)
    return value


def private_root(path):
    root=path.absolute()
    require(root==root.resolve(),"worker state path must not contain symlinks or traversal")
    root.mkdir(mode=0o700,exist_ok=True)
    mode=root.stat().st_mode
    require(root.is_dir() and not root.is_symlink() and mode&0o077==0,"worker state directory must be private")
    return root


class Ledger:
    def __init__(self, root):
        require(os.name=="posix","local fixture worker requires POSIX file handling")
        self.root=private_root(root)
        db=self.root/"ledger.sqlite3"
        if not db.exists():
            fd=os.open(db,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            os.close(fd)
        require(db.is_file() and not db.is_symlink() and db.stat().st_mode&0o077==0,"invalid worker database")
        self.connection=sqlite3.connect(db,timeout=5,isolation_level=None)
        self.connection.row_factory=sqlite3.Row
        self.connection.executescript("""
          CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY, body BLOB NOT NULL, adapter TEXT NOT NULL,
            state TEXT NOT NULL, attempts INTEGER NOT NULL, next_at INTEGER NOT NULL,
            lease_until INTEGER, nonce TEXT, result_sha256 TEXT
          );
          CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)

    def close(self):
        self.connection.close()

    def enqueue(self,jobs):
        db=self.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            count=db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
            added=0
            for job in jobs:
                exact_fields(job,(*JOB_FIELDS,"record_sha256","review_profile_id","requested_at","review_policy_id","job_id"))
                require(job["review_policy_id"]==POLICY_ID and job_identity({k:v for k,v in job.items() if k!="job_id"})==job["job_id"],"invalid local job identity")
                raw=canonical(job)
                old=db.execute("SELECT body,adapter FROM jobs WHERE id=?",(job["job_id"],)).fetchone()
                if old:
                    require(old["body"]==raw and old["adapter"]==FAKE_ADAPTER,"immutable local job conflict")
                else:
                    require(count+added<MAX_LEDGER_JOBS,"local queue limit")
                    db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?)",(job["job_id"],raw,FAKE_ADAPTER,"queued",0,0,None,None,None))
                    added+=1
            db.execute("COMMIT")
            return added
        except BaseException:
            db.execute("ROLLBACK");raise

    def claim(self,now):
        db=self.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("UPDATE jobs SET state=CASE WHEN attempts>=? THEN 'failed' ELSE 'queued' END, next_at=?, lease_until=NULL, nonce=NULL WHERE state='leased' AND lease_until<=?",(MAX_ATTEMPTS,now+60,now))
            if db.execute("SELECT 1 FROM jobs WHERE state='leased'").fetchone():
                db.execute("COMMIT");return None
            row=db.execute("SELECT * FROM jobs WHERE state='queued' AND next_at<=? AND attempts<? ORDER BY id LIMIT 1",(now,MAX_ATTEMPTS)).fetchone()
            if not row:
                db.execute("COMMIT");return None
            nonce=uuid.uuid4().hex
            db.execute("UPDATE jobs SET state='leased',attempts=attempts+1,lease_until=?,nonce=? WHERE id=?",(now+LEASE_SECONDS,nonce,row["id"]))
            db.execute("COMMIT")
            return {"job":json.loads(row["body"]),"id":row["id"],"nonce":nonce,"attempt":row["attempts"]+1}
        except BaseException:
            db.execute("ROLLBACK");raise

    def finish(self,lease,now,result_sha256=None):
        if result_sha256 is None:
            state="failed" if lease["attempt"]>=MAX_ATTEMPTS else "queued"
            next_at=now+min(3600,60*2**(lease["attempt"]-1))
        else:
            sha(result_sha256)
            state="awaiting_human_review";next_at=0
        cursor=self.connection.execute("UPDATE jobs SET state=?,next_at=?,lease_until=NULL,nonce=NULL,result_sha256=? WHERE id=? AND nonce=? AND state='leased' AND lease_until>?",(state,next_at,result_sha256,lease["id"],lease["nonce"],now))
        require(cursor.rowcount==1,"local job lease no longer valid")

    def meta(self,key,default=""):
        row=self.connection.execute("SELECT value FROM meta WHERE key=?",(key,)).fetchone()
        return row["value"] if row else default

    def set_meta(self,key,value):
        self.connection.execute("INSERT OR REPLACE INTO meta VALUES(?,?)",(key,str(value)))


def queue_url(repository):
    require(isinstance(repository,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}",repository),"invalid trusted queue repository")
    return "https://raw.githubusercontent.com/"+repository+"/main/docs/api/v1/review-jobs.json"


def fetch_queue(url,etag):
    headers={"User-Agent":"spycanary-review-worker","Accept":"application/json"}
    if etag:headers["If-None-Match"]=etag
    try:
        with build_opener(NoRedirect()).open(Request(url,headers=headers),timeout=30) as src:
            data=bytearray();deadline=time.monotonic()+60
            while chunk:=src.read(65536):
                require(time.monotonic()<=deadline,"queue download deadline")
                data.extend(chunk);require(len(data)<=MAX_QUEUE_BYTES,"queue byte limit")
            return 200,src.headers.get("ETag",""),bytes(data)
    except HTTPError as ex:
        if ex.code==304:
            return 304,etag,b""
        raise


def poll_once(ledger,settings,records,now,fetcher=fetch_queue):
    origin=queue_url(settings["repository"])
    previous=ledger.meta("queue_origin")
    require(not previous or previous==origin,"trusted queue origin changed; use new state")
    if now<int(ledger.meta("next_poll","0")):
        return "backoff"
    try:
        code,etag,raw=fetcher(origin,ledger.meta("etag"))
        require(isinstance(etag,str) and len(etag)<=256 and all(32<=ord(c)<127 for c in etag),"invalid queue ETag")
        if code==200:
            jobs=validate_queue(raw,records,set(settings["profiles"]),set(settings["artifact_ids"]))
            ledger.enqueue(jobs)
        elif code==304:
            require(bool(ledger.meta("etag")) and etag==ledger.meta("etag"),"unsolicited or mismatched queue not-modified")
        else:raise ValueError("unexpected queue response")
        ledger.set_meta("queue_origin",origin)
        ledger.set_meta("etag",etag)
        ledger.set_meta("failures",0)
        ledger.set_meta("next_poll",now+POLL_SECONDS)
        return "updated" if code==200 else "unchanged"
    except (ValueError,OSError,TypeError,KeyError):
        failures=min(8,int(ledger.meta("failures","0"))+1)
        ledger.set_meta("failures",failures)
        ledger.set_meta("next_poll",now+min(3600,60*2**(failures-1)))
        return "stale_error"


def copy_verified_archive(source,destination,job,checkpoint=None):
    # Operator-selected fixture path, traversed by no-follow directory descriptors.
    require(os.name=="posix","fixture worker requires POSIX no-follow file handling")
    if checkpoint is not None:require(checkpoint(),"fixture reservation revoked")
    p=source.absolute()
    parts=p.parts
    require(parts and parts[0]=="/" and all(part not in (".","..") for part in parts[1:]),"invalid archive path")
    fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in parts[1:-1]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=child
        srcfd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    finally:os.close(fd)
    h256=hashlib.sha256();h512=hashlib.sha512();count=0
    created=False
    try:
        with os.fdopen(srcfd,"rb") as src:
            require(stat.S_ISREG(os.fstat(src.fileno()).st_mode),"fixture archive must be regular")
            with destination.open("xb") as dst:
                created=True
                os.chmod(destination,0o600)
                while True:
                    if checkpoint is not None:require(checkpoint(),"fixture reservation revoked")
                    chunk=src.read(65536)
                    if not chunk:break
                    count+=len(chunk);require(count<=MAX_ARCHIVE,"archive byte limit")
                    h256.update(chunk);h512.update(chunk);dst.write(chunk)
        require(h256.hexdigest()==job["archive_sha256"] and "sha512-"+base64.b64encode(h512.digest()).decode()==job["registry_integrity"],"fixture archive integrity mismatch")
        if checkpoint is not None:require(checkpoint(),"fixture reservation revoked")
    except BaseException:
        if created:destination.unlink()
        raise


def prepare_verified_members(job,archive,private,checkpoint=None):
    original=private/"release.tgz";copy_verified_archive(archive,original,job,checkpoint)
    members=private/"members"
    try:
        extract_tgz(original,members,checkpoint)
    except BaseException:
        original.unlink()
        raise
    return original,members


def acquire_exact(job,destination):
    """Future explicit network-acquisition path for a validated queue job; not invoked by fixture CLI."""
    exact_fields(job,(*JOB_FIELDS,"record_sha256","review_profile_id","requested_at","review_policy_id","job_id"))
    require(job["review_policy_id"]==POLICY_ID and job_identity({k:v for k,v in job.items() if k!="job_id"})==job["job_id"],"invalid audit job")
    row={k:job[k] for k in ("artifact_id","package","os","cpu")}
    exact=candidate(row,metadata(job["package"],job["version"]))
    require(all(exact[k]==job[k] for k in exact),"registry immutable job metadata mismatch")
    require(fetch_archive(exact,destination)==job["archive_sha256"],"registry archive digest mismatch")


def bounded_process(args,packet,cwd,timeout=10,max_output=MAX_RESULT,checkpoint=None):
    """Bounded POSIX pipe transport; optional nonblocking ownership checkpoint."""
    require(len(packet)<=MAX_PACKET,"unsupported or oversized fixture transport")
    env={"HOME":str(cwd),"LANG":"C","LC_ALL":"C","PATH":"/usr/bin:/bin"}
    return _bounded_child(args,packet,cwd,env,timeout,max_output,checkpoint)


def _bounded_child(args,packet,cwd,env,timeout,max_output,checkpoint):
    require(os.name=="posix","unsupported fixture transport")
    require(args and Path(args[0]).is_absolute(),"explicit absolute fixture executable required")
    if checkpoint is not None:
        require(checkpoint(),"fixture reservation revoked")
    process=subprocess.Popen(args,stdin=subprocess.PIPE if packet is not None else subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,cwd=cwd,env=env,start_new_session=True)
    selected=selectors.DefaultSelector();output=bytearray();written=0;completed=False
    try:
        assert process.stdout
        os.set_blocking(process.stdout.fileno(),False)
        if packet is not None:
            assert process.stdin
            os.set_blocking(process.stdin.fileno(),False)
            selected.register(process.stdin,selectors.EVENT_WRITE)
        selected.register(process.stdout,selectors.EVENT_READ)
        end=time.monotonic()+timeout
        next_check=time.monotonic()
        while selected.get_map() or process.poll() is None:
            now=time.monotonic()
            remaining=end-now
            require(remaining>0,"fixture harness timeout")
            if checkpoint is not None and now>=next_check:
                require(checkpoint(),"fixture reservation revoked")
                next_check=now+0.1
            delay=min(remaining,0.1)
            if not selected.get_map():
                time.sleep(delay)
                continue
            for event,_ in selected.select(delay):
                pipe=event.fileobj
                if pipe is process.stdin:
                    try:
                        n=os.write(pipe.fileno(),packet[written:written+65536])
                        written+=n
                    except BlockingIOError:continue
                    except BrokenPipeError:raise ValueError("fixture discarded input")
                    if written==len(packet):
                        selected.unregister(pipe);pipe.close()
                else:
                    try:chunk=os.read(pipe.fileno(),4096)
                    except BlockingIOError:continue
                    if not chunk:
                        selected.unregister(pipe);pipe.close()
                    else:
                        require(len(output)+len(chunk)<=max_output,"fixture harness output limit")
                        output.extend(chunk)
        require(packet is None or written==len(packet),"fixture did not receive complete input")
        require(process.wait(timeout=max(0.001,end-time.monotonic()))==0,"fixture harness failed")
        if checkpoint is not None:
            require(checkpoint(),"fixture reservation revoked")
        completed=True
        return bytes(output)
    finally:
        try:
            selected.close()
            if not completed:
                _reap_cancelled_child(process)
        finally:
            for pipe in (process.stdin,process.stdout):
                if pipe and not pipe.closed:pipe.close()


def _reap_cancelled_child(process):
    try:
        os.killpg(process.pid,signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        # A short-lived child may exit before the group signal on macOS.
        try:
            process.wait(timeout=0.25)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)
            raise RuntimeError("fixture process-group cleanup refused")
        return
    process.wait(timeout=2)


FAKE_SCRIPT = """
import json,sys
p=json.load(sys.stdin)
e=p['body']['evidence']
items=[] if not e else [{'evidence_ids':[e[0]['evidence_id']],'classification':'unresolved','confidence':'low','rationale':'Synthetic fixture response; no model was invoked.'}]
print(json.dumps({'schema_version':1,'packet_sha256':p['packet_sha256'],'report_sha256':p['body']['report_sha256'],'runtime_behavior':'untested','items':items}))
"""


def private_write(path,raw):
    with path.open("xb") as f:
        os.chmod(path,0o600);f.write(raw)


def scanner_output(scanner,args,path,max_bytes,timeout,checkpoint=None):
    with path.open("xb") as f:
        os.fchmod(f.fileno(),0o600)
        raw=_bounded_child([str(scanner),*map(str,args)],None,None,
                           {"LANG":"C","LC_ALL":"C","PATH":"/usr/bin:/bin"},
                           timeout,max_bytes,checkpoint)
        f.write(raw)
    return raw


def fixture_receipt(job,validated):
    return {"schema_version":1,"job_id":job["job_id"],"adapter":FAKE_ADAPTER,
            "mode":"synthetic_fixture","publication":False,"human_review_required":True,
            "report_sha256":validated["report_sha256"],"result_sha256":validated["result_sha256"]}


def prepare_fixture(job, archive, scanner, private, scanner_checkpoint=None, archive_checkpoint=None):
    """Reproduce the pinned artifact and validate a fixed synthetic response."""
    original,members=prepare_verified_members(job,archive,private,archive_checkpoint)
    report=private/"report.json"
    raw=scanner_output(scanner,["scan",members,"--artifact-id",job["artifact_id"],"--version",job["version"],"--source-url",job["source_url"],"--archive-sha256",job["archive_sha256"]],report,MAX_REPORT,300,checkpoint=scanner_checkpoint)
    require(hashlib.sha256(raw).hexdigest()==job["report_sha256"],"canonical report changed")
    receipt={k:job[k] for k in ("artifact_id","version","package","os","cpu","source_url","registry_integrity","scope","archive_sha256","report_sha256")}
    receipt["scanned_at"]=job["requested_at"]
    rp=private/"receipt.json";private_write(rp,canonical(receipt))
    prepared=private/"prepared";prepared.mkdir(mode=0o700)
    packet=scanner_output(scanner,["review","export",original,report,rp],prepared/"packet.json",MAX_PACKET,300,checkpoint=scanner_checkpoint)
    p=json.loads(packet)
    require(p["body"]["limits_sha256"]==job["limits_sha256"] and p["body"]["ruleset_version"]==job["ruleset_version"] and p["body"]["scanner_version"]==job["scanner_version"],"review packet contract mismatch")
    isolated=private/"fixture-cwd";isolated.mkdir(mode=0o700)
    response=bounded_process([str(Path(sys.executable).resolve()),"-I","-S","-c",FAKE_SCRIPT],packet,isolated,checkpoint=scanner_checkpoint)
    private_write(prepared/"result.json",response)
    result=scanner_output(scanner,["review","validate",prepared/"packet.json",prepared/"result.json"],prepared/"validation.json",MAX_RESULT,30,checkpoint=scanner_checkpoint)
    v=json.loads(result)
    require(v["human_review_required"] is True and v["report_sha256"]==job["report_sha256"],"invalid local validation receipt")
    return prepared, v


def run_fixture(ledger,archive,scanner,now=None):
    """One explicit local fixture job; no external model or network calls."""
    clock=time.time if now is None else lambda:now
    lease=ledger.claim(int(clock()))
    if not lease:return "idle"
    job=lease["job"]
    try:
        scanner=scanner.resolve(strict=True)
        result_root=ledger.root/"results";result_root.mkdir(mode=0o700,exist_ok=True)
        require(result_root.is_dir() and not result_root.is_symlink() and result_root.stat().st_mode&0o077==0,"invalid private result directory")
        final=result_root/job["job_id"]
        if final.exists():
            # A crash after retaining files but before ledger finish must not invoke again.
            require(final.is_dir() and not final.is_symlink() and final.stat().st_mode&0o077==0,"invalid retained result")
            require({p.name for p in final.iterdir()}=={"packet.json","result.json","validation.json","worker.json"},"invalid retained result layout")
            worker=final/"worker.json"
            require(worker.is_file() and not worker.is_symlink() and worker.stat().st_size<=4096,"invalid worker receipt")
            worker_receipt=json.loads(worker.read_bytes())
            with tempfile.TemporaryDirectory(prefix="recover-",dir=ledger.root) as temp:
                check=Path(temp)/"validation.json"
                raw=scanner_output(scanner,["review","validate",final/"packet.json",final/"result.json"],check,MAX_RESULT,30)
                require((final/"validation.json").is_file() and not (final/"validation.json").is_symlink() and (final/"validation.json").stat().st_size<=MAX_RESULT and (final/"validation.json").read_bytes()==raw,"retained result validation changed")
                marker=json.loads(raw)
                require(marker["report_sha256"]==job["report_sha256"] and marker["human_review_required"] is True and worker_receipt==fixture_receipt(job,marker),"retained result identity mismatch")
                ledger.finish(lease,int(clock()),marker["result_sha256"])
            return "awaiting_human_review"
        with tempfile.TemporaryDirectory(prefix="fixture-",dir=ledger.root) as tmp:
            private=Path(tmp)
            prepared, v = prepare_fixture(job, archive, scanner, private)
            private_write(prepared/"worker.json",canonical(fixture_receipt(job,v)))
            require(not final.exists(),"result already retained")
            prepared.rename(final)
        ledger.finish(lease,int(clock()),v["result_sha256"])
        return "awaiting_human_review"
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        ledger.finish(lease,int(clock()))
        return "retry_or_failed"


if __name__=="__main__":
    p=argparse.ArgumentParser(description="Local offline fixture worker, no real model or publication")
    p.add_argument("queue",type=Path);p.add_argument("records",type=Path);p.add_argument("worker_config",type=Path)
    p.add_argument("state",type=Path);p.add_argument("archive",type=Path);p.add_argument("scanner",type=Path)
    a=p.parse_args()
    os.umask(0o077)
    settings=config(a.worker_config)
    with a.queue.open("rb") as f:raw=f.read(MAX_QUEUE_BYTES+1)
    jobs=validate_queue(raw,a.records,set(settings["profiles"]),set(settings["artifact_ids"]))
    require(len(jobs)==1,"fixture CLI requires exactly one reviewed queue job and its archive")
    ledger=Ledger(a.state)
    try:
        ledger.enqueue(jobs)
        print(json.dumps({"state":run_fixture(ledger,a.archive,a.scanner),"adapter":FAKE_ADAPTER,"publication":False}))
    finally:ledger.close()
