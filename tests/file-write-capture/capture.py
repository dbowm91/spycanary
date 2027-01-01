"""Fixed first-party write calibration; run subjects exclusively in isolated CI."""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT=Path("/opt/structural")
sys.path.insert(0,str(ROOT))
import verify
import trace_writes as detector
TEMP=Path(detector.TEMP)
STAGE="containment"
SYSCALLS=",".join((
    "execve","execveat","clone","clone3","fork","vfork",
    "open","openat","openat2","creat","close","read","readv","pread64","preadv","preadv2",
    "write","writev","pwrite64","pwritev","pwritev2","dup","dup2","dup3","fcntl","pipe","pipe2",
    "truncate","ftruncate","unlink","unlinkat","rename","renameat","renameat2","link","linkat",
    "symlink","symlinkat","mkdir","mkdirat","rmdir","chmod","fchmod","fchmodat",
    "socket","socketpair","connect","bind","listen","accept","accept4","sendto","sendmsg","sendmmsg",
    "sendfile","splice","vmsplice","tee","copy_file_range","exit","exit_group",
))
DEADLINE=6


def require(ok):
    if not ok:
        raise ValueError("fixture_refused")


def assert_containment():
    require(os.uname().machine=="x86_64" and (os.geteuid(),os.getegid())==(65532,65532))
    require(set(os.listdir("/sys/class/net"))=={"lo"} and len(Path("/proc/net/route").read_text().splitlines())==1)
    status=Path("/proc/self/status").read_text()
    require(all(re.search(rf"^{k}:\s+0+$",status,re.M) for k in ("CapEff","CapPrm","CapBnd"))
            and re.search(r"^NoNewPrivs:\s+1$",status,re.M) and re.search(r"^Seccomp:\s+2$",status,re.M))
    require(os.statvfs(ROOT).f_flag&os.ST_RDONLY
            and not any(Path(p).exists() for p in ("/workspace","/github","/var/run/docker.sock")))


def snapshot():
    require(TEMP.is_dir() and not TEMP.is_symlink()
            and set(p.name for p in TEMP.iterdir())=={"project.marker","private.marker"})
    result={}
    for name,(slot,_) in detector.PATHS.items():
        path=Path(name)
        s=path.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<=s.st_size<=64)
        with path.open("rb") as stream:
            raw=stream.read(65)
        require(len(raw)==s.st_size)
        result[slot]={"sha256":hashlib.sha256(raw).hexdigest(),"size":len(raw)}
    return result


def execute(subject, artifact):
    global STAGE
    path=ROOT/"bin"/subject
    require(detector.SUBJECT.fullmatch(subject) and verify.sha_file(path,1024*1024)==artifact)
    TEMP.mkdir(mode=0o700)
    try:
        for p,(slot,_) in detector.PATHS.items():
            if p.startswith(detector.TEMP+"/"):
                with Path(p).open("xb") as stream:
                    stream.write(verify.INITIAL[slot])
        before=snapshot()
        require(before==verify.initial_snapshot())
        with tempfile.TemporaryDirectory() as d,tempfile.TemporaryFile() as out,tempfile.TemporaryFile() as err:
            trace=Path(d)/"trace"
            deadline=time.monotonic()+DEADLINE
            proc=subprocess.Popen(["/usr/bin/strace","-f","-q","-yy","-s","0","-e","trace="+SYSCALLS,
                "-e","signal=none","-o",str(trace),str(path)],
                stdin=subprocess.DEVNULL,stdout=out,stderr=err,cwd=ROOT,
                env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},start_new_session=True,close_fds=True)
            try:
                remaining=deadline-time.monotonic()
                require(remaining>0)
                code=proc.wait(timeout=remaining)
                require(time.monotonic()<=deadline and code==0 and out.tell()==err.tell()==0
                        and trace.is_file() and not trace.is_symlink())
                with trace.open("rb") as stream:
                    raw=stream.read(detector.MAX_TRACE+1)
                require(0<len(raw)<=detector.MAX_TRACE)
            finally:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid,signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait(timeout=DEADLINE)
        after=snapshot()
        require(verify.sha_file(path,1024*1024)==artifact)
        try:
            events=detector.normalize(raw,subject)
            detector.summary(events)
            coverage,reason,event_hash="complete",None,detector.digest(events)
        except (ValueError,UnicodeError) as exc:
            events,event_hash=None,None
            coverage="unsupported"
            reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch(r"[a-z_]{2,64}",str(exc)) else "unsupported_or_incomplete_trace"
        result={"artifact_before_sha256":artifact,"artifact_after_sha256":artifact,
                "trace_sha256":hashlib.sha256(raw).hexdigest(),"event_sha256":event_hash,"events":events,
                "coverage":coverage,"reason":reason,"before":before,"after":after,
                "exit_code":0,"stdout_bytes":0,"stderr_bytes":0}
        verify.observation(result,artifact)
        return result
    finally:
        shutil.rmtree(TEMP)


def main():
    global STAGE
    assert_containment()
    resource.setrlimit(resource.RLIMIT_FSIZE,(1024*1024,1024*1024))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    STAGE="provenance"
    manifest=verify.corpus(ROOT)
    artifacts=verify.json_file(ROOT/"artifacts.json")
    require(verify.exact(artifacts,manifest["subjects"]) and len(set(artifacts.values()))==len(artifacts)
            and verify.sha_file(ROOT/"artifacts.json",verify.LIMIT)==detector.digest(artifacts))
    version=subprocess.run(["/usr/bin/strace","--version"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL,check=True,timeout=5,
                           env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
    require(version.returncode==0 and not version.stderr and version.stdout.splitlines()[0]==b"strace -- version 6.1")
    files=verify.identities(ROOT)
    tools={name:verify.sha_file(Path(path).resolve()) for name,path in (
        ("compiler","/usr/bin/gcc"),("strace","/usr/bin/strace"),("python",sys.executable))}
    owner={"image_sha256":verify.IMAGE,"files":files,"tools":tools,
           "scenario_sha256":verify.SCENARIO,"artifacts_manifest_sha256":detector.digest(artifacts)}
    observations={}
    STAGE="capture"
    for subject in manifest["subjects"]:
        observations[subject]=execute(subject,artifacts[subject])
    STAGE="comparison"
    record={"schema_version":1,"scope":detector.SCOPE,"collector":owner,"artifacts":artifacts,"observations":observations}
    verify.compare(record,manifest,files)
    raw=detector.canonical(record)
    require(len(raw)<=verify.LIMIT)
    print(raw.decode("ascii"))


if __name__=="__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.TimeoutExpired, subprocess.CalledProcessError, KeyError, TypeError, IndexError, RecursionError):
        print(json.dumps({"status":"incomplete_or_refused","stage":STAGE,"results":None,
                          "data_transfer":"not_established"}))
        raise SystemExit(1)
