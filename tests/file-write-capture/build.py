"""Compile only the frozen first-party fixture source corpus; no execution."""
from pathlib import Path
import subprocess
import verify
import trace_writes as detector

ROOT = Path(__file__).resolve().parent

def main():
    manifest = verify.corpus(ROOT)
    (ROOT/"bin").mkdir()
    artifacts={}
    for subject in manifest["subjects"]:
        binary=ROOT/"bin"/subject
        subprocess.run(["/usr/bin/gcc","-O0","-fcf-protection=none","-fno-builtin","-fno-pie","-no-pie",
                        "-fno-stack-protector",str(ROOT/"subjects"/(subject+".c")),"-o",str(binary)],
                       check=True,timeout=10,stdin=subprocess.DEVNULL,
                       env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        binary.chmod(0o555)
        artifacts[subject]=verify.sha_file(binary,1024*1024)
    verify.require(len(set(artifacts.values()))==len(artifacts))
    (ROOT/"artifacts.json").write_bytes(detector.canonical(artifacts))
    (ROOT/"artifacts.json").chmod(0o444)

if __name__=="__main__":
    main()
