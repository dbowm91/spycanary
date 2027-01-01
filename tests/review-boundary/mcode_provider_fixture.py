#!/usr/bin/env python3
"""Opt-in Linux mcode 0.9.3 synthetic provider rehearsal; never connects upstream."""
import argparse
import pathlib
import re
import subprocess

INNER = r'''import json, os, pathlib, threading, subprocess, http.server, socket, stat
ROOT="/opt/mcode-install/bin/mcode"
MODEL="synthetic/fixture-model"
SELECTOR="custom_provider:fixture/"+MODEL
TOKEN="fixture-placeholder-not-a-secret"
assert not os.path.exists("/home")
assert not os.path.exists("/root/.ssh")
assert len(pathlib.Path("/proc/net/route").read_text().splitlines())==1
assert os.environ["MINIMAX_DATA_DIR"]=="/scratch/data"
events=[]
mode='valid'
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_POST(self):
        try:
            size=int(self.headers.get("Content-Length","-1"))
            if size<0 or size>256*1024 or len(events)>=8:
                self.send_error(413); return
            value=json.loads(self.rfile.read(size))
            allowed=(self.path=="/v1/chat/completions" and value.get("model")==MODEL and self.headers.get("Authorization")=="Bearer "+TOKEN)
            events.append({"path":self.path,"allowed":allowed,"model":value.get("model"),"stream":value.get("stream"),"keys":sorted(value),"tools":len(value.get("tools") or []),"tool_names":[x.get("function",{}).get("name") for x in value.get("tools",[])][:50],"bytes":size})
            if not allowed:
                self.send_error(403); return
            payload='{"summary":"synthetic"}' if mode=="valid" else '{"wrong":true}'
            if value.get("tools"):
                task=[x for x in value["tools"] if x.get("function",{}).get("name")=="task"]
                if task:
                    schema=task[0]["function"]
                    assert "agent_name" in schema["parameters"]["required"]
                    assert all(role in schema["description"] for role in ("explore","verifier"))
                    print("task roles advertised: explore, verifier",flush=True)
            if value.get("stream"):
                parts=[{"role":"assistant","content":""},{"content":payload},{}]
                chunks=[{"id":"fixture","object":"chat.completion.chunk","created":1,"model":MODEL,"choices":[{"index":0,"delta":p,"finish_reason":"stop" if i==2 else None}]} for i,p in enumerate(parts)]
                body=("".join("data: "+json.dumps(c)+"\n\n" for c in chunks)+"data: [DONE]\n\n").encode()
                self.send_response(200); self.send_header("Content-Type","text/event-stream")
            else:
                body=json.dumps({"id":"fixture","object":"chat.completion","created":1,"model":MODEL,"choices":[{"index":0,"message":{"role":"assistant","content":payload},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}).encode()
                self.send_response(200); self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
        except Exception as exc:
            events.append({"handler_error":type(exc).__name__})
            self.send_error(400)
server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
threading.Thread(target=server.serve_forever,daemon=True).start()
os.environ["MCODE_PROVIDER_API_KEY"]=TOKEN
def run(argv, data=None):
    p=subprocess.run([ROOT]+argv,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=35)
    print("exit",p.returncode,"argv",argv[:2])
    assert len(p.stdout)<=32768 and len(p.stderr)<=32768
    if p.returncode not in (0,4): print(p.stderr[:1000].decode("utf-8","replace"))
    return p
try:
    p=run(["provider","add","--name","fixture","--base-url",f"http://127.0.0.1:{server.server_port}/v1","--api-format","openai-completions","--model",MODEL,"--context-limit","32768","--output-limit","1024","--use"])
    if p.returncode!=0: raise SystemExit(2)
    q=run(["provider","list","--json"])
    if q.returncode!=0: raise SystemExit(3)
    models=json.loads(q.stdout)["providers"]
    custom=[v for v in models if v.get("providerId")=="custom_provider:fixture"]
    assert len(custom)==1 and custom[0]["active"] and custom[0]["models"][0]["modelId"]==MODEL
    assert all(not v["hasApiKey"] for v in models if v["providerId"]!="custom_provider:fixture")
    os.environ.pop("MCODE_PROVIDER_API_KEY",None)
    p=run(["exec","--cwd","/work","--input","-","--input-format","text","--model",SELECTOR,"--advisor","off","--permission","smart","--timeout","20s","--max-steps","2","--output-format","json","--output-schema",'{"type":"object","required":["summary"],"additionalProperties":false,"properties":{"summary":{"type":"string"}}}',"--no-ptc"],b"Return only the synthetic summary JSON. No tools.")
    print("fixture exit",p.returncode)
    assert p.returncode==0
    output=json.loads(p.stdout)
    assert output["type"]=="exec.result" and output["schemaVersion"]==1 and output["status"]=="succeeded"
    assert output["output"]=={"summary":"synthetic"}
    for key in ("requestedModel","model"):
        assert output[key]["providerId"]=="custom_provider:fixture" and output[key]["modelId"]==MODEL
    print("success wrapper keys",sorted(output))
    print("model keys",sorted(output["model"]))
    mode="malformed"
    p=run(["exec","--cwd","/work","--input","-","--input-format","text","--model",SELECTOR,"--advisor","off","--permission","smart","--timeout","20s","--max-steps","2","--output-format","json","--output-schema",'{"type":"object","required":["summary"],"additionalProperties":false,"properties":{"summary":{"type":"string"}}}',"--no-ptc"],b"Return only the synthetic summary JSON. No tools.")
    print("malformed exit",p.returncode)
    assert p.returncode==4
    failed=json.loads(p.stdout)
    assert failed["status"]=="failed" and failed["error"]["code"]=="STRUCTURED_OUTPUT_INVALID"
    assert [e["allowed"] for e in events]==[True,False,True,False,True]
    assert all(e["path"]=="/v1/responses/input_tokens" for e in events if not e["allowed"])
    assert all(e["path"]=="/v1/chat/completions" for e in events if e["allowed"])
    assert all(e["tools"]>0 for e in events if e.get("stream") is True)
    print("synthetic mcode fixture passed")
finally:
    print("mock events",json.dumps(events))
    server.shutdown()
'''

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install-root",required=True,type=pathlib.Path)
    parser.add_argument("--expected-release",default="0.9.3")
    args=parser.parse_args()
    root=args.install_root.resolve(strict=True)
    pointer=root/"current"
    if pointer.stat().st_size>128:
        raise SystemExit("oversized release pointer")
    release=pointer.read_text().strip()
    if release!=args.expected_release or not re.fullmatch(r"[A-Za-z0-9._-]+",release) or release in (".",".."):
        raise SystemExit("unexpected installed release")
    target=root/"releases"/release
    if target.resolve(strict=True)!=target:
        raise SystemExit("release directory must be physical")
    install="/opt/mcode-install"
    cmd=["/usr/bin/bwrap","--unshare-all","--die-with-parent","--new-session","--clearenv",
         "--ro-bind","/usr","/usr","--ro-bind","/lib","/lib","--ro-bind","/lib64","/lib64",
         "--symlink","usr/bin","/bin","--proc","/proc","--dev","/dev","--tmpfs","/tmp",
         "--tmpfs","/scratch","--dir","/work","--dir","/opt","--dir",install,
         "--dir",install+"/bin","--dir",install+"/releases",
         "--ro-bind",str(root/"bin"/"mcode"),install+"/bin/mcode",
         "--ro-bind",str(pointer),install+"/current",
         "--ro-bind",str(target),install+"/releases/"+release,
         "--dir","/scratch/home","--dir","/scratch/data",
         "--setenv","HOME","/scratch/home","--setenv","MINIMAX_DATA_DIR","/scratch/data",
         "--setenv","PATH","/usr/bin:/bin","--setenv","MCODE_OFFLINE","1",
         "--setenv","MCODE_DISABLE_TELEMETRY","1","--setenv","DO_NOT_TRACK","1",
         "--setenv","LC_ALL","C.UTF-8","--chdir","/work","--","/usr/bin/python3","-"]
    result=subprocess.run(cmd,input=INNER.encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=110)
    print(result.stdout[:16000].decode("utf-8","replace"))
    if result.returncode!=0:
        print(result.stderr[:2000].decode("utf-8","replace"))
    return result.returncode

if __name__=="__main__":
    raise SystemExit(main())
