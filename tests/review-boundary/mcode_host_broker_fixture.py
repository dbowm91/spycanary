#!/usr/bin/env python3
"""Opt-in Linux mcode 0.9.3 synthetic host-broker rehearsal; never connects upstream."""
import argparse
import pathlib
import re
import subprocess
import base64
import json
import os
import socket
import tempfile
import threading
import time

INNER = r'''import base64, http.server, json, os, pathlib, socket, subprocess, threading, time
ROOT="/opt/mcode-install/bin/mcode"
MODEL="synthetic/fixture-model"
SELECTOR="custom_provider:fixture/"+MODEL
TOKEN="fixture-placeholder-not-a-secret"
MAX_BODY=64*1024
MAX_WIRE=96*1024
SOCKET="/broker/broker.sock"
assert not os.path.exists("/home")
assert not os.path.exists("/root/.ssh")
assert not os.path.exists("/broker/unrelated.sock")
assert len(pathlib.Path("/proc/net/route").read_text().splitlines())==1
assert os.environ["MINIMAX_DATA_DIR"]=="/scratch/data"

def envelope(path, token, body):
    return json.dumps({"path":path,"token":token,"body":base64.b64encode(body).decode()},
                      separators=(",",":")).encode()

def receive(sock):
    data=bytearray()
    while len(data)<=4096:
        part=sock.recv(4097-len(data))
        if not part: break
        data.extend(part)
    assert 0<len(data)<=4096
    return json.loads(data)

def exchange(payload, close_write=True):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(4)
        sock.connect(SOCKET)
        sock.sendall(payload)
        if close_write: sock.shutdown(socket.SHUT_WR)
        return receive(sock)

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_POST(self):
        try:
            size=int(self.headers.get("Content-Length","-1"))
            if not 0<=size<=MAX_BODY:
                self.send_error(413); return
            request=self.rfile.read(size)
            if len(request)!=size:
                self.send_error(400); return
            answer=exchange(envelope(self.path,self.headers.get("Authorization",""),request))
            body=base64.b64decode(answer["body"],validate=True)
            self.send_response(answer["status"])
            self.send_header("Content-Type",answer["content_type"])
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (OSError,ValueError,KeyError):
            self.send_error(502)
server=http.server.HTTPServer(("127.0.0.1",0),Handler)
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
    p=run(["exec","--cwd","/work","--input","-","--input-format","text","--model",SELECTOR,"--advisor","off","--permission","smart","--timeout","20s","--max-steps","2","--output-format","json","--output-schema",'{"type":"object","required":["summary"],"additionalProperties":false,"properties":{"summary":{"type":"string"}}}',"--no-ptc"],b"Return only the synthetic summary JSON. No tools.")
    print("malformed exit",p.returncode)
    assert p.returncode==4
    failed=json.loads(p.stdout)
    assert failed["status"]=="failed" and failed["error"]["code"]=="STRUCTURED_OUTPUT_INVALID"
    auth="Bearer "+TOKEN
    ping=json.dumps({"model":MODEL,"messages":[{"role":"user","content":"ping"}],
                     "max_tokens":5,"stream":False}).encode()
    wrong=json.dumps({"model":"other","messages":[{"role":"user","content":"ping"}],
                      "max_tokens":5,"stream":False}).encode()
    assert exchange(envelope("/arbitrary",auth,ping))["status"]==403
    assert exchange(envelope("/v1/chat/completions",auth,wrong))["status"]==403
    wrong_body=json.dumps({"model":MODEL,"messages":[{"role":"user","content":"unexpected"}],
                           "max_tokens":5,"stream":False}).encode()
    assert exchange(envelope("/v1/chat/completions",auth,wrong_body))["status"]==403
    assert exchange(envelope("/v1/chat/completions","Bearer unrelated",ping))["status"]==403
    assert exchange(envelope("/v1/chat/completions",auth,b"x"*(MAX_BODY+1)))["status"]==413
    assert exchange(b"x"*(MAX_WIRE+1))["status"]==413
    completed=threading.Event()
    queued=[]
    def second():
        queued.append(exchange(envelope("/v1/chat/completions",auth,ping))["status"])
        completed.set()
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as stalled:
        started=time.monotonic()
        stalled.settimeout(4)
        stalled.connect(SOCKET)
        stalled.sendall(b"{")
        time.sleep(0.05)
        thread=threading.Thread(target=second)
        thread.start()
        assert not completed.wait(0.2), "second request bypassed serial owner"
        assert receive(stalled)["status"]==408
        assert 0.5<=time.monotonic()-started<4
        thread.join(4)
        assert not thread.is_alive() and queued==[200]
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as abandoned:
        abandoned.settimeout(2)
        abandoned.connect(SOCKET)
        abandoned.sendall(b"{")
    assert exchange(envelope("/v1/chat/completions",auth,ping))["status"]==200
    print("actual mcode host-broker fixture passed; cancellation and timeout recovered")
finally:
    server.shutdown()
'''

MAX_BODY=64*1024
MAX_WIRE=96*1024
MODEL="synthetic/fixture-model"
AUTH="Bearer fixture-placeholder-not-a-secret"
PROMPT="Return only the synthetic summary JSON. No tools."
MAX_REQUESTS=15

def unique(items):
    value={}
    for key,item in items:
        if key in value: raise ValueError("duplicate")
        value[key]=item
    return value

def bad_constant(_):
    raise ValueError("nonfinite")

def decode(raw):
    return json.loads(raw,object_pairs_hook=unique,parse_constant=bad_constant)

def reply(status, body=b"refused", kind="text/plain"):
    return json.dumps({"status":status,"body":base64.b64encode(body).decode(),
                       "content_type":kind},separators=(",",":")).encode()

def model_reply(stream,malformed):
    payload='{"wrong":true}' if malformed else '{"summary":"synthetic"}'
    if stream:
        parts=[{"role":"assistant","content":""},{"content":payload},{}]
        chunks=[{"id":"fixture","object":"chat.completion.chunk","created":1,"model":MODEL,
                 "choices":[{"index":0,"delta":p,"finish_reason":"stop" if i==2 else None}]}
                for i,p in enumerate(parts)]
        body=("".join("data: "+json.dumps(c)+"\n\n" for c in chunks)+"data: [DONE]\n\n").encode()
        return reply(200,body,"text/event-stream")
    body=json.dumps({"id":"fixture","object":"chat.completion","created":1,"model":MODEL,
                     "choices":[{"index":0,"message":{"role":"assistant","content":payload},
                                 "finish_reason":"stop"}],
                     "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}).encode()
    return reply(200,body,"application/json")

def read_request(conn):
    deadline=time.monotonic()+1
    data=bytearray()
    while len(data)<=MAX_WIRE:
        remaining=deadline-time.monotonic()
        if remaining<=0: raise TimeoutError()
        conn.settimeout(remaining)
        part=conn.recv(MAX_WIRE+1-len(data))
        if not part: break
        data.extend(part)
    return bytes(data)

def validate_request(raw):
    if len(raw)>MAX_WIRE: return 413,None,"wire-cap"
    try:
        request=decode(raw)
        if type(request) is not dict or request.keys()!={"path","token","body"}:
            return 403,None,"envelope"
        if request["path"]!="/v1/chat/completions":
            return 403,None,"path"
        if request["token"]!=AUTH:
            return 403,None,"token"
        body=base64.b64decode(request["body"],validate=True)
        if len(body)>MAX_BODY: return 413,None,"body-cap"
        value=decode(body)
        if type(value) is not dict or value.get("model")!=MODEL:
            return 403,None,"model"
        stream=value.get("stream")
        if stream is False:
            if value.keys()!={"max_tokens","messages","model","stream"} or value["messages"]!=[{"role":"user","content":"ping"}] or type(value["max_tokens"]) is not int or not 0<value["max_tokens"]<=1024:
                return 403,None,"test-shape"
        elif stream is True:
            expected={"max_completion_tokens","messages","model","reasoning_effort","response_format",
                      "store","stream","stream_options","tools"}
            if value.keys()!=expected or type(value["messages"]) is not list or len(value["messages"])!=4:
                return 403,None,"stream-shape"
            if PROMPT not in json.dumps(value["messages"],ensure_ascii=False):
                return 403,None,"prompt"
            if type(value["tools"]) is not list or len(value["tools"])!=17:
                return 403,None,"tools"
            if type(value["max_completion_tokens"]) is not int or not 0<value["max_completion_tokens"]<=1024:
                return 403,None,"token-limit"
        else: return 403,None,"stream"
        return 200,stream,"stream" if stream else "ping"
    except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):
        return 403,None,"malformed"

def serve(listener,stop,events,errors):
    streams=0
    try:
        while len(events)<MAX_REQUESTS and not stop.is_set():
            try: conn,_=listener.accept()
            except TimeoutError: continue
            with conn:
                try:
                    raw=read_request(conn)
                    status,stream,reason=validate_request(raw)
                except TimeoutError:
                    status,stream,reason=408,None,"deadline"
                except OSError:
                    status,stream,reason=403,None,"abandoned"
                if stream is True and status==200:
                    streams+=1
                answer=model_reply(stream,streams==2) if status==200 else reply(status)
                events.append((status,reason))
                try:
                    conn.settimeout(1)
                    conn.sendall(answer)
                except (BrokenPipeError,ConnectionResetError):
                    pass
    except (OSError,ValueError) as exc:
        errors.append(type(exc).__name__)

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
    with tempfile.TemporaryDirectory(prefix="spycanary-mcode-broker-") as directory:
        os.chmod(directory,0o700)
        path=os.path.join(directory,"broker.sock")
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
            listener.bind(path)
            os.chmod(path,0o600)
            listener.listen(1)
            listener.settimeout(0.2)
            stop=threading.Event()
            events=[]
            errors=[]
            worker=threading.Thread(target=serve,args=(listener,stop,events,errors))
            worker.start()
            boundary=cmd.index("--")
            cmd[boundary:boundary]=["--ro-bind",directory,"/broker"]
            try:
                result=subprocess.run(cmd,input=INNER.encode(),stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE,timeout=110)
                print(result.stdout[:16000].decode("utf-8","replace"))
                if result.returncode!=0:
                    print(result.stderr[:2000].decode("utf-8","replace"))
            finally:
                stop.set()
                worker.join(5)
            print("host broker events",events,"errors",errors)
            assert not worker.is_alive() and not errors
            assert result.returncode==0
            assert [status for status,_ in events]==[200,403,200,403,200,403,403,403,403,413,413,408,200,403,200]
            assert [reason for _,reason in events][:5]==["ping","path","stream","path","stream"]
            assert events[-1]==(200,"ping")
        assert not os.path.exists(os.path.join(directory,"unrelated.sock"))
    assert not os.path.exists(directory)
    print("PASS 15 bounded serial host-broker requests; 0 external calls; private directory removed")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
