"""Offline full-mode regression. Only the sandboxed core and loopback peers receive traffic."""
import json, os, sys, socket, socketserver, subprocess as sp, tempfile, threading, time, shutil
from pathlib import Path
from contextlib import ExitStack

scripts = Path(__file__).resolve().parents[1]/"skills/claude-mihomo-guard/scripts"
sys.path.insert(0,str(scripts))
import build, launch, web_retry

local = "127.0.0.1"
box = ["sandbox-exec","-p",'(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote ip "localhost:*"))(deny mach-lookup (global-name "com.apple.mDNSResponder"))']
hello = b'\x16\x03\x01\x00\x08\x01\x00\x00\x04abcd'
reply = b'\x16\x03\x03\x00\x06\x02hello'
events = []

def port():
    with socket.socket() as s:
        s.bind((local,0))
        return s.getsockname()[1]

class Peer(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(7)
        while self.rfile.readline() not in (b'\r\n',b''): pass
        self.wfile.write(b'HTTP/1.1 200 OK\r\n\r\n')
        data=self.rfile.read(len(hello))
        if not data: return
        events.append((self.server.lane,data))
        if self.server.lane in failed:
            if slow: time.sleep(3.2)
            return
        self.wfile.write(reply)
        payload = self.rfile.read(4)
        events.append((self.server.lane,payload))
        self.wfile.write(payload)

def probe(port,domain,auth=b'',dest=443):
    c = socket.create_connection((local,port),8)
    addr = domain.encode()+b':'+str(dest).encode()
    c.sendall(b'CONNECT '+addr+b' HTTP/1.1\r\nHost: '+addr+b'\r\n'+auth+b'\r\n')
    return c

def stop(p):
    p.terminate()
    p.wait(timeout=6)

with ExitStack() as stack:
    t = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp")))
    for name in ("geosite.dat","Country.mmdb","ASN.mmdb","geoip.dat"):
        shutil.copyfile(Path(sys.argv[2])/name,t/name)
    ctl = t/"control"
    ports = [port() for _ in range(4)]
    assert len(set(ports))==4
    spec = dict(target="TestExit",controller=str(ctl),port=ports[0],direct=ports[1],proxy=ports[2],
                domains=["news.cn","DEMO.test","child.demo.test","demo.test"])
    for bad in (dict(proxy=spec["port"]),dict(domains=["bad,DIRECT"]),dict(domains=["wechat.com"])):
        (t/"web").write_text(json.dumps({**spec,**bad}))
        try: build.web_settings(t/"web",())
        except ValueError: pass
        else: raise AssertionError("invalid input")
    (t/"web").write_text(json.dumps(spec))
    (t/"node").write_text(json.dumps(dict(type="trojan",server="8.8.8.8",sni="demo.invalid",port=443,password=os.urandom(16).hex())))
    (t/"node").chmod(0o600)
    (t/"cn").write_text("1.2.3.0/24")
    (t/"verify").write_text(json.dumps(dict(host="check.test",path="/ip",ip="8.8.4.4")))
    d = t/"generated"
    sp.run([sys.executable,"-I",str(scripts/"build.py"),"--node",str(t/"node"),"--verify",str(t/"verify"),
            "--cn",str(t/"cn"),"--core",sys.argv[1],"--tun","utun9","--full","--out",str(d),
            "--web",str(t/"web"),"--voice-port","19132","--voice-uid","5001"],check=True)
    secret = json.loads((d/"web.json").read_text())
    assert secret["front"]!=secret["back"] and not (d/"full.js").stat().st_mode & 0o077
    js = (d/"full.js").read_text()+"""
const base=()=>({proxies:[{name:"TestExit",type:"trojan",server:"127.0.0.1",port:12345,password:"test"}],
  rules:["DOMAIN,blocked.demo.test,REJECT","DOMAIN-SUFFIX,news.cn,DIRECT","DOMAIN-SUFFIX,cn,DIRECT",
    "GEOSITE,cn,DIRECT","GEOSITE,geolocation-!cn,REJECT","GEOIP,CN,DIRECT","MATCH,REJECT"]});
for(const change of [{proxies:[]},{"mixed-port":options.web.port},{listeners:[{name:"other",port:options.web.direct}]}]){
  let failed=false;try{main(Object.assign(base(),change))}catch{failed=true}
  if(!failed)throw Error("unsafe input");
}
const c=main(base()),out=JSON.stringify(c);
if(JSON.stringify(main(c))!==out)throw Error("duplicate rules");
console.log(out);
"""
    cfg=json.loads(sp.check_output(["node","-"],input=js,text=True))
    assert cfg["rule-providers"]["guard-domestic"]["payload"]==["DOMAIN-SUFFIX,cn","DOMAIN-SUFFIX,demo.test","GEOSITE,cn"]
    assert cfg["rules"][-10]=="DOMAIN,blocked.demo.test,REJECT"
    cfg.update({"mixed-port":ports[3],"external-controller-unix":str(ctl),"tun":{"enable":False}})
    def start():
        (t/"config.yaml").write_text(json.dumps(cfg))
        p=sp.Popen(box+[sys.argv[1],"-d",str(t)],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        stack.callback(stop,p)
        for _ in range(100):
            assert p.poll() is None
            try: return launch.query(ctl,"/rules")["rules"]
            except OSError: time.sleep(.05)
        raise AssertionError("core unavailable")
    rules=start()
    launch.routing(dict(cfg,tun=dict(enable=True,device="utun9",**{"auto-route":True})),rules,
                   launch.query(ctl,"/proxies/ClaudeGuard"),json.loads((d/"settings.json").read_text()))
    # Check decisions before substituting loopback peers for outbound actions.
    for domain, dest, action in [("blocked.demo.test",443,"REJECT"),("claude.ai",443,"ClaudeGuard"),
            ("api.anthropic.com",80,"REJECT"),("news.cn",8080,"DIRECT"),
            ("one.cn",80,"GuardWeb"),("child.demo.test",8443,"GuardWeb")]:
        with probe(ports[3],domain,dest=dest) as c:
            assert b"200" in c.recv(256)
            for _ in range(100):
                now=launch.query(ctl,"/rules")["rules"]
                hit=[b["proxy"] for a,b in zip(rules,now) if b["extra"]["hitCount"]>a["extra"]["hitCount"]]
                if hit: break
                time.sleep(.02)
            assert hit==[action],(domain,hit)
            rules=now
    # Substitute only the two egress actions in the sandbox.
    for lane in ("direct","proxy"):
        peer=stack.enter_context(socketserver.ThreadingTCPServer((local,0),Peer))
        peer.lane=lane
        threading.Thread(target=peer.serve_forever,daemon=True).start()
        stack.callback(peer.shutdown)
        cfg["proxies"].append(dict(name=lane+"Mock",type="http",server=local,port=peer.server_address[1]))
        r=cfg["sub-rules"]["cn-web-"+lane]
        r[-2]=r[-2].rsplit(",",1)[0]+","+lane+"Mock"
    (t/"config.yaml").write_text(json.dumps(cfg))
    import http.client
    conn=http.client.HTTPConnection("localhost",timeout=8)
    conn.sock=socket.socket(socket.AF_UNIX)
    conn.sock.connect(str(ctl))
    conn.request("PUT","/configs?force=false",json.dumps(dict(payload=json.dumps(cfg))),{"Content-Type":"application/json"})
    assert conn.getresponse().status in (200,204)
    conn.close()
    p=sp.Popen(box+[sys.executable,"-I",str(d/"web_retry.py"),str(d/"web.json")])
    stack.callback(stop,p)
    for _ in range(100):
        try: socket.create_connection((local,spec["port"]),1).close();break
        except OSError: time.sleep(.05)
    for key in ("port","direct","proxy"):
        with probe(spec[key],"demo.test") as c:
            assert c.recv(128).split()[1] in (b"403",b"407")
    for key in ("direct","proxy"):
        for host in ("claude.ai","api.anthropic.com","www.wechat.com","outside.invalid"):
            with probe(spec[key],host,web_retry.auth(secret["back"])+b"\r\n") as c:
                assert b"200" in c.recv(256)
                try:
                    c.sendall(hello)
                    assert not c.recv(128)
                except ConnectionResetError: pass
                assert not events
    for h,failed,slow,want in [("one.cn",[],False,["direct"]),("two.demo.test",["direct"],False,["direct","proxy"]),
            ("two.demo.test",[],False,["proxy"]),("three.cn",["direct"],True,["direct","proxy"]),
            ("four.cn",["direct","proxy"],False,["direct","proxy"])]:
        events.clear()
        with probe(ports[3],h) as c:
            assert b"200" in c.recv(256)
            c.sendall(hello+b"POST")
            with c.makefile("rb") as f: data=f.read(len(reply)+4)
            assert [x for x,b in events if b==hello]==want
            assert data==(b"" if len(failed)==2 else reply+b"POST")
            assert [x for x,b in events if b==b"POST"]==([] if len(failed)==2 else want[-1:])
    # No DIRECT connection can be confirmed for the mock egress. HTTP bytes
    # must remain buffered until the second lane accepts them.
    failed,slow=[],False
    events.clear()
    with probe(ports[3],"plain.cn",dest=80) as c:
        assert b"200" in c.recv(256)
        body=b"POST / HTTP/1.0\r\n"
        assert len(body)==len(hello)+4
        c.sendall(body)
        with c.makefile("rb") as f: assert f.read(len(reply)+4)==reply+body[-4:]
        assert [(lane,b) for lane,b in events if b]==[("proxy",body[:-4]),("proxy",body[-4:])]
    print("OK full protection, dedup, exclusions, auth, direct, reset, timeout, cooldown, no POST replay")
