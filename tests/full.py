"""Read only the named Geo databases. No TUN, app, PF or LuLu changes."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import Mock, patch

scripts = Path(__file__).resolve().parents[1]/"skills/claude-mihomo-guard/scripts"
sys.path.insert(0,str(scripts))
import launch as l
import relay


def refused(fn,*args):
    try:
        fn(*args)
    except (RuntimeError,ValueError):
        return
    raise AssertionError(fn.__name__)


port = 18128
for slot in ("A","B"):
    cmd,env = l.plan(slot,port,{"NO_PROXY":"*","NODE_OPTIONS":"bad"})
    assert "--proxy-server="+env["HTTPS_PROXY"] in cmd and not env["NO_PROXY"]
    assert env["CLAUDE_CONFIG_DIR"].endswith("Code-"+slot) and "NODE_OPTIONS" not in env
    assert env["CLAUDE_USER_DATA_DIR"].endswith("/"+slot)
keys = [k+l.SIGNER for k in ("com.anthropic.claudefordesktop","com.anthropic.claude-code",*l.DUET)]
keys.append(l.APP+"/*")
rows = []
for key in keys+[str(l.BANK/slot/"claude-code")+"/*" for slot in ("A","B")]:
    for action,host,dest in ([l.DENY,(1,"127.0.0.1",str(port))] if key in keys else [l.DENY]):
        rows.append(dict(key=key,path="",pid="$null",expiration="$null",isDisabled=False,
                         isEndpointAddrRegex=False,action=action,endpointAddr=host,endpointPort=dest))
prefs = dict(disabled=False,passiveMode=False,useAllowList=0)
l.verify_lulu(prefs,rows,port,True)
for i in range(len(rows)):
    refused(l.verify_lulu,prefs,rows[:i]+rows[i+1:],port,True)
refused(l.verify_lulu,dict(prefs,passiveMode=True),rows,port,True)
refused(l.verify_lulu,prefs,rows+[dict(rows[1],key="*",endpointAddr="*")],port,True)
receipt = Mock()
rules = Mock()
rules.read_bytes.return_value = b"test"
receipt.read_text.return_value = hashlib.sha256(b"test").hexdigest()
receipt.lstat.return_value = SimpleNamespace(st_mode=0o100644,st_uid=0,st_nlink=1,st_mtime=100)
l.check_receipt(receipt,rules,101)
refused(l.check_receipt,receipt,rules,136)
rules.read_bytes.return_value = b"changed"
refused(l.check_receipt,receipt,rules,101)
reply = dict(Status=0,TC=False,Question=[dict(name="demo.test.",type=1)],
             Answer=[dict(name="demo.test",type=1,data="8.8.4.4")])
with patch.object(relay,"fetch",side_effect=[TimeoutError(),json.dumps(reply)]) as f:
    assert relay.resolve(port,b"","demo.test")=="8.8.4.4" and f.call_count==2
with patch.object(relay,"fetch",side_effect=TimeoutError()):
    refused(relay.resolve,port,b"","demo.test")
for change in [dict(TC=True),dict(Status=3),dict(Question=[]),
               dict(Answer=[dict(name="demo.test",type=1,data="127.0.0.1")])]:
    refused(relay.answer,{**reply,**change},"demo.test")
print("OK profile separation, LuLu omissions, PF expiration, DoH fallback and rejection")

box = ['sandbox-exec','-p','(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote ip "localhost:*"))(deny mach-lookup (global-name "com.apple.mDNSResponder"))']
with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
    t = Path(tmp)
    for name in ("geosite.dat","Country.mmdb","ASN.mmdb","geoip.dat"):
        shutil.copyfile(Path(sys.argv[2])/name,t/name)
    node = dict(type="trojan",server="8.8.8.8",sni="demo.invalid",port=443,password=os.urandom(16).hex())
    (t/"node").write_text(json.dumps(node))
    (t/"node").chmod(0o600)
    (t/"cn").write_text("1.2.3.0/24")
    (t/"verify").write_text(json.dumps(dict(host="check.test",path="/ip",ip="8.8.4.4")))
    for voice in (False,True):
        d = t/str(voice)
        args = [sys.executable,"-I",str(scripts/"build.py"),"--node",str(t/"node"),"--verify",str(t/"verify"),
                "--cn",str(t/"cn"),"--core",sys.argv[1],"--tun","utun9","--full","--out",str(d)]
        sp.run(args+(["--voice-port","19132","--voice-uid","5001"] if voice else []),check=True)
        settings = json.loads((d/"settings.json").read_bytes())
        js = (d/"full.js").read_text()+"""
const c=main({rules:["GEOSITE,geolocation-!cn,REJECT","GEOIP,CN,DIRECT","MATCH,REJECT"]});
const out=JSON.stringify(c);
if(JSON.stringify(main(c))!==out) throw Error("not idempotent");
console.log(out);
"""
        cfg = json.loads(sp.check_output(["node","-"],input=js,text=True))
        l.endpoint(cfg,settings)
        refused(l.endpoint,cfg,dict(settings,port=port+1))
        sock = t/("sock"+str(voice))
        candidate = dict(cfg,tun={"enable":False},**{"external-controller-unix":str(sock)})
        (t/"config.yaml").write_text(json.dumps(candidate))
        p = sp.Popen(box+[sys.argv[1],"-d",tmp],stdout=sp.PIPE,stderr=sp.STDOUT)
        try:
            for _ in range(200):
                if p.poll() is not None:
                    raise AssertionError(p.stdout.read()[-900:])
                try:
                    active = l.query(sock,"/configs")
                    break
                except OSError:
                    time.sleep(.05)
            else:
                raise AssertionError("controller missing")
            rules = l.query(sock,"/rules")["rules"]
            proxy = l.query(sock,"/proxies/ClaudeGuard")
            refused(l.routing,active,rules,proxy,settings)
            l.routing({**active,"tun":cfg["tun"]},rules,proxy,settings)
            for i in range(len(rules)):
                refused(l.routing,cfg,rules[:i]+rules[i+1:],proxy,settings)
            refused(l.routing,cfg,rules,dict(proxy,udp=True),settings)
            print("OK Mihomo actual rule order, each missing row rejected",len(rules),"voice",voice)
        finally:
            if p.poll() is None:
                p.terminate()
            p.wait(timeout=6)
