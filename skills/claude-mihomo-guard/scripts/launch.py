"""Explicit macOS preflight for the generated full profile. Default action is check."""
import argparse
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import plistlib
import re
import socket
import stat
import subprocess as sp
import sys
import time

HERE = Path(__file__).resolve().parent
APP = "/Applications/Claude.app"
EXE = APP + "/Contents/MacOS/Claude"
BANK = Path.home()/"Library/Application Support/ClaudeGuardProfiles"
LABEL = "local.claude.mihomo.guard"
LULU = Path("/Library/Objective-See/LuLu")
RECEIPT = Path("/var/run")/(LABEL+".verified")
SIGNER = ":Developer ID Application: Anthropic PBC (Q6L2SF6YDW)"
DENY = (0,"*","*")
DUET = ("com.anthropic.aibo.macOS","com.anthropic.aibo.macOS.widget",
        "com.anthropic.aibo.macOS.computer-use-helper")
GUARD = "ClaudeGuard"


def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def local(cmd):
    return sp.check_output(cmd, text=True, timeout=6, stderr=sp.DEVNULL)


def lulu_rules(data):
    # Decode only the flat NSKeyedArchiver fields used below.
    objects = data["$objects"]
    def scalar(v):
        return objects[v.data] if isinstance(v,plistlib.UID) else v
    return [{k:scalar(v) for k,v in r.items()} for r in objects if isinstance(r,dict) and "action" in r]


def verify_lulu(prefs, rows, port, duet=False):
    need(all(prefs[k] in (False,0) for k in ("disabled","passiveMode","useAllowList")), "LuLu mode")
    pair = {DENY,(1,"127.0.0.1",str(port))}
    expected = {k+SIGNER:pair for k in ("com.anthropic.claudefordesktop","com.anthropic.claude-code")}
    expected[APP+"/*"] = pair
    for slot in ("A","B"):
        expected[str(BANK/slot/"claude-code")+"/*"] = {DENY}
    if duet:
        expected.update({k+SIGNER:pair for k in DUET})
    seen = {k:[] for k in expected}
    for row in rows:
        if row.get("isDisabled") in (True,1):
            continue
        key = row["key"]
        if key not in seen:
            roots = (APP+"/",str(BANK)+"/") + (("/Applications/Claude Duet.app/",) if duet else ())
            need(not (row["action"] == 1 and (key=="*" or key.startswith(roots)
                      or row["path"].startswith(roots))), "Conflicting LuLu allow")
            continue
        need(row["pid"]==row["expiration"]=="$null" and not row["isEndpointAddrRegex"]
             and row["isDisabled"] in (False,"$null"),"Temporary or ambiguous LuLu rule")
        seen[key].append((row["action"],row["endpointAddr"],row["endpointPort"]))
    need(all(sorted(seen[k])==sorted(v) for k,v in expected.items()),"LuLu rule set incomplete")


def check_receipt(path, rules, now):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and
         not info.st_mode & 0o022 and 0 <= now-info.st_mtime <= 35, "PF receipt missing or stale")
    need(path.read_text().strip()==hashlib.sha256(rules.read_bytes()).hexdigest(),"PF candidate differs")


def selectors():
    path = "(?i)^(/Applications/Claude[.]app/|/Users/[^/]+/(Applications/Claude[.]app/|Library/Application Support/(Claude(-3p)?|ClaudeTwin/[AB]|ClaudeGuardProfiles/[AB])/claude-code/)).+"
    name = "^(Claude|claude|Claude Helper( [(](GPU|Plugin|Renderer)[)])?|claude-ios-sim)$"
    duet = "^/Applications/Claude Duet[.]app/Contents/(MacOS/Aibo|PlugIns/AiboDirectWidgetExtension[.]appex/Contents/MacOS/AiboDirectWidgetExtension|XPCServices/AiboComputerUseHelper[.]xpc/Contents/MacOS/AiboComputerUseHelper)$"
    yield from [("ProcessPathRegex",path),("ProcessNameRegex",name),("ProcessPathRegex",duet),
                ("ProcessNameRegex","^(Aibo|AiboDirectWidgetExtension|AiboComputerUseHelper)$")]
    for domain in ("anthropic.com","claude.ai","claude.com","claude.dev","clau.de","claudemcpclient.com",
                   "claudemcpcontent.com","claudeusercontent.com","claudeassets.com","anthropicusercontent.com",
                   "claudefiles.com","claude.site"):
        yield "DomainSuffix",domain
    for domain in ("anthropic.auth0.com","anthropic.com.cdn.cloudflare.net","servd-anthropic-website.b-cdn.net","anthropic-com.ghost.io"):
        yield "Domain",domain
    yield from [("GeoSite","anthropic"),("IPASN","399358"),("IPCIDR","160.79.104.0/21"),("IPCIDR","2607:6bc0::/32")]


def pair(kind, payload):
    return [("AND",f"((Network,tcp) && (DstPort,443) && ({kind},{payload}))",GUARD),
            (kind,payload,"REJECT")]


def routing(cfg, rules, proxy, settings):
    tun = cfg["tun"]
    need(cfg["mode"]=="rule" and cfg["find-process-mode"] in ("strict","always")
         and tun["enable"] and tun["auto-route"] and tun["device"]==settings["tun"],"TUN or process lookup")
    need(proxy["type"]=="Http" and proxy["udp"] is False and not proxy.get("dialer-proxy"),"Guard type")
    rows = [(r["type"],r["payload"],r["proxy"]) for r in rules]
    need(all(r["extra"]["disabled"] is False for r in rules),"Disabled routing rule")
    prefix = [("Network","udp","REJECT")]
    if settings["voice"]:
        prefix.insert(0,("AND","((Network,udp) && (InType,TUN) && (ProcessPath,/Applications/WeChat.app/Contents/MacOS/WeChat) && (GeoIP,cn))","GuardVoice"))
    for kind,value in selectors():
        prefix.extend(pair(kind,value))
    need(rows[:len(prefix)]==prefix and len(rows)>=len(prefix)+7,"Guard prefix or UDP order")
    cond = "(InType,TUN/HTTP/HTTPS/SOCKS) && (ProcessPathRegex,^$) && (ProcessNameRegex,^$)"
    need(rows[-7:-5]==pair("AND","("+cond+" && (GeoSite,geolocation-!cn))") and
         rows[-5][:2]==("GeoSite","geolocation-!cn") and rows[-4]==("GeoIP","cn","DIRECT") and
         rows[-3:-1]==pair("AND","("+cond+")") and rows[-1][0]=="Match" and
         not any(k=="Match" for k,_,_ in rows[:-1]),"Anonymous fallback order")


def endpoint(runtime, settings):
    wanted = dict(name=GUARD,type="http",server="127.0.0.1",port=settings["port"])
    items = [wanted]
    if settings["voice"]:
        items.append(dict(name="GuardVoice",type="socks5",server="127.0.0.1",port=settings["voice"],udp=True))
    for p in items:
        need([v for v in runtime["proxies"] if v["name"]==p["name"]]==[p] and
             not any(g["name"]==p["name"] for g in runtime.get("proxy-groups",[])), "Wrong proxy endpoint")


def query(path, route):
    # Only a local Unix socket. No network fallback or credential logging.
    conn = http.client.HTTPConnection("localhost",timeout=4)
    conn.auto_open = False
    conn.sock = socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    conn.sock.settimeout(4)
    try:
        conn.sock.connect(str(path))
        conn.request("GET",route,headers={"Connection":"close"})
        res = conn.getresponse()
        need(res.status==200,"Local controller unavailable")
        return json.loads(res.read(8000000))
    finally:
        conn.close()


def plan(slot, port, source):
    need(slot in ("A","B"),"Invalid slot")
    url = "http://127.0.0.1:"+str(port)
    data = BANK/slot
    env = {k:v for k,v in source.items() if k in ("HOME","USER","LOGNAME","TMPDIR","PATH","LANG","SHELL")}
    for name in ("http_proxy","https_proxy","all_proxy","no_proxy"):
        env[name]=env[name.upper()]="" if name=="no_proxy" else url
    env.update(CLAUDE_USER_DATA_DIR=str(data),CLAUDE_CONFIG_DIR=str(BANK/("Code-"+slot)))
    return [EXE,"--user-data-dir="+str(data),"--proxy-server="+url,"--proxy-bypass-list=<-loopback>","--disable-quic"],env


def profiles():
    for d in [BANK]+[BANK/k for k in ("A","B","Code-A","Code-B")]:
        need(d.resolve()==d,"Profile link")
        if d.exists():
            need(d.is_dir() and d.stat().st_uid==os.getuid() and not d.stat().st_mode & 0o077,
                 "Profile permissions")
        need(not (d/"configLibrary/_meta.json").exists(),"Review alternate profile policy")
    for base in (Path("/Library/Managed Preferences"),Path("/Library/Managed Preferences")/Path.home().name,
                 Path.home()/"Library/Preferences"):
        path = base/"com.anthropic.claudefordesktop.plist"
        if path.exists():
            prefs = plistlib.loads(path.read_bytes())
            need(not any(prefs.get(k) for k in ("egressProxyPacUrl","egressProxyUrl","bootstrapEnabled")),
                 "Review managed proxy policy")


def check(args):
    import yaml
    settings = json.loads((HERE/"settings.json").read_bytes())
    port = settings["port"]
    profiles()
    check_receipt(RECEIPT,HERE/"rules.pf",time.time())
    ext = local(["/usr/bin/systemextensionsctl","list"])
    need(any("com.objective-see.lulu.extension" in l and "[activated enabled]" in l for l in ext.splitlines()),"LuLu inactive")
    verify_lulu(plistlib.loads((LULU/"preferences.plist").read_bytes()),
                lulu_rules(plistlib.loads((LULU/"rules.plist").read_bytes())),port,args.duet)
    local(["/usr/bin/codesign","--verify","--strict","-R=identifier \"com.anthropic.claudefordesktop\" and anchor apple generic and certificate leaf[subject.OU] = \"Q6L2SF6YDW\"",APP])
    endpoint(yaml.safe_load(args.runtime.read_bytes()),settings)
    routing(query(args.socket,"/configs"),query(args.socket,"/rules")["rules"],
            query(args.socket,"/proxies/"+GUARD),settings)
    if settings["voice"]:
        info = local(["/usr/sbin/lsof","-nP","-a","-iTCP@127.0.0.1:"+str(settings["voice"]),"-sTCP:LISTEN","-Fu"])
        need([x for x in info.splitlines() if x.startswith("u")]==["u"+str(settings["voice_uid"])],
             "Voice listener UID")
    socket.if_nametoindex(settings["tun"])
    job = local(["/bin/launchctl","print","gui/"+str(os.getuid())+"/"+LABEL])
    pid = re.search(r"(?m)^\s*pid = (\d+)$",job)
    need(pid and str(HERE/"relay.py") in job, "Relay service")
    owner = local(["/usr/sbin/lsof","-nP","-a","-p",pid[1],"-iTCP@127.0.0.1:"+str(port),"-sTCP:LISTEN","-t"])
    need(owner.strip()==pid[1],"Wrong relay listener")
    with socket.create_connection(("127.0.0.1",port),timeout=14) as s:
        s.sendall(b"GUARD-CHECK\r\n\r\n")
        need(s.makefile("rb").readline(64)==b"READY\r\n","Exit or encrypted DNS not verified")
    check_receipt(RECEIPT,HERE/"rules.pf",time.time())
    print("Preflight passed for both profile paths. No packet-level guarantee.")
    return port


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--socket",type=Path,required=True)
    parser.add_argument("--runtime",type=Path,required=True)
    parser.add_argument("--duet",action="store_true")
    parser.add_argument("--launch",choices=["A","B"])
    args=parser.parse_args()
    with (HERE/"preflight.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        port = check(args)
        if args.launch:
            need(not any(p.strip().startswith(APP+"/") for p in local(["/bin/ps","-axo","comm="]).splitlines()),
                 "Close existing Claude before launch")
            cmd,env=plan(args.launch,port,os.environ)
            for d in [BANK,Path(env["CLAUDE_USER_DATA_DIR"]),Path(env["CLAUDE_CONFIG_DIR"])]:
                d.mkdir(mode=0o700,exist_ok=True)
                need(d.resolve()==d and d.stat().st_uid==os.getuid() and not d.stat().st_mode & 0o077,"Profile permissions")
            sp.Popen(cmd,env=env,close_fds=True,start_new_session=True,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            print("Requested Claude Desktop profile",args.launch)


if __name__=="__main__":
    try:
        main()
    except Exception as e:
        sys.exit("Launch refused. "+(str(e) if type(e) is RuntimeError else type(e).__name__))
