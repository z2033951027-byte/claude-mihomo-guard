"""Render a new private macOS guard directory without changing system settings."""
import argparse
import ipaddress as ip
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LABEL = "local.claude.mihomo.guard"
ROOT = "/Library/PrivilegedHelperTools/" + LABEL
LOCAL = "127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 255.255.255.255 ::1 fe80::/10 fc00::/7 ff00::/8".split()
DENY = [ip.ip_network(s) for s in ("160.79.104.0/21", "2607:6bc0::/32")]


def require(ok):
    if not ok:
        raise ValueError("invalid settings")


def public(a):
    return a.is_global and not a.is_multicast and not any(a in n for n in DENY)


def networks(lines):
    result = set()
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        net = ip.ip_network(line)
        require(net.prefixlen >= (8 if net.version == 4 else 16))
        require(public(net.network_address) and public(net.broadcast_address))
        require(not any(net.overlaps(n) for n in DENY))
        result.add(str(net))
    require(0 < len(result) <= 50000)
    return sorted(result)


def node(raw):
    kind = raw["type"]
    require(kind in ("anytls", "trojan", "ss"))
    addr = ip.ip_address(raw["server"])
    require(public(addr) and "%" not in str(addr))
    require(type(raw["port"]) is int and 1 <= raw["port"] <= 65535)
    require(isinstance(raw["password"], str) and raw["password"])
    out = dict(name="Pinned", server=str(addr), type=kind, port=raw["port"], password=raw["password"])
    if kind == "ss":
        require(raw["cipher"] in ("aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305"))
        out["cipher"] = raw["cipher"]
    else:
        require(re.fullmatch(r"[A-Za-z0-9.-]{1,253}", raw["sni"]))
        out.update({"sni":raw["sni"], "skip-cert-verify":False})
    require(set(raw) <= set(out) and raw.get("skip-cert-verify", False) is False)
    return out


def core_config(upstream, port):
    return {"mode":"rule", "port":port, "allow-lan":False, "bind-address":"127.0.0.1",
            "log-level":"silent", "find-process-mode":"off", "proxies":[upstream],
            "rules":["AND,((NETWORK,TCP),(DST-PORT,443)),Pinned","MATCH,REJECT"]}


def firewall(cn, server, tun="", uid=None):
    require(not tun or re.fullmatch(r"utun[0-9]{1,5}", tun))
    iface = " on ! " + tun if tun else ""
    def table(name, items):
        return "table <" + name + "> const { " + ", ".join(items) + " }"
    lines = [table("cmg_web", LOCAL + cn + [server]), table("cmg_lan", LOCAL)]
    if uid is not None:
        require(type(uid) is int and 1000 <= uid < 2**31)
        v4 = [s for s in cn if ":" not in s]
        require(v4)
        lines.extend([table("cmg_voice", v4),
            f"pass out quick{iface} inet proto udp from any to <cmg_voice> user {uid} no state label \"cmg_voice\""])
    lines += [
        f'block drop out quick{iface} proto tcp from any to ! <cmg_web> port {{ 80, 443, 8443 }} label "cmg_web"',
        f'block drop out quick{iface} proto udp from any to ! <cmg_lan> port {{ 1:52, 54:122, 124:65535 }} label "cmg_udp"']
    return "\n".join(lines) + "\n"


def job(label, args, **kwargs):
    return plistlib.dumps(dict(Label=label, ProgramArguments=args, RunAtLoad=True, **kwargs))


def web_settings(path, reserved):
    data = json.loads(path.read_text())
    require(isinstance(data, dict) and set(data) == {"target","controller","port","direct","proxy","domains"})
    ports = [data[k] for k in ("port","direct","proxy")]
    require(all(type(i) is int and 1024 <= i <= 65535 and i not in reserved for i in ports))
    require(len(set(ports)) == 3 and Path(data["controller"]).is_absolute())
    require(isinstance(data["target"], str) and re.fullmatch(r"[^,()\x00-\x1f]+",data["target"]))
    require(isinstance(data["domains"],list))
    domains = {"cn"}
    for name in data["domains"]:
        require(isinstance(name,str) and len(name)<=253)
        name = name.lower()
        require(re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",name))
        require(not (name=="wechat.com" or name.endswith(".wechat.com")))
        domains.add(name)
    data["domains"] = sorted(d for d in domains if not any(d.endswith("."+x) for x in domains))
    return dict(data,front=os.urandom(32).hex(),back=os.urandom(32).hex())


def build(a):
    os.umask(0o077)
    require(not a.full or a.tun)
    require(not a.web or (a.full and a.cn))
    web = web_settings(a.web, (a.listen,a.inner,a.voice_port)) if a.web else None
    if a.full:
        require(bool(a.voice_uid) == bool(a.voice_port))
    if a.voice_port is not None:
        require(a.voice_uid != os.getuid())
        require(a.full and 1024 <= a.voice_port <= 65535 and a.voice_port not in (a.inner,a.listen))
    require(a.node.stat().st_mode & 0o077 == 0 and a.node.is_file())
    target = node(json.loads(a.node.read_text()))
    policy = json.loads(a.verify.read_text())
    require(set(policy) == {"host","path","ip"})
    require(re.fullmatch(r"[a-zA-Z0-9.-]+[.][a-zA-Z]+",policy["host"]))
    require(re.fullmatch(r"/[a-zA-Z0-9_./~-]*",policy["path"]))
    require(isinstance(policy["ip"], str) and public(ip.ip_address(policy["ip"])))
    cn = networks(a.cn.read_text().splitlines()) if a.cn else []
    require(not web or cn)
    require(a.listen != a.inner and all(1024 <= i <= 65535 for i in (a.listen,a.inner)))
    core = a.core.resolve(strict=True)
    require(core.is_file() and os.access(core, os.X_OK))
    pf = firewall(cn, target["server"], a.tun, a.voice_uid)
    check = subprocess.run(["/sbin/pfctl","-a","com.apple/000.local.claude.guard","-nvf","-"],
                           text=True, input=pf, capture_output=True)
    require(check.returncode == 0)
    count = sum(line.startswith("block ") for line in check.stdout.splitlines())
    require(count >= 6)
    folder = a.out.resolve()
    require(HERE not in folder.parents and not any((p/".git").exists() for p in folder.parents))
    folder.mkdir(mode=0o700)
    cfg = core_config(target, a.inner)
    # Keep the on-disk template unusable without the runtime credential.
    cfg["authentication"] = ["gate:" + os.urandom(32).hex()]
    if a.full:
        policy["doh"] = True
        template = (HERE.parent/"assets/claude-guard.js").read_text()
        options = dict(target="",guardPort=a.listen,anonymous=True,geo=True,full=True,device=a.tun,voicePort=a.voice_port or 0)
        if web:
            options["web"] = {k:v for k,v in web.items() if k != "controller"}
            shutil.copyfile(HERE/"web_retry.py",folder/"web_retry.py")
            (folder/"web.json").write_text(json.dumps({k:v for k,v in web.items() if k not in ("domains","target")}))
            (folder/"web.plist").write_bytes(job(LABEL+".web",
                [sys.executable,"-I",str(folder/"web_retry.py"),str(folder/"web.json")],
                KeepAlive=True,ThrottleInterval=5))
        js, changes = re.subn(r"^const options = .*?;$",lambda _: "const options = "+json.dumps(options)+";",
                              template,flags=re.M)
        require(changes == 1)
        (folder/"full.js").write_text(js)
        (folder/"settings.json").write_text(json.dumps(dict(tun=a.tun,port=a.listen,voice=a.voice_port,voice_uid=a.voice_uid)))
        shutil.copyfile(HERE/"launch.py",folder/"launch.py")
    (folder/"exit.json").write_text(json.dumps(policy))
    (folder/"core.json").write_text(json.dumps(cfg))
    (folder/"proxy.json").write_text(json.dumps(dict(name="ClaudeGuard",type="http",
                                                    server="127.0.0.1",port=a.listen)))
    (folder/"rules.pf").write_text(pf)
    (folder/"counts").write_text(f"{count} {int(a.voice_uid is not None)}\n")
    shutil.copyfile(HERE/"relay.py", folder/"relay.py")
    shutil.copyfile(HERE/"firewall.sh", folder/"firewall.sh")
    (folder/"agent.plist").write_bytes(job(LABEL, [sys.executable,"-I",str(folder/"relay.py"),str(core)],
                                            KeepAlive=True, ThrottleInterval=15))
    (folder/"daemon.plist").write_bytes(job(LABEL+".pf", ["/bin/sh",ROOT+"/firewall.sh","maintain"],
                                             StartInterval=20))
    print("Private candidate ready. No services started.")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for key in ("node","out","core","verify"):
        p.add_argument("--"+key, required=True, type=Path)
    p.add_argument("--full", action="store_true")
    p.add_argument("--web", type=Path)
    p.add_argument("--cn", type=Path)
    p.add_argument("--tun", default="")
    p.add_argument("--voice-port", type=int)
    p.add_argument("--voice-uid", type=int)
    p.add_argument("--listen", type=int, default=18128)
    p.add_argument("--inner", type=int, default=18129)
    try:
        build(p.parse_args())
    except (ValueError, OSError, TypeError, KeyError, AttributeError):
        sys.exit("Build rejected. Check private input, file permissions, ports, CIDRs, PF syntax and output path.")
