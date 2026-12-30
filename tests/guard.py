"""macOS only. PF is parsed, never loaded. All child network traffic stays on loopback."""
import asyncio
import json
from unittest.mock import patch
import os
import plistlib
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

scripts = Path(__file__).resolve().parents[1]/"skills/claude-mihomo-guard/scripts"
sys.path.insert(0, str(scripts))
import build
import relay


def invalid(fn, *args):
    try:
        fn(*args)
    except (ValueError, KeyError):
        return
    raise AssertionError("invalid input accepted")


def listener():
    s = socket.socket()
    s.bind(("127.0.0.1",0))
    s.listen()
    s.settimeout(4)
    return s


def connect(line):
    c = socket.create_connection(("127.0.0.1",port), 2)
    c.settimeout(15)
    c.sendall(line + b" HTTP/1.1\r\nHost: ignore.test\r\nProxy-Authorization: Basic bogus\r\n\r\n")
    return c


def wait_for(p):
    for _ in range(100):
        assert p.poll() is None
        try:
            with socket.create_connection(("127.0.0.1",port), .1):
                return
        except OSError:
            time.sleep(.04)
    raise AssertionError("core did not start")


full = "--full" in sys.argv[2:]
box = ['sandbox-exec','-p','(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote ip "localhost:*"))(deny mach-lookup (global-name "com.apple.mDNSResponder"))']
for case in ["0.0.0.0/0","::/0","10.0.0.0/8","160.79.104.0/21","2607:6bc0::/32","bad"]:
    invalid(build.networks,[case])
invalid(build.firewall,[], "192.0.2.1", "en0")
invalid(build.firewall,[], "192.0.2.1", "", 0)
node = dict(type="trojan",server="8.8.8.8",sni="demo.invalid",port=443,password=os.urandom(16).hex())
for edit in [{"type":"direct"},{"skip-cert-verify":True},{"dialer-proxy":"DIRECT"},{"server":"localhost"}]:
    invalid(build.node, {**node,**edit})
for case in [b"GET example.test:443",b"CONNECT localhost:443",b"CONNECT 127.0.0.1:443",
             b"CONNECT example.test:80",b"CONNECT user@example.test:443"]:
    invalid(relay.authority,case+b" HTTP/1.1")
assert relay.authority(b"CONNECT app.test:443 HTTP/1.1")==b"app.test:443"
with tempfile.TemporaryDirectory() as td, listener() as upstream:
    t = Path(td)
    with listener() as a, listener() as b:
        port,inner = a.getsockname()[1],b.getsockname()[1]
    (t/"node").write_text(json.dumps(node))
    (t/"node").chmod(0o600)
    (t/"cn").write_text("1.2.3.0/24\n2400:3200::/32\n")
    d = t/"private"
    policy = dict(host="check.test", path="/ip", ip="8.8.4.4")
    (t/"verify").write_text(json.dumps(policy))
    args = [sys.executable,"-B",str(scripts/"build.py"),"--node",str(t/"node"),"--verify",str(t/"verify"),
            "--core",sys.argv[1],"--listen",str(port),"--inner",str(inner),"--out"]
    sp.run(args+[str(t/"strict")],check=True)
    assert "pass out" not in (t/"strict/rules.pf").read_text()
    sp.run(args+[str(d),"--cn",str(t/"cn"),"--voice-uid","5001","--tun","utun9"] + (["--full","--voice-port","19288"] if full else []),check=True)
    assert (d/"rules.pf").read_text().count("user 5001")==1
    assert d.stat().st_mode & 0o077 == 0
    for pl in d.glob("*.plist"):
        sp.run(["plutil","-lint",str(pl)],check=True)
        assert node["password"].encode() not in pl.read_bytes()
    cfg = json.loads((d/"core.json").read_text())
    assert "DIRECT" not in str(cfg) and cfg["rules"][-1]=="MATCH,REJECT"
    sp.run(box+[sys.argv[1],"-t","-d",str(d),"-f",str(d/"core.json")],check=True)
    cfg["proxies"] = [dict(name="Pinned",type="http",server="127.0.0.1",port=upstream.getsockname()[1])]
    (d/"core.json").write_text(json.dumps(cfg))
    cmd = plistlib.loads((d/"agent.plist").read_bytes())["ProgramArguments"]
    async def check_exit():
        with patch("relay.http.client.HTTPSConnection") as client:
            reply = client.return_value.getresponse.return_value
            reply.status = 200
            for body, result in [(b"8.8.4.4",True),(b"8.8.8.8",False),(b"bad",False)]:
                reply.read.return_value = body
                assert await relay.ExitCheck(inner,b"test",policy).allowed() == result
            reply.read.side_effect = TimeoutError()
            assert not await relay.ExitCheck(inner,b"test",policy).allowed()
    asyncio.run(check_exit())
    # A private, one-day TLS fixture, trusted only by the child process.
    (t/"tls.cnf").write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\n[ext]\nsubjectAltName=DNS:check.test,DNS:cloudflare-dns.com,DNS:dns.google\n")
    sp.run(["/usr/bin/openssl","req","-new","-x509","-nodes","-newkey","rsa:2048",
            "-subj","/CN=check.test","-config",str(t/"tls.cnf"),"-days","1",
            "-keyout",str(t/"key"),"-out",str(t/"cert")],check=True,stderr=sp.PIPE)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(t/"cert", t/"key")
    def dns(host):
        body = json.dumps(dict(Status=0, TC=False, Question=[dict(name=host,type=1)],
                               Answer=[dict(name=host,type=1,data="8.8.4.4")])).encode()
        with upstream.accept()[0] as mock:
            mock.settimeout(4)
            assert b"CONNECT 1.1.1.1:443" in mock.recv(4096)
            mock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            with ctx.wrap_socket(mock,server_side=True) as tls:
                assert b"GET /dns-query?name="+host.encode()+b"&type=A " in tls.recv(4096)
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"%len(body)+body)
    def reply_to_probe(body):
        if full:
            dns("check.test")
        with upstream.accept()[0] as mock:
            mock.settimeout(4)
            assert (b"CONNECT 8.8.4.4:443" if full else b"CONNECT check.test:443") in mock.recv(4096)
            mock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            with ctx.wrap_socket(mock,server_side=True) as tls:
                assert b"GET /ip " in tls.recv(4096)
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n" + body)
    # Apple Python may ignore SSL_CERT_FILE. Explicitly load the test CA.
    cmd = [sys.executable,"-I","-c",
           "import sys,ssl,runpy;factory=ssl.create_default_context;"
           "ssl.create_default_context=lambda:factory(cafile=cert);"
           "cert=sys.argv.pop(1);sys.argv.pop(0);runpy.run_path(sys.argv[0],run_name='__main__')",
           str(t/"cert"),*cmd[2:]]
    p = sp.Popen(box+cmd)
    try:
        wait_for(p)
        with connect(b"GET app.test:443") as c:
            assert b"502" in c.recv(1024)
        with connect(b"CONNECT app.test:443") as c:
            reply_to_probe(b"8.8.8.8")
            assert b"502" in c.recv(1024)
        time.sleep(3.1)
        with connect(b"CONNECT app.test:443") as c:
            reply_to_probe(b"8.8.4.4")
            if full:
                dns("app.test")
            mock = upstream.accept()[0]
            mock.settimeout(3)
            header = mock.recv(4096)
            assert (b"CONNECT 8.8.4.4:443" if full else b"CONNECT app.test:443") in header and b"bogus" not in header
            mock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            assert b"200" in c.recv(1024)
            c.sendall(b"ping")
            assert mock.recv(4)==b"ping"
            mock.sendall(b"pong")
            assert c.recv(4)==b"pong"
        mock.close()
        if full:
            with socket.create_connection(("127.0.0.1",port),2) as probe:
                probe.sendall(b"GUARD-CHECK"+relay.END)
                assert probe.recv(64)==b"READY"+relay.END
        upstream.close()
        with connect(b"CONNECT app.test:443") as c:
            # Mihomo can acknowledge CONNECT before dialing the pinned server.
            header = c.recv(1024)
            if b"200" in header:
                try:
                    c.sendall(b"no upstream")
                    assert c.recv(1024) == b""
                except (ConnectionResetError, BrokenPipeError):
                    pass
                print("Early CONNECT followed by EOF/reset")
            else:
                assert b"502" in header
    finally:
        p.terminate()
        p.wait(timeout=6)
    print("OK private build, PF syntax, launchd plists, relay, round trip, upstream down")

# Exercise the switch logic with fake PF only. No privileges or host changes.
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root/"counts").write_text("6 0\n")
    (root/"rules.pf").write_text("fixture")
    mock = """
mockpf() {
    if [ "$1" = -a ]; then
        [ "$2" = com.apple/000.local.claude.guard ] || exit 10
        shift 2
        case "$1" in
            -sr) if [ -f "$base/live" ]; then cat "$base/live"; fi ;;
            -nf) [ -f "$2" ] ;;
            -f) if [ "$2" = - ]; then cat > "$base/live"
                else for n in 1 2 3 4 5 6; do echo "block drop out quick"; done > "$base/live"; fi ;;
            -s) printf 'cmg_web\\ncmg_lan\\n' ;;
            -F) : > "$base/live" ;;
            *) exit 11 ;;
        esac
    else
        case "$1" in
            -sr) echo 'anchor "com.apple/*"' ;;
            -s) if [ -f "$base/active" ]; then echo 'Status: Enabled'; fi ;;
            -E) touch "$base/active"; echo 'Token : 12345' ;;
            -X) [ "$2" = 12345 ] && unlink "$base/active" ;;
            *) exit 12 ;;
        esac
    fi
}
"""
    code = (scripts/"firewall.sh").read_text()
    code = code.replace("/sbin/pfctl", "mockpf").replace(build.ROOT,tmp).replace("/var/run/",tmp+"/")
    code = code.replace('$(id -u)', '0').replace('pf() {',mock+'\npf() {')
    if "pfctl" in code or "/var/run/" in code or "/Library/" in code:
        raise RuntimeError("mock isolation incomplete")
    def switch(action, success=True):
        result = sp.run(["/bin/sh","-c",code,"test",action], capture_output=True)
        assert (result.returncode==0)==success, action
    switch("status",False)
    switch("pilot")
    switch("pilot",False)
    switch("on")
    receipt = root/(build.LABEL+".verified")
    assert len(receipt.read_text().strip())==64
    switch("status")
    (root/"live").write_text("")
    switch("status",False)
    switch("maintain")
    switch("status")
    switch("off")
    assert not receipt.exists()
    switch("maintain")
    switch("status",False)
    assert not (root/"active").exists()
    switch("on")
    switch("status")
    switch("off")
    print("OK mock PF pilot, on, health check, repair, persistent off, re-enable, release")
