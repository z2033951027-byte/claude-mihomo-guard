"""Run an isolated Mihomo on macOS. No TUN, live subscription or external access."""
import json
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    s.settimeout(2)
    return s


def port(s):
    return s.getsockname()[1]


def connect(domain, dest):
    client = socket.create_connection(("127.0.0.1", mixed), 2)
    addr = f"{domain}:{dest}"
    client.sendall(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode())
    return client


policy = ('(version 1)(allow default)(deny network-outbound)'
          '(allow network-outbound (remote ip "localhost:*"))'
          '(deny mach-lookup (global-name "com.apple.mDNSResponder"))')
with tempfile.TemporaryDirectory() as d, listener() as relay, listener() as trap:
    with listener() as tmp:
        mixed = port(tmp)
    fixture = Path(__file__).with_name("check.cjs")
    cfg = json.loads(subprocess.check_output(["node", fixture, "fixture", str(port(relay)), str(mixed)]))
    cfg["rules"] = [r.replace("claude.ai", "guard.test") for r in cfg["rules"]]
    cfg["hosts"] = {"control.test": "127.0.0.1"}
    cfg["rules"][-2:] = ["MATCH,DIRECT"]
    cfg["log-level"] = "info"
    Path(d, "config.yaml").write_text(json.dumps(cfg))
    p = subprocess.Popen(["sandbox-exec", "-p", policy, sys.argv[1], "-d", d],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(60):
            try:
                with socket.create_connection(("127.0.0.1", mixed), .2):
                    break
            except OSError:
                time.sleep(.05)
        assert p.poll() is None
        with connect("control.test", port(trap)), trap.accept()[0]:
            print("OK control reached direct listener")
        with connect("api.guard.test", 443), relay.accept()[0] as upstream:
            assert b"CONNECT api.guard.test:443" in upstream.recv(4096)
            upstream.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            print("OK Claude CONNECT reached relay")
        relay.close()
        with connect("api.guard.test", 443), connect("api.guard.test", port(trap)):
            trap.settimeout(.6)
            try:
                trap.accept()
                raise AssertionError("unexpected direct connection")
            except socket.timeout:
                pass
    finally:
        p.terminate()
        log = p.communicate(timeout=5)[0].decode()
        if sys.exc_info()[0]:
            print(log)
    assert any("Guard" in l and "api.guard.test:443" in l and "refused" in l for l in log.splitlines())
    assert any("api.guard.test" in l and "using REJECT" in l for l in log.splitlines())
    assert not any("DIRECT" in l and "api.guard.test" in l for l in log.splitlines())
    print("OK relay failure observed, no direct route in trace")
