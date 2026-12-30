"""Local CONNECT gate. Never open a socket to a requested destination."""
import asyncio
import base64
import http.client
import ipaddress
import ssl
import time
import json
import re
import secrets
import signal
import sys
import tempfile
from pathlib import Path

LOOP = "127.0.0.1"
END = b"\r\n\r\n"


def authority(header):
    line = header.split(b"\r\n", 1)[0].decode("ascii")
    match = re.fullmatch(r"CONNECT ([a-zA-Z0-9.-]{1,253}):443 HTTP/1\.[01]", line)
    if not match:
        raise ValueError()
    host = match[1].lower()
    if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
               for label in host.split(".")):
        raise ValueError()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if "." not in host or not host.split(".")[-1].isalpha() or host.endswith(".local"):
            raise ValueError()
    else:
        if not ip.is_global or ip.is_multicast:
            raise ValueError()
    return host.encode() + b":443"


async def pipe(reader, writer):
    while True:
        data = await reader.read(65536)
        if not data:
            return
        writer.write(data)
        await writer.drain()


def probe(port, auth, policy):
    # HTTPSConnection.set_tunnel connects only to the loopback proxy. TLS
    # hostname and certificate validation apply to the configured check host.
    connection = http.client.HTTPSConnection(LOOP, port, timeout=6, context=ssl.create_default_context())
    try:
        connection.set_tunnel(policy["host"], 443, {"Proxy-Authorization":"Basic " + auth.decode()})
        connection.request("GET", policy["path"], headers={"Connection":"close","Cache-Control":"no-cache"})
        reply = connection.getresponse()
        if reply.status != 200:
            return False
        body = reply.read(129)
        return len(body) <= 128 and ipaddress.ip_address(body.decode("ascii").strip()) == ipaddress.ip_address(policy["ip"])
    finally:
        connection.close()


class ExitCheck:
    def __init__(self, port, auth, policy):
        self.args = port, auth, policy
        self.until = 0
        self.ok = False
        self.lock = asyncio.Lock()

    async def allowed(self):
        async with self.lock:
            if time.monotonic() >= self.until:
                self.ok = False
                try:
                    self.ok = await asyncio.wait_for(asyncio.to_thread(probe, *self.args), 10)
                except (OSError, ValueError, http.client.HTTPException, asyncio.TimeoutError):
                    pass
                self.until = time.monotonic() + (15 if self.ok else 3)
            return self.ok


async def handle(reader, client, port, auth, check):
    upstream = None
    tasks = []
    established = False
    try:
        raw = await asyncio.wait_for(reader.readuntil(END), 8)
        dest = authority(raw)
        if not await check.allowed():
            raise ValueError()
        remote, upstream = await asyncio.wait_for(
            asyncio.open_connection(LOOP, port, limit=8192), 3)
        upstream.write(b"CONNECT " + dest + b" HTTP/1.1\r\nHost: " + dest +
                       b"\r\nProxy-Authorization: Basic " + auth + END)
        await upstream.drain()
        reply = await asyncio.wait_for(remote.readuntil(END), 15)
        if not re.match(rb"HTTP/1\.[01] 200[ \r]", reply):
            raise ValueError()
        established = True
        client.write(b"HTTP/1.1 200 Connection Established" + END)
        await client.drain()
        tasks = [asyncio.create_task(pipe(reader, upstream)), asyncio.create_task(pipe(remote, client))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        if not established:
            client.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close" + END)
    finally:
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if upstream:
            upstream.close()
        client.close()


async def run(core, folder):
    cfg = json.loads((folder / "core.json").read_text())
    port = cfg["port"]
    listen = json.loads((folder / "proxy.json").read_text())["port"]
    password = "gate:" + secrets.token_hex(32)
    cfg["authentication"] = [password]
    auth = base64.b64encode(password.encode())
    check = ExitCheck(port, auth, json.loads((folder/"exit.json").read_text()))
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        Path(tmp, "config.yaml").write_text(json.dumps(cfg))
        proc = await asyncio.create_subprocess_exec(core, "-d", tmp,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        try:
            # A different local process must never be mistaken for our child.
            for _ in range(50):
                if proc.returncode is not None:
                    raise SystemExit("Core failed")
                owner = await asyncio.create_subprocess_exec(
                    "/usr/sbin/lsof", "-nP", "-a", "-p", str(proc.pid),
                    "-iTCP@127.0.0.1:" + str(port), "-sTCP:LISTEN", "-t",
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
                result, _ = await owner.communicate()
                if result.strip() == str(proc.pid).encode():
                    break
                await asyncio.sleep(.1)
            else:
                raise SystemExit("Core listener unavailable")

            async def accept(reader, writer):
                if proc.returncode is not None:
                    writer.close()
                    return
                await handle(reader, writer, port, auth, check)

            async with await asyncio.start_server(accept, LOOP, listen, limit=8192):
                await asyncio.wait([asyncio.create_task(stop.wait()), asyncio.create_task(proc.wait())],
                                   return_when=asyncio.FIRST_COMPLETED)
        finally:
            if proc.returncode is None:
                proc.terminate()
                await proc.wait()
        if not stop.is_set():
            raise SystemExit("Dedicated core stopped")


if __name__ == "__main__":
    asyncio.run(run(sys.argv[1], Path(__file__).resolve().parent))
