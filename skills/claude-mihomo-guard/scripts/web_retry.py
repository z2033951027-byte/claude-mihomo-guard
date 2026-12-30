"""Local CONNECT bridge. Never replays an HTTP request or TLS application data."""
import asyncio as a, base64, hmac, json, re, time, sys
from pathlib import Path
from collections import Counter
addr='127.0.0.1'
stats=Counter()
cool={}
async def pipe(src,dst):
    while True:
        chunk=await src.read(65536)
        if not chunk:
            if dst.can_write_eof():dst.write_eof()
            return
        dst.write(chunk)
        await dst.drain()
async def bridge(r,w,R,W):
    tasks=[a.create_task(pipe(r,W)),a.create_task(pipe(R,w))]
    try:
        done,_=await a.wait(tasks,return_when=a.FIRST_COMPLETED)
        for t in done:t.result()
        if tasks[1] not in done:await a.wait_for(tasks[1],180)
    finally:
        for t in tasks:t.cancel()
        await a.gather(*tasks,return_exceptions=True)
def auth(password):
    return b'Proxy-Authorization: Basic '+base64.b64encode(('web:'+password).encode())
async def connected(controller,local_port):
    # Mihomo publishes a DIRECT connection only once the outbound dial succeeds.
    r,w=await a.open_unix_connection(controller)
    try:
        w.write(b'GET /connections HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n')
        header=await r.readuntil(b'\r\n\r\n')
        if header.split()[1:2]!=[b'200']:raise OSError()
        data=json.loads(await r.read())
        return any(x['chains']==['DIRECT'] and x['metadata'].get('inboundName')=='cn-web-direct'
                   and str(x['metadata']['sourcePort'])==str(local_port) for x in data.get('connections') or [])
    finally:w.close()
async def leg(port,req,hello,controller=None):
    R,W=await a.open_connection(addr,port)
    try:
        W.write(req)
        head=await R.readuntil(b'\r\n\r\n')
        if head.split()[1:2]!=[b'200']:raise OSError()
        first=b''
        if hello:
            W.write(hello)
            first=await R.readexactly(6)
            if first[:2]!=b'\x16\x03' or first[5]!=2:raise OSError()
        elif controller:
            while not await connected(controller,W.get_extra_info('sockname')[1]):
                if R.at_eof():raise OSError()
                await a.sleep(.06)
        return R,W,first
    except BaseException:
        W.close()
        raise
async def serve(r,w,c):
    W=None
    try:
        hdr=await a.wait_for(r.readuntil(b'\r\n\r\n'),5)
        lines=hdr.split(b'\r\n')
        match=re.fullmatch(rb'CONNECT ([A-Za-z0-9._-]{1,253}):(80|443|8443) HTTP/1\.[01]',lines[0])
        if not match or not any(hmac.compare_digest(x,auth(c['front'])) for x in lines[1:]):
            w.write(b'HTTP/1.1 403 Forbidden\r\n\r\n');return
        target=match[1].lower()+b':'+match[2]
        req=b'CONNECT '+target+b' HTTP/1.1\r\nHost: '+target+b'\r\n'+auth(c['back'])+b'\r\n\r\n'
        w.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
        initial=await a.wait_for(r.readexactly(5),15)
        hello=b''
        if initial[:2]==b'\x16\x03' and 4<=int.from_bytes(initial[3:],'big')<=16384:
            body=await a.wait_for(r.readexactly(int.from_bytes(initial[3:],'big')),5)
            initial+=body
            if body[0]==1 and int.from_bytes(body[1:4],'big')==len(body)-4:
                hello,initial=initial,b''
        for path in ('direct','proxy'):
            if path=='direct' and cool.get(target,0)>time.monotonic():continue
            try:
                R,W,first=await a.wait_for(leg(c[path],req,hello,c.get("controller") if path=="direct" else None),2.8 if path=='direct' else 12)
                break
            except (OSError,a.TimeoutError,EOFError,ValueError):
                stats[path+'_failed']+=1
                if path=='proxy':return
                if len(cool)>=1024:cool.clear()
                cool[target]=time.monotonic()+60
        stats[path]+=1
        if first:w.write(first)
        if initial:W.write(initial)
        await bridge(r,w,R,W)
    except (OSError,a.TimeoutError,EOFError,ValueError):pass
    finally:
        if W:W.close()
        w.close()
async def main(c):
    server=await a.start_server(lambda r,w:serve(r,w,c),addr,c['port'],limit=32768)
    async with server:await server.serve_forever()
if __name__=='__main__':a.run(main(json.loads(Path(sys.argv[1]).read_bytes())))
