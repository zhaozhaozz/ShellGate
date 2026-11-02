#!/usr/bin/env python3
"""Minimal SOCKS5 / HTTP CONNECT proxy for scripts/smoke.sh.

usage: testproxy.py socks5|http PORT LOGFILE [USER:PASS]

Every tunnel's target is appended to LOGFILE ("host:port" per line), so the
smoke test can check that a connection really went through the proxy.
"""
import asyncio
import base64
import struct
import sys

KIND, PORT, LOG = sys.argv[1], int(sys.argv[2]), sys.argv[3]
USER, PASS = (sys.argv[4].split(":", 1) if len(sys.argv) > 4 else (None, None))


def record(target):
    with open(LOG, "a") as f:
        f.write(target + "\n")


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


async def socks5(r, w):
    _, n = await r.readexactly(2)
    methods = await r.readexactly(n)
    if USER is not None:
        if 2 not in methods:
            w.write(b"\x05\xff")
            return
        w.write(b"\x05\x02")
        _, ul = await r.readexactly(2)
        user = (await r.readexactly(ul)).decode()
        (pl,) = await r.readexactly(1)
        pw = (await r.readexactly(pl)).decode()
        if (user, pw) != (USER, PASS):
            w.write(b"\x01\x01")
            return
        w.write(b"\x01\x00")
    else:
        w.write(b"\x05\x00")
    _, _, _, atyp = await r.readexactly(4)
    if atyp == 1:
        host = ".".join(str(b) for b in await r.readexactly(4))
    elif atyp == 3:
        (l,) = await r.readexactly(1)
        host = (await r.readexactly(l)).decode()
    else:
        w.write(b"\x05\x08\x00\x01" + bytes(6))
        return
    (port,) = struct.unpack(">H", await r.readexactly(2))
    record(f"{host}:{port}")
    try:
        ur, uw = await asyncio.open_connection(host, port)
    except OSError:
        w.write(b"\x05\x05\x00\x01" + bytes(6))
        return
    w.write(b"\x05\x00\x00\x01" + bytes(6))
    await asyncio.gather(pipe(r, uw), pipe(ur, w))


async def http(r, w):
    head = (await r.readuntil(b"\r\n\r\n")).decode()
    lines = head.split("\r\n")
    method, target, _ = lines[0].split(" ", 2)
    headers = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
    if method != "CONNECT":
        w.write(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
        return
    if USER is not None:
        want = "Basic " + base64.b64encode(f"{USER}:{PASS}".encode()).decode()
        if headers.get("proxy-authorization") != want:
            w.write(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            return
    record(target)
    host, port = target.rsplit(":", 1)
    try:
        ur, uw = await asyncio.open_connection(host, int(port))
    except OSError:
        w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        return
    w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
    await asyncio.gather(pipe(r, uw), pipe(ur, w))


async def handle(r, w):
    try:
        await (socks5 if KIND == "socks5" else http)(r, w)
        await w.drain()
    except (asyncio.IncompleteReadError, ConnectionError, ValueError):
        pass
    finally:
        w.close()


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", PORT)
    async with server:
        await server.serve_forever()


asyncio.run(main())
