#!/usr/bin/env python3
"""Minimal authenticated HTTP CONNECT forward proxy (stdlib only).

Designed for a GitHub Codespaces dev container:
- Binds 0.0.0.0:$PROXY_PORT (default 3128) inside the codespace.
- Requires HTTP Basic auth (PROXY_USER / PROXY_PASS) unless PROXY_OPEN=1.
- Handles CONNECT (HTTPS tunneling) and plain absolute-form GET/POST.
- Denies private/loopback/link-local destinations by default (SSRF guard).

Note: this speaks plaintext HTTP proxy protocol. Reach it via
`gh codespace ssh` on localhost, or behind a TLS reverse proxy you control.
NOT directly through a Codespaces forwarded *.app.github.dev URL: that
frontend terminates TLS and speaks HTTP/1.1 to the origin, so a raw
CONNECT client cannot use it as a proxy endpoint.
"""
import base64
import os
import select
import socket
import sys
import threading

HOST = os.environ.get("PROXY_HOST", "0.0.0.0")
PORT = int(os.environ.get("PROXY_PORT", "3128"))
USER = os.environ.get("PROXY_USER", "")
PASS = os.environ.get("PROXY_PASS", "")
OPEN = os.environ.get("PROXY_OPEN", "") == "1"
ALLOW_PRIVATE = os.environ.get("ALLOW_PRIVATE", "") == "1"
TIMEOUT = 60


def log(*a):
    print("[proxy]", *a, flush=True)


def auth_ok(headers):
    if OPEN:
        return True
    if not USER or not PASS:
        return False
    auth = headers.get("proxy-authorization", "")
    if not auth.lower().startswith("basic "):
        return False
    try:
        decoded = base64.b64decode(auth[6:].strip()).decode("utf-8", "replace")
    except Exception:
        return False
    return decoded == f"{USER}:{PASS}"


def is_private_host(host):
    if ALLOW_PRIVATE:
        return False
    h = host.strip("[]").lower()
    if h == "localhost" or h.endswith(".local"):
        return True
    try:
        infos = socket.getaddrinfo(h, None)
    except Exception:
        return True
    import ipaddress
    for info in infos:
        ip = info[4][0]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
            return True
    return False


def parse_headers(raw):
    text = raw.decode("iso-8859-1", "replace")
    lines = text.split("\r\n")
    first = lines[0] if lines else ""
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return first, headers


def read_until(sock, marker=b"\r\n\r\n", limit=65536):
    buf = b""
    while marker not in buf and len(buf) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def relay(a, b):
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], TIMEOUT)
            if not r:
                break
            for s in r:
                data = s.recv(16384)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except (OSError, ValueError):
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client):
    peer = client.getpeername()
    try:
        client.settimeout(TIMEOUT)
        raw = read_until(client)
        if not raw:
            return
        first, headers = parse_headers(raw)
        parts = first.split()
        if len(parts) < 3:
            client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            return
        method, target = parts[0].upper(), parts[1]

        if not auth_ok(headers):
            client.sendall(
                b'HTTP/1.1 407 Proxy Authentication Required\r\n'
                b'Proxy-Authenticate: Basic realm="codespaces-proxy"\r\n'
                b'Content-Length: 0\r\n\r\n'
            )
            log(peer, "407", method, target)
            return

        if method == "CONNECT":
            hostport = target
            if ":" not in hostport:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                return
            host, port_s = hostport.rsplit(":", 1)
            try:
                port = int(port_s)
            except ValueError:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                return
            if is_private_host(host):
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                log(peer, "403 private", hostport)
                return
            try:
                upstream = socket.create_connection((host, port), timeout=15)
            except OSError as e:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                log(peer, "502", hostport, e)
                return
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            log(peer, "CONNECT", hostport)
            leftover = raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw else b""
            if leftover:
                upstream.sendall(leftover)
            relay(client, upstream)
            return

        if target.lower().startswith("http://"):
            rest = target[7:]
            slash = rest.find("/")
            authority = rest if slash < 0 else rest[:slash]
            path = "/" if slash < 0 else rest[slash:]
            hostport = authority.split("@")[-1]
            if ":" in hostport:
                host, port_s = hostport.rsplit(":", 1)
                port = int(port_s)
            else:
                host, port = hostport, 80
            if is_private_host(host):
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                log(peer, "403 private", target)
                return
            try:
                upstream = socket.create_connection((host, port), timeout=15)
            except OSError as e:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                log(peer, "502", target, e)
                return
            hdrs = dict(headers)
            hdrs.pop("proxy-authorization", None)
            hdrs.pop("proxy-connection", None)
            hdrs["host"] = authority
            req = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
            body = raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw else b""
            upstream.sendall(req.encode("iso-8859-1") + body)
            log(peer, method, target)
            relay(client, upstream)
            return

        client.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
    except Exception as e:
        log(peer, "error", repr(e))
    finally:
        try:
            client.close()
        except OSError:
            pass


def main():
    if not OPEN and (not USER or not PASS):
        log("ERROR: set PROXY_USER and PROXY_PASS (or PROXY_OPEN=1 for local test only)")
        sys.exit(2)
    if OPEN:
        log("WARNING: PROXY_OPEN=1 -- no authentication")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(128)
    log(f"listening on {HOST}:{PORT} auth={'open' if OPEN else 'basic'} allow_private={ALLOW_PRIVATE}")
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
