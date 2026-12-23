#!/usr/bin/env python3
"""Offline integration test. Generates disposable credentials, uses loopback only.
Requires Python 3, OpenSSL, Xray, and optionally QEMU and the stock YaJarvis VPN.
Never supply a real account or subscription URL to this test.
"""
import argparse
import concurrent.futures
import contextlib
import json
import os
import pathlib
import secrets
import select
import socket
import socketserver
import struct
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid

HOST = "127.0.0.1"
BRIDGE = (HOST, 17883)
TIMEOUT = 15


def free_port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def recv(sock, count):
    data = bytearray()
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise ConnectionError("unexpected EOF")
        data.extend(part)
    return bytes(data)


def socks(addr, user, password, wrong=False):
    sock = socket.create_connection(addr, timeout=TIMEOUT)
    sock.sendall(bytes([5, 1, 2]))
    assert recv(sock, 2) == bytes([5, 2])
    user, password = user.encode(), password.encode()
    sock.sendall(bytes([1, len(user)]) + user + bytes([len(password)]) + password)
    assert recv(sock, 2) == bytes([1, int(wrong)])
    return sock


def connect(sock, target, udp=False):
    sock.sendall(bytes([5, 3 if udp else 1, 0, 1, 127, 0, 0, 1]) + struct.pack(">H", target))
    return recv(sock, 10)[1]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        try:
            # Synthetic Xray SOCKS sink: assert the requested destination is
            # this loopback test, then echo bytes. Never open another socket.
            assert recv(self.request, 2) == bytes([5,1])
            assert recv(self.request, 1) == bytes([0])
            self.request.sendall(bytes([5,0]))
            header=recv(self.request,10)
            assert header == bytes([5,1,0,1,127,0,0,1])+struct.pack(">H",self.server.server_address[1])
            self.request.sendall(bytes([5,0,0,1,127,0,0,1,0,1]))
            while data := self.request.recv(16384):
                self.request.sendall(data)
        except OSError:
            pass


class Plugin:
    def __init__(self, process, stock=False):
        self.p = process
        self.stock = stock
        self.n = 0

    def read(self, size):
        out = bytearray()
        while len(out) < size:
            if not select.select([self.p.stdout], [], [], TIMEOUT)[0]:
                raise TimeoutError("plugin IPC timeout")
            chunk = os.read(self.p.stdout.fileno(), size - len(out))
            if not chunk:
                raise RuntimeError("plugin exited")
            out.extend(chunk)
        return out

    def call(self, method, params=None):
        msg = dict(method=method, params=params or {})
        self.n += 1
        if self.stock:
            msg["id"] = self.n
        buf = json.dumps(msg).encode()
        self.p.stdin.write(struct.pack("<I", len(buf)) + buf)
        self.p.stdin.flush()
        if method == "shutdown" and not self.stock:
            return
        n = struct.unpack("<I", self.read(4))[0]
        assert 0 < n <= 4194304
        resp = json.loads(self.read(n))
        assert "error" not in resp, method
        return resp["result"]

    def status(self):
        return self.call("panel.action", {"action": "status"})["message"]


def test(args, tmp, stack):
    def spawn(cmd, **kwargs):
        p = subprocess.Popen(cmd, cwd=tmp, **kwargs)
        def cleanup():
            if p.poll() is None:
                p.kill()
            p.wait()
        stack.callback(cleanup)
        return p

    def process(path, stock=False):
        cmd = ([args.emulator] if args.emulator else []) + [str(pathlib.Path(path).resolve())]
        return Plugin(spawn(cmd, env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, bufsize=0), stock)

    echo = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), Echo))
    echo.daemon_threads = True
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    stack.callback(echo.shutdown)
    dst = echo.server_address[1]
    cert_port = free_port()
    name = "test.example.org"
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509",
                    "-days", "1", "-subj", "/CN=" + name, "-keyout", "key.pem",
                    "-out", "cert.pem"], cwd=tmp, check=True, capture_output=True)
    # Multi-threaded local TLS endpoint, so Xray's startup checks cannot
    # occupy the only TLS connection while the actual test is pending.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp / "cert.pem", tmp / "key.pem")
    ctx.set_alpn_protocols(["h2", "http/1.1"])

    class Target(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(3)
            try:
                with ctx.wrap_socket(self.request, server_side=True) as tls:
                    tls.recv(1024)
            except OSError:
                pass

    target = stack.enter_context(socketserver.ThreadingTCPServer((HOST, cert_port), Target))
    target.daemon_threads = True
    threading.Thread(target=target.serve_forever, daemon=True).start()
    stack.callback(target.shutdown)
    secret, public = [line.split(":", 1)[1].strip() for line in
                      subprocess.check_output([args.xray, "x25519"], text=True).splitlines()[:2]]
    account, sid = str(uuid.uuid4()), secrets.token_hex(8)
    port = free_port()
    profile = {"log":{"loglevel":"warning"}, "inbounds":[{
        "listen":HOST, "port":port, "protocol":"vless",
        "settings":{"clients":[{"id":account}], "decryption":"none"},
        "streamSettings":{"network":"grpc","security":"reality",
                          "grpcSettings":{"serviceName":args.service},
                          "realitySettings":{"target":f"{HOST}:{cert_port}","serverNames":[name],
                                             "privateKey":secret,"shortIds":[sid]}}
    }], "outbounds":[{"protocol":"socks","settings":{"address":HOST,"port":dst}}]}
    (tmp / "config.json").write_text(json.dumps(profile))
    xr = spawn([args.xray, "run", "-config", "config.json"], stdout=subprocess.PIPE,
               stderr=subprocess.STDOUT)
    time.sleep(.5)
    if xr.poll() is not None:
        # Never dump raw configuration or a potentially sensitive server log.
        print("Xray failed to start, check Xray version")
        raise RuntimeError("local server not ready")
    password = secrets.token_hex(14)
    base = f"vless://{account}@{HOST}:{port}?" + urllib.parse.urlencode({
        "type":"grpc", "security":"reality", "fp":"chrome", "sni":name,
        "encryption":"none", "pbk":public, "sid":sid, "serviceName":args.service})
    b = process(args.plugin)
    assert b.call("init", {"api":1, "info":{}, "settings":{}}) == {"api":1, "tools":[]}
    assert "Вставь" in b.status()
    def configure(link, pwd=password):
        b.call("configure", {"link":link, "password":pwd})
        status = b.status()
        assert all(x not in status for x in [password, account, public, sid])
        return status
    def stopped():
        with socket.socket() as s:
            s.settimeout(1)
            assert s.connect_ex(BRIDGE) != 0
    assert "пароль" in configure(base, "weak")
    stopped()
    assert "Мост готов" not in configure(base+"&allowInsecure=1")
    stopped()
    with socket.socket() as guard:
        guard.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        guard.bind(BRIDGE)
        guard.listen()
        assert "недоступен" in configure(base)
    assert "Мост готов" in configure(base)
    if os.path.exists("/proc/net/tcp"):
        binds = [s.split()[1] for s in open("/proc/net/tcp").readlines()[1:]
                 if s.split()[3]=="0A" and s.split()[1].endswith(f":{BRIDGE[1]:04X}")]
        assert binds == [f"0100007F:{BRIDGE[1]:04X}"]
    with socket.create_connection(BRIDGE, timeout=TIMEOUT) as sock:
        sock.sendall(bytes([5,1,0]))
        assert recv(sock,2) == bytes([5,255])
    with socks(BRIDGE, "bridge", "wrong", True):
        pass
    assert "пароля" in b.status()
    with socks(BRIDGE, "bridge", password) as sock:
        assert connect(sock, dst, True) == 7
    print("OK   API 1, settings, port conflict, loopback, authentication, UDP refusal", flush=True)
    proxy, user, pwd = BRIDGE, "bridge", password
    if args.stock:
        official = process(args.stock, True)
        assert official.call("init", {"api":2, "id":"vpn", "settings":{}})["api"] == 2
        data = official.call("vpn", {"link":f"socks5://bridge:{password}@127.0.0.1:17883"})
        host, pp = data["socks"].rsplit(":",1)
        assert host == HOST and not data["udp"]
        proxy, user, pwd = (host,int(pp)), data["user"], data["pass"]
        print("OK   stock VPN RPC and SOCKS5 configuration", flush=True)
    def exchange(size):
        with socks(proxy, user, pwd) as s:
            assert connect(s, dst) == 0, b.status()
            msg = os.urandom(size)
            s.sendall(msg)
            assert recv(s,size) == msg
    for extra in ["", "&mode=gun", "&mode=multi", "&authority=test.example.org"]:
        assert "Мост готов" in configure(base + extra)
        try:
            exchange(31)
            exchange(350000)
        except Exception:
            print("Status:", b.status())
            raise
        assert "получены данные" in b.status()
        print("OK   REALITY + gRPC", extra or "(no mode)", "small and 350000-byte echo", flush=True)
    assert "Мост готов" in configure(base)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        list(pool.map(exchange,[64001,99003,262148,131079]))
    print("OK   4 concurrent bidirectional transfers", flush=True)
    with socks(BRIDGE,"bridge",password) as s:
        assert connect(s,dst)==0
        s.sendall(b"hello")
        assert recv(s,5)==b"hello"
        assert "Мост готов" not in configure("invalid")
        assert not s.recv(1)
    stopped()
    # A missing gRPC service must never cause a direct connection.
    bad_service = base.split("&serviceName=")[0] + "&serviceName=NoSuchService123"
    assert "Мост готов" in configure(bad_service)
    with socks(BRIDGE,"bridge",password) as s:
        if connect(s,dst)==0:
            try:
                s.sendall(b"unavailable")
                assert not s.recv(16)
            except (BrokenPipeError,ConnectionResetError):
                pass
    assert "получены данные" not in b.status()
    print("OK   unknown gRPC service returned no traffic", flush=True)
    assert "Мост готов" in configure(base, password+"new")
    with socks(BRIDGE,"bridge",password,True):
        pass
    with socks(BRIDGE,"bridge",password+"new") as s:
        assert connect(s,dst)==0
        s.sendall(b"rotated")
        assert recv(s,7)==b"rotated"
    b.call("shutdown")
    assert b.p.wait(timeout=5) == 0
    assert not b.p.stderr.read()
    stopped()
    print("OK   active tunnel stopped on invalid link, password rotation, clean shutdown", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("plugin")
    ap.add_argument("--xray",required=True,type=lambda s:str(pathlib.Path(s).resolve()))
    ap.add_argument("--emulator",type=lambda s:str(pathlib.Path(s).resolve()))
    ap.add_argument("--stock",help="Optional stock VPN process, API 2")
    ap.add_argument("--service",default="TestService")
    opts = ap.parse_args()
    with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as stack:
        test(opts, pathlib.Path(d), stack)
