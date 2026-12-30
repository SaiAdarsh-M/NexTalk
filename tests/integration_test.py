"""End-to-end tests against a temporary server and synthetic accounts only."""
import http.client
import json
import os
import socket
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path
from websockets.sync.client import connect
from websockets.exceptions import InvalidStatus, ConnectionClosed

ORIGIN = "http://localhost:3000"
PASS = "demo41"
NEW = "demo42"
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

def request(method, path, body=None, cookie=None, origin=ORIGIN):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {}
    if origin is not None:
        headers["Origin"] = origin
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body)
    if cookie:
        headers["Cookie"] = cookie
    conn.request(method, path, body, headers)
    response = conn.getresponse()
    status, heads, data = response.status, dict(response.getheaders()), response.read()
    conn.close()
    return status, heads, data

def expect(code, method, path, body=None, cookie=None, origin=ORIGIN):
    status, headers, data = request(method, path, body, cookie, origin)
    assert status == code, (method, path, status, data[:200])
    return headers, data

def login(name, password=PASS, previous=None):
    headers, data = expect(200, "POST", "/login", {"username": name, "password": password}, previous)
    raw = headers["Set-Cookie"]
    assert "HttpOnly" in raw and "SameSite=Lax" in raw and "Max-Age=43200" in raw
    assert json.loads(data)["username"] == name
    return raw.split(";", 1)[0]

def ws(cookie=None, origin=ORIGIN):
    return connect(f"ws://127.0.0.1:{port}/ws", origin=origin,
                   additional_headers={"Cookie": cookie} if cookie else {},
                   proxy=None, open_timeout=5, close_timeout=2)

def until(conn, kind, predicate=lambda _: True):
    for _ in range(12):
        item = json.loads(conn.recv(timeout=5))
        if item["type"] == kind and predicate(item):
            return item
    raise AssertionError(f"Missing event {kind}")

def reject_ws(cookie=None, origin=ORIGIN):
    try:
        with ws(cookie, origin):
            raise AssertionError("Unauthorized WebSocket accepted")
    except InvalidStatus as exc:
        assert exc.response.status_code in (401, 403)

def send(conn, **data):
    conn.send(json.dumps(data))

with tempfile.TemporaryDirectory() as tmp:
    db = str(Path(tmp) / "chat.db")
    env = dict(os.environ, FRONTEND_ORIGIN=ORIGIN, AUTH_INSECURE_LOCAL_DEV="1",
               AUTH_CROSS_SITE="0", DB_PATH=db, PORT=str(port))
    process = subprocess.Popen([os.environ.get("NEXTALK_SERVER", "./server")], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(80):
            if process.poll() is not None:
                raise RuntimeError(process.stderr.read().decode())
            try:
                expect(200, "GET", "/", origin=None)
                break
            except OSError:
                time.sleep(.1)
        else:
            raise AssertionError("Server didn't start")
        expect(200, "GET", "/healthz", origin=None)
        headers, _ = expect(204, "OPTIONS", "/login")
        assert headers["Access-Control-Allow-Origin"] == ORIGIN
        assert headers["Access-Control-Allow-Credentials"] == "true"
        for route in ("/me","/users","/messages","/status?user=alice"):
            expect(401, "GET", route)
        for route in ("/send","/setActiveChat","/changePassword","/deleteAccount"):
            expect(401, "POST", route, {})
        reject_ws()
        expect(403,"POST","/register",{"username":"alice","password":PASS},origin="https://untrusted.example")
        expect(400,"POST","/register",{"username":"short","password":"12345"})
        for name in ("alice","bob","carol"):
            expect(201,"POST","/register",{"username":name,"password":PASS})
        expect(409,"POST","/register",{"username":"alice","password":PASS})
        expect(401,"POST","/login",{"username":"missing","password":PASS})
        expect(401,"POST","/login",{"username":"alice","password":"wrong"})
        alice=login("alice")
        previous=alice
        alice=login("alice",previous=previous)
        expect(401,"GET","/me",cookie=previous)
        bob=login("bob")
        carol=login("carol")
        expect(200,"GET","/me",cookie=alice)
        expect(403,"POST","/logout",{},alice,origin="https://untrusted.example")
        expect(403,"POST","/logout",{},alice,origin=None)
        reject_ws(alice,"https://untrusted.example")
        with ws(alice) as a, ws(bob) as b, ws(carol) as c:
            until(a,"online_list"); until(b,"online_list"); until(c,"online_list")
            send(a,type="message",sender="carol",receiver="bob",text="Authorized message")
            received=until(b,"message")
            assert received["sender"]=="alice" and received["receiver"]=="bob"
            mid=received["id"]
            _, raw=expect(200,"GET","/messages",cookie=carol)
            assert json.loads(raw)==[]
            _, raw=expect(200,"GET","/messages",cookie=bob)
            assert json.loads(raw)[0]["id"]==mid
            send(c,type="delete_for_everyone",user="alice",id=mid)
            until(c,"error")
            send(b,type="delete_for_everyone",user="alice",id=mid)
            until(b,"error")
            send(a,type="delete_for_everyone",id=mid)
            until(b,"delete",lambda m:m["id"]==mid)
            expect(403,"POST","/deleteAccount",{"username":"bob","password":"wrong"},alice)
            expect(400,"POST","/changePassword",{"oldPassword":PASS,"newPassword":"12345"},alice)
            expect(204,"POST","/changePassword",{"username":"bob","oldPassword":PASS,"newPassword":NEW},alice)
            expect(401,"GET","/me",cookie=alice)
            reject_ws(alice)
            try:
                while True: a.recv(timeout=5)
            except ConnectionClosed:
                pass
            expect(200,"GET","/me",cookie=bob)
            alice=login("alice",NEW)
            expect(204,"POST","/logout",{},alice)
            expect(401,"GET","/me",cookie=alice)
            reject_ws(alice)
        bob=login("bob")
        expect(204,"POST","/deleteAccount",{"username":"carol","password":PASS},bob)
        expect(401,"GET","/me",cookie=bob)
        expect(200,"GET","/me",cookie=carol)
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT password_hash FROM users WHERE name='alice'").fetchone()[0].startswith("$argon2id$")
            assert conn.execute("SELECT name FROM users WHERE name='bob'").fetchone() is None
        print("HTTP + WebSocket authorization, CSRF, credential migration and session tests passed")
    finally:
        process.terminate()
        process.wait(timeout=10)

# Exercise production cross-site cookie attributes (the TLS proxy is external).
# HTTP is used only in this loopback synthetic integration test, and the test
# sends the raw cookie manually to verify the server-side session behavior.
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
with tempfile.TemporaryDirectory() as tmp:
    origin = "https://frontend.example"
    env = dict(os.environ, FRONTEND_ORIGIN=origin, AUTH_INSECURE_LOCAL_DEV="0",
               AUTH_CROSS_SITE="1", DB_PATH=str(Path(tmp) / "chat.db"), PORT=str(port))
    process = subprocess.Popen([os.environ.get("NEXTALK_SERVER", "./server")], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(80):
            if process.poll() is not None:
                raise RuntimeError(process.stderr.read().decode())
            try:
                expect(200, "GET", "/healthz", origin=None)
                break
            except OSError:
                time.sleep(.1)
        else:
            raise AssertionError("Server didn't start")
        expect(201, "POST", "/register", {"username": "cookie_test", "password": PASS}, origin=origin)
        headers, _ = expect(200, "POST", "/login", {"username": "cookie_test", "password": PASS}, origin=origin)
        raw = headers["Set-Cookie"]
        assert raw.startswith("__Host-nextalk_session=")
        for attr in ("HttpOnly", "SameSite=None", "Secure", "Partitioned", "Path=/", "Max-Age=43200"):
            assert attr in raw, attr
        cookie = raw.split(";", 1)[0]
        expect(200, "GET", "/me", cookie=cookie, origin=origin)
        with ws(cookie, origin) as sock:
            until(sock, "online_list")
        headers, _ = expect(204, "POST", "/logout", {}, cookie, origin)
        assert "Partitioned" in headers["Set-Cookie"] and "Max-Age=0" in headers["Set-Cookie"]
        expect(401, "GET", "/me", cookie=cookie, origin=origin)
        print("Production cross-site cookie and revocation regression tests passed")
    finally:
        process.terminate()
        process.wait(timeout=10)

# Mail-enabled duplicate-address rejection without real OAuth credentials or
# outbound email. Block any unexpected HTTPS requests with a loopback proxy.
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
with tempfile.TemporaryDirectory() as tmp:
    db = str(Path(tmp) / "duplicate-email.db")
    mail_origin = "https://frontend.example"
    env = dict(os.environ, FRONTEND_ORIGIN=mail_origin, AUTH_INSECURE_LOCAL_DEV="0",
               AUTH_CROSS_SITE="0", DB_PATH=db, PORT=str(port),
               GMAIL_SENDER="fixture@example.invalid", GMAIL_CLIENT_ID="fixture-client",
               GMAIL_CLIENT_SECRET="fixture-only", GMAIL_REFRESH_TOKEN="fixture-only",
               HTTPS_PROXY="http://127.0.0.1:1", https_proxy="http://127.0.0.1:1",
               ALL_PROXY="http://127.0.0.1:1", all_proxy="http://127.0.0.1:1",
               NO_PROXY="", no_proxy="")
    process = subprocess.Popen([os.environ.get("NEXTALK_SERVER", "./server")], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(80):
            if process.poll() is not None:
                raise RuntimeError(process.stderr.read().decode())
            try:
                expect(200, "GET", "/healthz", origin=None)
                break
            except OSError:
                time.sleep(.1)
        else:
            raise AssertionError("Server didn't start")
        _, config = expect(200, "GET", "/auth/config", origin=mail_origin)
        assert json.loads(config)["emailAvailable"] is True
        with sqlite3.connect(db) as conn:
            conn.execute("INSERT INTO users(name,password_hash) VALUES(?,?)", ("email-owner", "fixture"))
            conn.execute("INSERT INTO account_email(user,address,verified,required) VALUES(?,?,1,1)",
                         ("email-owner", "owner@example.invalid"))
        for address in ("owner@example.invalid", "OWNER@EXAMPLE.INVALID"):
            _, raw = expect(409, "POST", "/register",
                             {"username": "duplicate", "password": PASS, "email": address}, origin=mail_origin)
            result = json.loads(raw)
            assert "email address is already registered" in result["error"]
            assert "mailReceipt" not in result and "mailStatus" not in result
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT name FROM users WHERE name='duplicate'").fetchone() is None
            assert conn.execute("SELECT user FROM account_email WHERE user='duplicate'").fetchone() is None
            assert conn.execute("SELECT verified,verify_digest FROM account_email WHERE user='email-owner'").fetchone() == (1, None)
        print("PASS: verified email duplicates rejected before account creation or email enqueue")
    finally:
        process.terminate()
        process.wait(timeout=10)
