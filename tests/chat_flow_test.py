"""Functional chat QA against an isolated SQLite database; no live mail or accounts."""
import hashlib
import http.client
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path
from websockets.sync.client import connect

ORIGIN = "http://localhost:3000"
PASSWORD = "synthetic-chat-password"
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

def request(method, path, body=None, cookie=None, expected=200):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Origin": ORIGIN}
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body)
    if cookie:
        headers["Cookie"] = cookie
    conn.request(method, path, body, headers)
    result = conn.getresponse()
    raw = result.read()
    assert result.status == expected, (path, result.status, raw[:100])
    cookie_header = result.getheader("Set-Cookie")
    conn.close()
    return cookie_header, json.loads(raw) if raw and raw[:1] in (b"{", b"[") else None

def login(name):
    header, _ = request("POST", "/login", {"username": name, "password": PASSWORD})
    return header.split(";", 1)[0]

def ws(cookie):
    return connect(f"ws://127.0.0.1:{port}/ws", origin=ORIGIN,
                   additional_headers={"Cookie": cookie}, proxy=None, open_timeout=5, close_timeout=2)

def send(conn, **event):
    conn.send(json.dumps(event))

def until(conn, kind, match=lambda _: True):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        event = json.loads(conn.recv(timeout=max(.01, deadline-time.monotonic())))
        if event.get("type") == kind and match(event):
            return event
    raise AssertionError(f"Missing {kind}")

def messages(cookie):
    return request("GET", "/messages", cookie=cookie)[1]

def status(cookie, peer):
    return request("GET", f"/status?user={peer}", cookie=cookie)[1]["online"]

def by_id(cookie, mid):
    return next(m for m in messages(cookie) if m["id"] == mid)

with tempfile.TemporaryDirectory() as tmp:
    db = str(Path(tmp) / "chat.db")
    env = dict(os.environ, FRONTEND_ORIGIN=ORIGIN, AUTH_INSECURE_LOCAL_DEV="1",
               AUTH_CROSS_SITE="0", DB_PATH=db, PORT=str(port))
    for key in ("GMAIL_SENDER", "GMAIL_CLIENT_ID", "GMAIL_CLIENT_SECRET", "GMAIL_REFRESH_TOKEN"):
        env.pop(key, None)
    proc = subprocess.Popen([os.environ.get("NEXTALK_SERVER", "./server")], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("Test server exited")
            try:
                request("GET", "/healthz")
                break
            except OSError:
                time.sleep(.1)
        else:
            raise AssertionError("Server did not become ready")
        for user in ("alice", "bob", "carol", "pending"):
            request("POST", "/register", {"username": user, "password": PASSWORD}, expected=201)
        # Only the synthetic DB gets a pending verification record; no Gmail traffic.
        token = secrets.token_hex(32)
        with sqlite3.connect(db) as conn:
            conn.execute("INSERT INTO account_email(user,address,required,verify_digest,verify_expires) VALUES(?,?,?,?,?)",
                         ("pending", "pending@example.invalid", 1, hashlib.sha256(token.encode()).hexdigest(), int(time.time())+1800))
        alice, bob, carol = (login(user) for user in ("alice", "bob", "carol"))
        assert not status(alice, "bob")
        with ws(alice) as a, ws(bob) as b, ws(carol) as c:
            until(a, "online_list"); until(b, "online_list"); until(c, "online_list")
            assert until(c, "chat_snapshot")["messages"] == []
            assert status(alice, "bob")
            with ws(bob) as second_bob:
                until(second_bob, "online_list")
            assert status(alice, "bob")  # closing one tab must not mark the other offline
            send(a, type="typing", receiver="bob")
            assert until(b, "typing")["sender"] == "alice"
            send(a, type="message", receiver="bob", text="online qa")
            incoming = until(b, "message", lambda m: m["text"] == "online qa")
            mid = incoming["id"]
            assert incoming["status"] == "delivered"
            assert until(a, "message", lambda m: m["id"] == mid and m["status"] == "delivered")
            assert by_id(alice, mid)["status"] == "delivered"
            send(c, type="seen", id=mid)
            assert by_id(alice, mid)["status"] == "delivered"
            send(b, type="seen", id=mid)
            until(a, "seen", lambda m: m["id"] == mid)
            assert by_id(alice, mid)["status"] == "seen"
            assert messages(carol) == []
            print("PASS online delivery, typing, seen and message privacy", flush=True)
            send(b, type="delete_for_me", id=mid)
            until(b, "delete_for_me", lambda m: m["id"] == mid)
            assert not any(m["id"] == mid for m in messages(bob))
            assert by_id(alice, mid)["text"] == "online qa"
            send(a, type="delete_for_everyone", id=mid)
            until(a, "delete", lambda m: m["id"] == mid)
            assert by_id(alice, mid)["text"] == "This message was deleted"
            assert by_id(alice, mid)["deleted"] is True
            assert not any(m["id"] == mid for m in messages(bob))
            print("PASS private deletion and sender-only global deletion", flush=True)

            b.close()
            until(a, "offline", lambda m: m["user"] == "bob")
            assert not status(alice, "bob")
            send(a, type="message", receiver="bob", text="offline qa")
            offline = until(a, "message", lambda m: m["text"] == "offline qa")
            oid = offline["id"]
            assert offline["status"] == "sent"
            assert by_id(alice, oid)["status"] == "sent"
            with ws(bob) as reconnected:
                until(reconnected, "online_list")
                # Explicitly verify the reconnect catches up with server state.
                snapshot = until(reconnected, "chat_snapshot")
                assert any(m["id"] == oid and m["status"] == "sent" for m in snapshot["messages"])
                until(reconnected, "delivered", lambda m: m["id"] == oid)
                assert not any(m["id"] == mid for m in snapshot["messages"])
                assert all(m["sender"] == "bob" or m["receiver"] == "bob" for m in snapshot["messages"])
                until(a, "delivered", lambda m: m["id"] == oid)
                assert by_id(alice, oid)["status"] == "delivered"
                send(reconnected, type="seen", id=oid)
                until(a, "seen", lambda m: m["id"] == oid)
                assert by_id(alice, oid)["status"] == "seen"
                assert status(alice, "bob")
            print("PASS offline delivery and reconnection snapshot", flush=True)
            assert "pending" not in request("GET", "/users", cookie=alice)[1]
            request("POST", "/email/verify", {"token": token}, expected=204)
            until(a, "new_user", lambda m: m["user"] == "pending")
            assert "pending" in request("GET", "/users", cookie=alice)[1]
            request("POST", "/email/verify", {"token": token}, expected=400)
            print("PASS verified registration appears for already-connected users", flush=True)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
