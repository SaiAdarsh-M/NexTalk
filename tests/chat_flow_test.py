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

def ws(cookie, paged=False):
    mode = "?history=paged" if paged else ""
    return connect(f"ws://127.0.0.1:{port}/ws{mode}", origin=ORIGIN,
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
            # Same-timestamp IDs stress deterministic keyset boundaries. Use
            # synthetic rows only, including hidden and globally deleted rows.
            with sqlite3.connect(db) as conn:
                conn.executemany(
                    "INSERT INTO messages(id,sender,receiver,content,timestamp,status,deleted_for,is_deleted) VALUES(?,?,?,?,?,?,?,?)",
                    [(f"page-{i:03}", "carol", "alice", "This message was deleted" if i == 10 else f"history {i}",
                      "2020-01-01T00:00:00.000Z", "sent", "", int(i == 10)) for i in range(125)])
                conn.execute("INSERT INTO hidden_messages(message_id,user) VALUES('page-011','alice')")
            with ws(alice, paged=True) as paged:
                snapshot = until(paged, "chat_snapshot")
                assert snapshot["pagedHistory"] is True
                summary = next(x for x in snapshot["conversations"] if x["peer"] == "carol")
                page = [m for m in snapshot["messages"] if m["sender"] == "carol"]
                assert [m["id"] for m in page] == [f"page-{i:03}" for i in range(75,125)]
                assert summary["unread"] == 123
                assert summary["before"]["id"] == "page-075"
                until(paged, "delivered", lambda m: m["id"] == "page-124")
                assert by_id(alice, "page-124")["status"] == "delivered"
                assert by_id(alice, "page-000")["status"] == "sent"
                # Deleting the cursor row does not shift or invalidate the page.
                send(paged, type="delete_for_me", id="page-075")
                until(paged, "delete_for_me", lambda m: m["id"] == "page-075")
                assert until(paged, "chat_summary", lambda m: m["peer"] == "carol")["unread"] == 122
                send(c, type="message", receiver="alice", text="live during pagination")
                until(paged, "message", lambda m: m["text"] == "live during pagination")
                assert until(paged, "chat_summary", lambda m: m["peer"] == "carol")["unread"] == 123
                cursor = summary["before"]
                send(paged, type="history_page", peer="carol", beforeTime=cursor["time"], beforeId=cursor["id"])
                older = until(paged, "history_page")
                assert [m["id"] for m in older["messages"]] == [f"page-{i:03}" for i in range(25,75)]
                cursor = older["before"]
                send(paged, type="history_page", peer="carol", beforeTime=cursor["time"], beforeId=cursor["id"])
                last = until(paged, "history_page")
                assert [m["id"] for m in last["messages"]] == [f"page-{i:03}" for i in range(25) if i != 11]
                assert next(m for m in last["messages"] if m["id"] == "page-010")["deleted"] is True
                assert last["before"] is None
                until(paged, "delivered", lambda m: m["id"] == "page-000")
                assert by_id(alice, "page-000")["status"] == "delivered"
                send(paged, type="seen", id="page-000")
                until(paged, "seen", lambda m: m["id"] == "page-000")
                assert until(paged, "chat_summary", lambda m: m["peer"] == "carol")["unread"] == 122
            with ws(bob, paged=True) as private:
                until(private, "chat_snapshot")
                send(private, type="history_page", peer="carol", actor="alice",
                     beforeTime="2020-01-02T00:00:00Z", beforeId="zzz")
                assert until(private, "history_page")["messages"] == []
            with ws(alice, paged=True) as reconnect:
                fresh = until(reconnect, "chat_snapshot")
                assert not any(m["id"] == "page-075" for m in fresh["messages"])
                assert any(m["text"] == "live during pagination" for m in fresh["messages"])
                assert next(x for x in fresh["conversations"] if x["peer"] == "carol")["unread"] == 122
            print("PASS bounded history, stable cursors, exact unread, dispatch receipts, privacy and reconnect", flush=True)
            # Reply to a parent outside the latest page and reject unrelated or
            # invisible parents. Both viewers have independent visibility.
            with ws(alice, paged=True) as reply_alice, ws(carol, paged=True) as reply_carol:
                assert until(reply_alice, "chat_snapshot")["messageActions"] is True
                until(reply_carol, "chat_snapshot")
                request("POST", "/send", {"receiver":"bob","text":"wrong chat","replyTo":"page-000"}, alice, 400)
                request("POST", "/send", {"receiver":"carol","text":"hidden","replyTo":"page-011"}, alice, 400)
                request("POST", "/send", {"receiver":"carol","text":"deleted","replyTo":"page-010"}, alice, 400)
                request("POST", "/send", {"receiver":"carol","text":"missing","replyTo":"missing"}, alice, 400)
                _, created = request("POST", "/send", {"receiver":"carol","text":"quoted old message","replyTo":"page-000"}, alice, 201)
                rid=created["id"]
                reply=until(reply_carol,"message",lambda m:m["id"]==rid)
                assert reply["replyTo"]=="page-000" and reply["reply"]=={"sender":"carol","text":"history 0"}
                assert by_id(alice,rid)["reply"]["text"]=="history 0"
                parent=by_id(carol,"page-000")
                request("POST","/messages/edit",{"id":"page-000","text":"unauthorized"},alice,400)
                request("POST","/messages/edit",{"id":"page-000","text":"unauthorized"},bob,400)
                request("POST","/messages/edit",{"id":"page-000","text":"unauthenticated"},expected=401)
                request("POST","/messages/edit",{"id":"page-010","text":"deleted"},carol,400)
                request("POST","/messages/edit",{"id":"page-000","text":"   "},carol,400)
                request("POST","/messages/edit",{"id":"page-000","text":"updated parent"},carol,204)
                update=until(reply_alice,"message_edited",lambda m:m["id"]=="page-000")
                assert update["text"]=="updated parent" and update["editedAt"]
                edited=by_id(carol,"page-000")
                assert edited["time"]==parent["time"] and edited["status"]==parent["status"]
                assert by_id(alice,rid)["reply"]["text"]=="updated parent"
                send(reply_alice,type="delete_for_me",id="page-000")
                until(reply_alice,"delete_for_me",lambda m:m["id"]=="page-000")
                assert not by_id(alice,rid).get("reply")
                assert by_id(carol,rid)["reply"]["text"]=="updated parent"
                # Carol can still reply, but Alice cannot receive hidden parent text.
                send(reply_carol,type="message",receiver="alice",text="different projections",replyTo="page-000")
                hidden=until(reply_alice,"message",lambda m:m["text"]=="different projections")
                assert hidden["replyTo"]=="page-000" and not hidden.get("reply")
                assert by_id(carol,hidden["id"])["reply"]["text"]=="updated parent"
                send(reply_carol,type="delete_for_everyone",id="page-000")
                until(reply_alice,"delete",lambda m:m["id"]=="page-000")
                assert not by_id(carol,rid).get("reply")
                request("POST","/messages/edit",{"id":"page-000","text":"restore"},carol,400)
            with ws(alice,paged=True) as fresh:
                final=until(fresh,"chat_snapshot")
                assert any(m["id"]==rid and not m.get("reply") for m in final["messages"])
                assert not any(m["id"]=="page-000" for m in final["messages"])
            print("PASS private reply projections, sender-only edits, pagination and reconnect",flush=True)


    finally:
        proc.terminate()
        proc.wait(timeout=10)


