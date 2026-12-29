"""Isolated authenticated NexTalk benchmark. Never sends traffic outside loopback.

On Linux, using distinct loopback source addresses simulates independent clients
without changing the server's per-IP rate limiter. All accounts, sessions and
chat content are synthetic and live only in a temporary SQLite database.
"""
import argparse
import asyncio
from http.client import HTTPConnection
import json
import math
import os
import platform
import resource
import secrets
import socket
import statistics
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path

from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus
from websockets.protocol import State

ORIGIN = "http://localhost:3000"
HOST = "127.0.0.1"
LIMIT = 10000
PER_USER = 8
PORT = 0
PASSWORD = secrets.token_urlsafe(24)


def emit(kind, **data):
    print(json.dumps({"benchmark": kind, **data}, sort_keys=True), flush=True)


def http(method, path, body=None, cookie=None, source=HOST):
    conn = HTTPConnection(HOST, PORT, timeout=30,
                                      source_address=(source, 0))
    headers = {"Origin": ORIGIN}
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body)
    if cookie:
        headers["Cookie"] = cookie
    try:
        conn.request(method, path, body, headers)
        res = conn.getresponse()
        payload = res.read()
        return res.status, res.getheader("Set-Cookie"), payload
    finally:
        conn.close()


def fixture(count):
    users = []
    start = time.perf_counter()
    for n in range(count):
        # Linux routes all of 127/8 over loopback. Each account is an independent
        # simulated client with one register and one login under existing limits.
        source = f"127.0.{1 + n // 254}.{1 + n % 254}"
        user = f"bench_{n:03}"
        body = {"username": user, "password": PASSWORD}
        code, _, _ = http("POST", "/register", body, source=source)
        if code != 201:
            raise RuntimeError(f"Registration for synthetic client {n}: HTTP {code}")
        code, cookie, _ = http("POST", "/login", body, source=source)
        if code != 200 or not cookie:
            raise RuntimeError(f"Login for synthetic client {n}: HTTP {code}")
        users.append((user, cookie.split(";", 1)[0], source))
        if len(users) % 50 == 0:
            emit("fixture_progress", authenticated_users=len(users))
    emit("fixture", authenticated_users=len(users),
         seconds=round(time.perf_counter() - start, 3))
    return users


class Client:
    def __init__(self, user_index, serial, account, pending):
        self.user_index = user_index
        self.serial = serial
        self.name, self.cookie, self.source = account
        self.pending = pending
        self.ws = None
        self.task = None
        self.ready = asyncio.Event()
        self.online_list = False
        self.snapshot = False
        self.error = None

    async def open(self):
        try:
            self.ws = await connect(
                f"ws://{HOST}:{PORT}/ws",
                origin=ORIGIN,
                additional_headers={"Cookie": self.cookie},
                local_addr=(self.source, 0),
                proxy=None, compression=None, open_timeout=15,
                ping_interval=None, close_timeout=1, max_queue=32,
            )
            self.task = asyncio.create_task(self.consume())
            await asyncio.wait_for(self.ready.wait(), timeout=20)
            if not self.active():
                raise RuntimeError("WebSocket closed during application handshake")
            return True
        except Exception as e:
            self.error = type(e).__name__
            if self.ws is not None:
                await self.ws.close()
            return False

    def active(self):
        return (self.online_list and self.snapshot and self.ws is not None
                and self.ws.state == State.OPEN and self.task is not None
                and not self.task.done())

    async def consume(self):
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                event = msg.get("type")
                if event == "online_list":
                    self.online_list = True
                if event == "chat_snapshot":
                    self.snapshot = True
                if self.online_list and self.snapshot:
                    self.ready.set()
                if event == "message" and msg.get("status") == "delivered":
                    key = msg.get("text")
                    item = self.pending.get(key)
                    if item is not None:
                        serial, started, future = item
                        if serial == self.serial and msg.get("receiver") == self.name and not future.done():
                            future.set_result((time.perf_counter() - started) * 1000)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            self.error = type(e).__name__

    async def close(self):
        if self.ws is not None:
            try:
                await self.ws.close()
            except Exception:
                pass
        if self.task is not None and not self.task.done():
            self.task.cancel()


def summary(samples):
    ordered = sorted(samples)
    def percentile(p):
        return ordered[max(0, math.ceil(p * len(ordered)) - 1)]
    return {
        "samples": len(samples),
        "mean_ms": round(statistics.mean(samples), 3),
        "p50_ms": round(statistics.median(samples), 3),
        "p95_ms": round(percentile(.95), 3),
        "p99_ms": round(percentile(.99), 3),
        "max_ms": round(max(samples), 3),
    }


async def transmit(sender, recipient, key, pending):
    f = asyncio.get_running_loop().create_future()
    pending[key] = (recipient.serial, time.perf_counter(), f)
    await sender.ws.send(json.dumps({"type": "message",
                                     "receiver": recipient.name,
                                     "text": key}))
    return f


async def latency(sender, recipient, pending, label, active):
    samples = []
    for i in range(110):
        key = f"{label}-{i}"
        future = await transmit(sender, recipient, key, pending)
        elapsed = await asyncio.wait_for(future, timeout=15)
        pending.pop(key, None)
        if i >= 10:
            samples.append(elapsed)
    emit("latency", scenario=label, active_sockets=active,
         warmup_messages=10, **summary(samples))


async def throughput(primary, pending, active, first_sender=4):
    # Ten independent sender/receiver pairs. No user exceeds the 120
    # messages/minute limiter (50 messages per sender in this batch).
    pairs = [(primary[i], primary[i + 1]) for i in range(first_sender, first_sender + 20, 2)]
    started = time.perf_counter()

    async def burst(n, source, target):
        futures = []
        for i in range(50):
            key = f"burst-{active}-{n}-{i}"
            futures.append(await transmit(source, target, key, pending))
        return await asyncio.gather(*futures)

    batches = await asyncio.wait_for(
        asyncio.gather(*(burst(i, s, r) for i, (s, r) in enumerate(pairs))),
        timeout=90)
    elapsed = time.perf_counter() - started
    values = [v for batch in batches for v in batch]
    emit("throughput", active_sockets=active, active_sender_users=len(pairs),
         messages_sent=500, messages_delivered=len(values),
         seconds=round(elapsed, 3),
         delivered_messages_per_second=round(len(values) / elapsed, 2),
         **summary(values))
    pending.clear()


async def measure(users, target):
    pending = {}
    clients = []
    primary = {}
    failed = Counter()
    user_count = (target + PER_USER - 1) // PER_USER
    # Open sockets in groups of 250 users, round-robin within each group.
    # At 2,000 sockets this matches the earlier 250-user, eight-sockets/user test.
    # At 10,000 sockets there are 1,250 users with eight sockets each.
    assignments = [i for start in range(0, user_count, 250)
                   for _ in range(PER_USER)
                   for i in range(start, min(start + 250, user_count))][:target]
    assert assignments[:2] == [0, 1]
    stages = sorted(set([2] + [n for n in (100, 500, 1000, 2000, 5000, 7500, 10000) if n <= target] + [target]))
    attempts = 0
    successes = 0
    try:
        for stage in stages:
            start = time.perf_counter()
            while attempts < stage:
                end = min(stage, attempts + 40)
                block = [Client(assignments[i], i, users[assignments[i]], pending)
                         for i in range(attempts, end)]
                result = await asyncio.gather(*(c.open() for c in block))
                for client, ok in zip(block, result):
                    if ok:
                        successes += 1
                        primary.setdefault(client.user_index, client)
                    else:
                        failed[client.error or "unknown"] += 1
                    clients.append(client)
                attempts = end
            setup_seconds = time.perf_counter() - start
            hold = 10 if stage in (2000, target) else 2
            await asyncio.sleep(hold)
            active = sum(c.active() for c in clients)
            emit("connections", attempted=attempts,
                 application_handshakes=successes, active_after_hold=active,
                 success_pct=round(100 * successes / attempts, 3),
                 stage_setup_s=round(setup_seconds, 3), hold_s=hold,
                 failure_types=dict(failed))
            if stage == 2:
                if active != 2:
                    raise RuntimeError("Baseline connections did not remain active")
                await latency(primary[0], primary[1], pending, "baseline", active)
            if stage == 2000 and target > 2000:
                if active != 2000 or successes != 2000:
                    raise RuntimeError("The 2,000-socket comparison stage did not fully sustain its target")
                await latency(primary[2], primary[3], pending, "loaded_2000", active)
                await throughput(primary, pending, active, first_sender=4)
        active = sum(c.active() for c in clients)
        if active == LIMIT:
            # An extra independent user must be refused by the global socket cap.
            name, cookie, source = users[-1]
            try:
                extra = await connect(
                    f"ws://{HOST}:{PORT}/ws", origin=ORIGIN,
                    additional_headers={"Cookie": cookie},
                    local_addr=(source, 0), proxy=None, open_timeout=10,
                    ping_interval=None, close_timeout=1)
            except InvalidStatus as e:
                emit("capacity_guard", attempted_socket=active + 1,
                     status=e.response.status_code)
                if e.response.status_code != 429:
                    raise
            else:
                await extra.close()
                raise RuntimeError("Expected capacity guard to reject extra socket")
        latency_pair = (24, 25) if target > 2000 else (2, 3)
        burst_start = 26 if target > 2000 else 4
        if all(i in primary and primary[i].active() for i in latency_pair):
            await latency(primary[latency_pair[0]], primary[latency_pair[1]], pending, "loaded", active)
        if all(i in primary and primary[i].active() for i in range(burst_start, burst_start + 20)):
            await throughput(primary, pending, active, first_sender=burst_start)
        active = sum(c.active() for c in clients)
        emit("final", attempted=attempts, active_sockets=active,
             successful_handshakes=successes, failure_types=dict(failed))
        if active != target or successes != target:
            raise RuntimeError("Requested connection target not fully sustained")
    finally:
        await asyncio.gather(*(c.close() for c in clients), return_exceptions=True)
        await asyncio.gather(*(c.task for c in clients if c.task is not None),
                             return_exceptions=True)


def main():
    global PORT
    ap = argparse.ArgumentParser()
    ap.add_argument("--connections", type=int, default=LIMIT)
    ap.add_argument("--server", default="./server")
    args = ap.parse_args()
    if platform.system() != "Linux":
        raise SystemExit("This benchmark needs Linux loopback aliases; use the CI runner.")
    # Require four users and enough descriptors to safely measure the requested load.
    if not 32 <= args.connections <= LIMIT:
        raise SystemExit("Choose a local target between 32 and 10000.")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < args.connections + 128:
        raise SystemExit("Raise the local soft open-file limit first.")
    emit("environment", os=platform.platform(), cpu_count=os.cpu_count(),
         open_file_soft_limit=soft, requested_connections=args.connections,
         transport="loopback WebSocket, actual authenticated sessions, ephemeral SQLite",
         server_concurrency="Crow concurrency 2 (one IO worker)", global_socket_cap=LIMIT,
         per_user_socket_cap=PER_USER, rate_limits="unchanged")
    executable = str(Path(args.server).resolve())
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        PORT = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="nextalk-bench-") as tmp:
        # Explicit allowlist avoids inheriting real Gmail, MFA, or DB credentials.
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "LANG": "C.UTF-8", "FRONTEND_ORIGIN": ORIGIN,
               "AUTH_INSECURE_LOCAL_DEV": "1", "AUTH_CROSS_SITE": "0",
               "DB_PATH": str(Path(tmp) / "chat.db"), "PORT": str(PORT)}
        log = Path(tmp) / "server.log"
        with log.open("w+b") as output:
            proc = subprocess.Popen([executable], env=env, stdout=output, stderr=output)
            try:
                for _ in range(120):
                    if proc.poll() is not None:
                        raise RuntimeError("Local benchmark server exited")
                    try:
                        if http("GET", "/healthz")[0] == 200:
                            break
                    except OSError:
                        pass
                    time.sleep(.25)
                else:
                    raise RuntimeError("Local benchmark server did not become healthy")
                users = fixture((args.connections + PER_USER - 1) // PER_USER +
                                (1 if args.connections == LIMIT else 0))
                asyncio.run(measure(users, args.connections))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    main()
