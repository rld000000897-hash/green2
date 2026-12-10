"""Bulk FF launcher — each match stays alive (pinging + ACKing) for
MATCH_LIFETIME (600s) in the background, while the account starts more
matches in parallel.

Structure:
    GlobalState    — atomic 600-match cap
    phase1_build_match_start — build once, share across accounts
    phase2_send_and_wait     — login → TCP handshake → MATCH-START → UDP server
                               (closes TCP before returning; only UDP info kept)
    MatchSession             — owns a UDP socket, joins, then pings + ACKs
                               for MATCH_LIFETIME before self-terminating
    run_account              — drives the loop, tracks live sessions
"""

import asyncio
import json
import secrets
import socket
import time

from constants import (
    MATCH_OPCODE, PRELOAD_HEX,
    CONNECT_TIMEOUT, PRELOAD_WAIT, MATCH_WAIT, TCP_HEARTBEAT,
    ENTITY_WAIT, PING_INTERVAL, IDLE_INTERVAL, ACK_FORCE_AFTER,
    DEFAULT_MASK, PING_TICK_BASE, MATCH_LIFETIME,
)

from protocol import (
    hdr, ok, info, warn, err, _ts,
    aes_enc,
    udp_dec, decode_header, strip_tea_pad, parse_player_sync,
    find_udp_server, _resolve_mask,
    login, tcp_frame, tcp_heartbeat, FrameReader, region_byte,
    resolve_host,
    parse_proto, _first, to_int, to_str,
    _fv, _fb, _fs,
    pkt_hello, pkt_ack, pkt_auth3043, pkt_auth448,
    pkt_ping, pkt_idle,
    build_match_start, parse_map_code,
)


# ═══════════════════════════════════════════════════════════════════════
#  Global 600-match cap
# ═══════════════════════════════════════════════════════════════════════

class GlobalState:
    def __init__(self, max_matches: int):
        self.max = max_matches
        self.joined = 0
        self.pending = 0
        self.attempts = 0
        self.lock = asyncio.Lock()
        self.stop = asyncio.Event()

    async def reserve(self) -> bool:
        async with self.lock:
            if self.joined >= self.max:
                return False
            self.pending += 1
            self.attempts += 1
            return True

    async def commit_join(self) -> bool:
        async with self.lock:
            self.pending -= 1
            if self.joined >= self.max:
                return False
            self.joined += 1
            if self.joined >= self.max:
                self.stop.set()
            return True

    async def release_attempt(self):
        async with self.lock:
            if self.pending > 0:
                self.pending -= 1

    def summary(self) -> str:
        return f"{self.joined}/{self.max} joined · {self.attempts} attempts"


# ═══════════════════════════════════════════════════════════════════════
#  Accounts loader
# ═══════════════════════════════════════════════════════════════════════

def load_accounts(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        data = data.get("accounts", [])
    if not isinstance(data, list):
        raise ValueError("accounts JSON must be a list or {'accounts': [...]}")
    out = []
    for i, entry in enumerate(data):
        if not isinstance(entry, dict):
            warn(f"entry {i} not an object, skipping")
            continue
        
        # --- FIXED: Added login_uid and game_uid as fallbacks ---
        uid = str(entry.get("uid") or entry.get("user") or entry.get("login_uid") or entry.get("game_uid") or "").strip()
        pwd = str(entry.get("password") or entry.get("pass") or "").strip()
        
        if not uid or not pwd:
            warn(f"entry {i} missing uid/password, skipping")
            continue
        out.append({"uid": uid, "password": pwd})
    return out


# ═══════════════════════════════════════════════════════════════════════
#  PHASE ① — MATCH-START plaintext (built once)
# ═══════════════════════════════════════════════════════════════════════

def phase1_build_match_start(map_code: str) -> bytes:
    hdr("PHASE ① — Build MATCH-START with your map code")
    try:
        map_id, is_craftland = parse_map_code(map_code)
    except ValueError as e:
        err(f"cannot parse map code: {e}")
        raise

    if map_id is None:
        info("no map code → default BR template (Q07D64)")
    else:
        kind = "CRAFTLAND" if is_craftland else "STANDARD BR"
        ok(f"map code: {map_id!r}  ({kind}, {len(map_id)} chars)")

    raw = build_match_start(map_code)
    info(f"MATCH-START built: {len(raw)} bytes")

    if map_id:
        if map_id.encode() not in raw:
            raise RuntimeError("map code not found in MATCH-START")
        ok(f"short form embedded ✓  ({map_id!r})")
        if is_craftland:
            full = f"#FREEFIRE{map_id}"
            if full.encode() in raw:
                ok(f"full form embedded ✓  ({full}/1)")
            else:
                raise RuntimeError("full form not found in MATCH-START")
    return raw


# ═══════════════════════════════════════════════════════════════════════
#  PHASE ② — TCP: login → AUTH → MATCH-START → get UDP server
#             (TCP is closed before return; only UDP info kept)
# ═══════════════════════════════════════════════════════════════════════

async def phase2_send_and_wait(uid: str, pwd: str, raw_match_start: bytes):
    try:
        s = await asyncio.to_thread(login, uid, pwd)
    except Exception as e:
        err(f"login failed: {e}")
        return None

    ok(f"account={s['acc_id']} nick={s['nickname']!r} region={s['region']}")
    info(f"TCP target: {s['host']}:{s['port']}")

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(s["host"], s["port"]),
            timeout=CONNECT_TIMEOUT,
        )
    except Exception as e:
        err(f"TCP connect failed: {e}")
        return None

    ok("TCP connected")
    fr = FrameReader(reader)
    stop = asyncio.Event()
    bt = None
    result = None

    try:
        # AUTH
        enc = aes_enc(s["jwt"].encode(), s["key"], s["iv"])
        auth = (
            bytes([0x83, region_byte(s["region"])])
            + int(s["acc_id"]).to_bytes(8, "big")
            + int(s["kts"]).to_bytes(4, "big")
            + bytes(4)
            + len(enc).to_bytes(4, "big")
            + enc
        )
        writer.write(auth); await writer.drain()
        ok(f"AUTH sent ({len(auth)}B)")

        t0 = time.time()
        while time.time() - t0 < 3.0:
            f = await fr.next_frame(timeout=0.5)
            if f:
                info(f"RX {f[0].hex()} {len(f[1])}B")
            elif reader.at_eof():
                err("server closed after AUTH")
                return None

        # 1d14
        c = (_fv(1, 6)
             + _fb(2, _fv(1, 3) + _fs(2, "2019121269") + _fv(3, 2) + _fv(4, 1)))
        writer.write(tcp_frame("1d14", c, s["key"], s["iv"]))
        await writer.drain()
        ok("1d14 sent")
        await asyncio.sleep(0.4)

        # PRELOAD
        writer.write(tcp_frame(MATCH_OPCODE, bytes.fromhex(PRELOAD_HEX),
                               s["key"], s["iv"]))
        await writer.drain()
        ok(f"preload sent ({MATCH_OPCODE}/{PRELOAD_HEX})")

        pre_deadline = time.time() + PRELOAD_WAIT
        while time.time() < pre_deadline:
            f = await fr.next_frame(timeout=0.5)
            if not f:
                if reader.at_eof():
                    err("server closed during preload")
                    return None
                continue
            op, payload = f
            if op.hex() == "df00":
                continue
            if op.hex() != "0e00":
                continue
            tree = parse_proto(payload)
            f4 = _first(tree, 4)
            info(f"0e00 field4={f4} len={len(payload)}")
            if to_int(f4) == 32:
                ok("preload ack received")
                break

        # MATCH-START
        ok(f"sending MATCH-START ({len(raw_match_start)}B)")
        writer.write(tcp_frame(MATCH_OPCODE, raw_match_start, s["key"], s["iv"]))
        await writer.drain()
        ok("MATCH-START sent")

        bt = asyncio.create_task(tcp_heartbeat(writer, stop, s, TCP_HEARTBEAT))

        info(f"waiting ≤{MATCH_WAIT}s for UDP server…")
        deadline = time.time() + MATCH_WAIT
        while time.time() < deadline:
            f = await fr.next_frame(timeout=1.0)
            if not f:
                if reader.at_eof():
                    err("server closed before match response")
                    break
                continue
            op, payload = f
            if op.hex() == "df00":
                continue
            if op.hex() != "0e00":
                continue

            tree = parse_proto(payload)
            f4 = _first(tree, 4)
            info(f"0e00 field4={f4} len={len(payload)}")

            if to_int(f4) == 16:
                inner = _first(tree, 5)
                if isinstance(inner, (bytes, bytearray)):
                    inner = parse_proto(bytes(inner))
                if isinstance(inner, dict):
                    udp = to_str(_first(inner, 2))
                    if udp and ":" in udp:
                        udp_key = to_str(_first(inner, 3))
                        match_id = to_int(_first(inner, 1))
                        room_code = to_str(_first(inner, 19))
                        room_name = to_str(_first(inner, 20))
                        mask = _resolve_mask(to_str(_first(inner, 42)))

                        ok(f"UDP server: {udp}")
                        ok(f"UDP key   : {udp_key}")
                        ok(f"mask      : {mask}")
                        ok(f"match_id  : {match_id}")
                        ok(f"room_code : {room_code!r}")

                        result = {
                            "udp_server": udp,
                            "udp_key": udp_key,
                            "mask": mask,
                            "match_id": match_id,
                            "account_id": int(s["acc_id"]),
                            "room_code": room_code,
                            "room_name": room_name,
                        }
                        return result

            udp = find_udp_server(tree)
            if udp:
                ok(f"UDP server (fallback): {udp}")
                result = {
                    "udp_server": udp, "udp_key": "", "mask": DEFAULT_MASK,
                    "match_id": 0, "account_id": int(s["acc_id"]),
                    "room_code": "", "room_name": "",
                }
                return result

        err("no UDP server received")
        return None

    finally:
        # Stop TCP heartbeat and close the TCP socket before returning.
        # UDP handling happens entirely inside MatchSession, so we don't
        # need the TCP connection after this point.
        if bt is not None and not bt.done():
            stop.set()
            try:
                await asyncio.wait_for(bt, timeout=2.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                bt.cancel()
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


# ═══════════════════════════════════════════════════════════════════════
#  MatchSession — one live match, pings for MATCH_LIFETIME in background
# ═══════════════════════════════════════════════════════════════════════

class MatchSession:
    """A single match. Owns its own UDP socket and packet loops.

    Lifecycle:
        start()                        → spawns run() as a background task
        await join_confirmed.wait()     → returns when join status is known
        session.joined                  → True/False
        session.entity_id               → entity id if joined, else None
        (run continues pinging + ACKing for `lifetime` seconds)
        is_done() / task.done()         → True once the match has finished
    """

    _counter = 0

    def __init__(self, tag: str, match: dict, lifetime: float):
        MatchSession._counter += 1
        self.uid = MatchSession._counter
        self.tag = tag
        self.match = match
        self.lifetime = lifetime

        self.join_confirmed = asyncio.Event()
        self.joined = False
        self.entity_id = None
        self.started_at = time.time()
        self.ended_at = None
        self.stop = asyncio.Event()
        self.task: asyncio.Task | None = None

        self.udp_server = match["udp_server"]
        self.match_id = match["match_id"]
        self.account_id = match["account_id"]

    # ── control ──
    def start(self):
        self.task = asyncio.create_task(
            self.run(), name=f"MatchSession-{self.uid}-{self.tag}"
        )
        return self.task

    def is_done(self) -> bool:
        return self.task is not None and self.task.done()

    def uptime(self) -> float:
        return time.time() - self.started_at

    async def stop_now(self):
        self.stop.set()
        if self.task and not self.task.done():
            try:
                await asyncio.wait_for(asyncio.shield(self.task), timeout=2.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self.task.cancel()
                try:
                    await self.task
                except Exception:
                    pass

    # ── main coroutine ──
    async def run(self):
        match = self.match
        key_hex = match["udp_key"]
        mask = match["mask"] or DEFAULT_MASK
        account_id = match["account_id"]
        match_id = match["match_id"]
        room_code = match["room_code"]
        room_name = match["room_name"]

        try:
            key = bytes.fromhex(key_hex)
        except Exception:
            err(f"{self.tag} bad udp_key")
            self.join_confirmed.set()
            return
        if len(key) != 16:
            err(f"{self.tag} udp_key not 16B")
            self.join_confirmed.set()
            return

        if not (isinstance(mask, str) and len(mask) == 5
                and sorted(mask) == list("01234")):
            mask = DEFAULT_MASK

        try:
            host, port = self.udp_server.rsplit(":", 1)
            port = int(port)
        except Exception as e:
            err(f"{self.tag} invalid UDP server: {e}")
            self.join_confirmed.set()
            return

        ip = await resolve_host(host)
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            sock.connect((ip, port))
        except OSError as e:
            err(f"{self.tag} UDP connect failed: {e}")
            sock.close()
            self.join_confirmed.set()
            return

        info(f"{self.tag} M#{self.uid} UDP → {self.udp_server} "
             f"(match_id={match_id})")

        # ── per-match state ──
        recv_orders = set()
        ack_next = [0]
        last_ack_time = [time.time()]
        last_force = [0.0]
        stop_udp = asyncio.Event()
        t_ping_base = [time.time()]
        cmd176_seen = [False]
        my_entity = {"id": None, "spawn": (0.0, 0.0, 0.0), "aid": None}
        rx_n = [0]
        ping_n = [0]
        ack_n = [0]

        def _hs(h):
            return (f"msg=0x{h['msg_key']:02x} cmd={h['cmd']:<5} "
                    f"ord={h.get('orderId')!s:<4} flags={h['flags']} "
                    f"len={h['length']:<4} "
                    f"crc={'OK' if h['crc_ok'] else 'BAD'}")

        async def tx(pkt, label):
            try:
                await loop.sock_sendall(sock, pkt)
            except OSError as e:
                warn(f"{self.tag} send error: {e}")
                return
            h = decode_header(pkt, key, mask)
            print(f"[{_ts()}] → {self.tag} M#{self.uid} {label:<20} "
                  f"({len(pkt):>3}B) {_hs(h) if h else ''}", flush=True)

        async def rx(timeout=1.0):
            try:
                return await asyncio.wait_for(
                    loop.sock_recv(sock, 65536), timeout=timeout)
            except asyncio.TimeoutError:
                return None
            except OSError as e:
                warn(f"{self.tag} recv error: {e}")
                return b""

        def body_plain(h, pkt):
            off = h["header_len"] + h.get("extra", 0)
            b = pkt[off:off + h["length"]]
            pl = udp_dec(b, key) if h["flags"] & 1 else b
            if h["flags"] & 1:
                pl = strip_tea_pad(pl)
            return pl

        async def send_ack(n, force=False):
            ack_n[0] += 1
            last_ack_time[0] = time.time()
            await tx(pkt_ack(n, key, mask, msg_key=0x68),
                     f"ACK next={n}" + (" (force)" if force else ""))

        async def handle(data):
            h = decode_header(data, key, mask)
            if not h:
                print(f"[{_ts()}] ← {self.tag} M#{self.uid} <bad> {len(data)}B",
                      flush=True)
                return None

            rx_n[0] += 1
            print(f"[{_ts()}] ← {self.tag} M#{self.uid} {_hs(h)}", flush=True)

            if h["cmd"] == 176 and not cmd176_seen[0]:
                plain = body_plain(h, data)
                eid, aid, pos = parse_player_sync(plain)
                if eid:
                    cmd176_seen[0] = True
                    my_entity["id"] = eid
                    my_entity["spawn"] = pos
                    my_entity["aid"] = aid
                    ok(f"{self.tag} M#{self.uid} JOINED entity={eid}")

            oid = h.get("orderId")
            if oid is not None and h["cmd"] != 2:
                recv_orders.add(oid)
                while ack_next[0] in recv_orders:
                    ack_next[0] += 1
                if oid >= ack_next[0]:
                    ack_next[0] = oid + 1

            if h["cmd"] != 2:
                await send_ack(max(1, ack_next[0]))
            return h

        async def ping_loop():
            while not stop_udp.is_set():
                tick = (PING_TICK_BASE - 2 * int(
                    (time.time() - t_ping_base[0]) * 1000)) & 0xFFFFFFFF
                try:
                    await loop.sock_sendall(sock, pkt_ping(tick, key, mask))
                    ping_n[0] += 1
                except OSError:
                    break
                try:
                    await asyncio.wait_for(stop_udp.wait(),
                                           timeout=PING_INTERVAL)
                    break
                except asyncio.TimeoutError:
                    pass

        async def idle_loop():
            while not stop_udp.is_set():
                try:
                    await loop.sock_sendall(sock, pkt_idle(key, mask))
                except OSError:
                    break
                try:
                    await asyncio.wait_for(stop_udp.wait(),
                                           timeout=IDLE_INTERVAL)
                    break
                except asyncio.TimeoutError:
                    pass

        async def force_ack_if_needed():
            now = time.time()
            if (recv_orders
                    and now - last_ack_time[0] > ACK_FORCE_AFTER
                    and now - last_force[0] > 0.2):
                last_force[0] = now
                highest = max(recv_orders) + 1
                if highest > ack_next[0]:
                    ack_next[0] = highest
                    await send_ack(highest, force=True)

        # ── start background ping + idle right after connect ──
        ping_task = asyncio.create_task(ping_loop())
        idle_task = asyncio.create_task(idle_loop())

        try:
            # HELLO
            suffix = str(1000 + secrets.randbelow(9000))
            await tx(pkt_hello(str(account_id), suffix, key, mask),
                     f"HELLO suffix={suffix}")

            deadline = time.time() + 8.0
            while time.time() < deadline:
                data = await rx(0.5)
                if data is None:
                    continue
                if data == b"":
                    break
                h = await handle(data)
                if h and h["cmd"] == 1 and h["msg_key"] != 0x5E:
                    break

            # AUTH-3043 ×2
            await tx(pkt_auth3043(1, account_id, match_id, key, mask,
                                  order_id=0, msg_key=0x60), "AUTH-3043 #1")
            await tx(pkt_auth3043(2, account_id, match_id, key, mask,
                                  order_id=1, msg_key=0x5E), "AUTH-3043 #2")

            deadline = time.time() + 8.0
            while time.time() < deadline:
                data = await rx(0.5)
                if data is None:
                    continue
                if data == b"":
                    break
                h = await handle(data)
                if h and h["cmd"] in (3044, 3045):
                    break

            # AUTH-448
            await asyncio.sleep(1.0)
            await tx(pkt_auth448(account_id, match_id, room_code, room_name,
                                 key, mask, order_id=2, msg_key=0x60),
                     "AUTH-448")

            # Wait for cmd=176 (bounded)
            ent_deadline = time.time() + ENTITY_WAIT
            while time.time() < ent_deadline and not cmd176_seen[0]:
                if self.stop.is_set():
                    break
                data = await rx(0.4)
                if data is None:
                    await force_ack_if_needed()
                    continue
                if data == b"":
                    break
                await handle(data)

            self.joined = cmd176_seen[0]
            if self.joined:
                self.entity_id = my_entity["id"]
            self.join_confirmed.set()

            if not self.joined:
                warn(f"{self.tag} M#{self.uid} no cmd=176 — session ends")
                return

            # ── keep pinging + ACKing for MATCH_LIFETIME ──
            deadline = t_ping_base[0] + self.lifetime
            last_report = time.time()
            while (time.time() < deadline
                   and not self.stop.is_set()
                   and not stop_udp.is_set()):
                data = await rx(0.5)
                if data is None:
                    await force_ack_if_needed()
                    if time.time() - last_report > 30:
                        el = time.time() - t_ping_base[0]
                        info(f"{self.tag} M#{self.uid} t+{el:.0f}s "
                             f"rx={rx_n[0]} ping={ping_n[0]} ack={ack_n[0]}")
                        last_report = time.time()
                    continue
                if data == b"":
                    warn(f"{self.tag} M#{self.uid} socket closed by server "
                         f"at t+{time.time()-t_ping_base[0]:.0f}s")
                    break
                await handle(data)

            el = time.time() - t_ping_base[0]
            ok(f"{self.tag} M#{self.uid} match finished: {el:.0f}s "
               f"rx={rx_n[0]} ping={ping_n[0]} ack={ack_n[0]}")

        except asyncio.CancelledError:
            raise
        except Exception as e:
            err(f"{self.tag} M#{self.uid} session crashed: {e!r}")
        finally:
            self.ended_at = time.time()
            self.join_confirmed.set()   # never let the account loop hang
            stop_udp.set()
            for t in (ping_task, idle_task):
                if t and not t.done():
                    t.cancel()
            await asyncio.gather(ping_task, idle_task, return_exceptions=True)
            try:
                sock.close()
            except Exception:
                pass


# ═══════════════════════════════════════════════════════════════════════
#  Per-account loop
# ═══════════════════════════════════════════════════════════════════════

async def sleep_with_stop(delay: float, stop_event: asyncio.Event) -> bool:
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=delay)
        return True
    except asyncio.TimeoutError:
        return False


async def run_account(*, idx: int, total: int, uid: str, pwd: str,
                      raw_match_start: bytes,
                      rejoin_delay: float,
                      state: GlobalState):
    tag = f"[{idx}/{total}·{uid}]"
    active: list[MatchSession] = []
    iteration = 0

    while not state.stop.is_set():
        if not await state.reserve():
            info(f"{tag} cap reached at reservation")
            break

        iteration += 1
        slot_committed = False
        session = None

        print()
        print(f"{'─' * 70}")
        print(f"  {tag} iter {iteration} · {state.summary()} "
              f"· active={len(active)}")
        print(f"{'─' * 70}", flush=True)

        try:
            match = await phase2_send_and_wait(uid, pwd, raw_match_start)
            if not match:
                warn(f"{tag} phase ② failed")
                await state.release_attempt()
                if state.stop.is_set():
                    break
                await sleep_with_stop(rejoin_delay, state.stop)
                continue

            session = MatchSession(tag, match, MATCH_LIFETIME)
            session.start()
            await session.join_confirmed.wait()

            if session.joined:
                committed = await state.commit_join()
                slot_committed = True
                if committed:
                    ok(f"{tag} ✓ JOINED entity={session.entity_id}  "
                       f"({state.joined}/{state.max})")
                else:
                    warn(f"{tag} joined but cap already hit")
                active.append(session)
                # NB: session keeps running (ping + ACK) for MATCH_LIFETIME
            else:
                warn(f"{tag} ✗ not joined")
                await state.release_attempt()
                await session.stop_now()
                session = None

        except asyncio.CancelledError:
            if session:
                await session.stop_now()
            raise
        except Exception as e:
            err(f"{tag} iter {iteration} crashed: {e!r}")
            if not slot_committed:
                await state.release_attempt()
            if session:
                await session.stop_now()

        # Prune sessions that already finished their lifetime
        finished = [s for s in active if s.is_done()]
        for s in finished:
            active.remove(s)
        if finished:
            info(f"{tag} {len(finished)} match(es) finished their lifetime")

        if active:
            info(f"{tag} {len(active)} match(es) still pinging in background")

        if state.stop.is_set():
            info(f"{tag} cap reached — not starting more; "
                 f"{len(active)} match(es) will finish in background")
            break

        await sleep_with_stop(rejoin_delay, state.stop)

    # Wait for every still-active match to complete its 600 s window
    if active:
        info(f"{tag} waiting for {len(active)} match(es) "
             f"to complete their lifetime…")
        results = await asyncio.gather(
            *[s.task for s in active if s.task is not None],
            return_exceptions=True,
        )
        ok(f"{tag} all background match(es) finished "
           f"({len(results)} total)")


# ═══════════════════════════════════════════════════════════════════════
#  Orchestrator
# ═══════════════════════════════════════════════════════════════════════

async def main_async(accounts: list[dict], map_code: str,
                     rejoin_delay: float, max_matches: int,
                     lifetime: float):
    try:
        raw = phase1_build_match_start(map_code)
    except Exception as e:
        err(f"phase ① failed: {e}")
        return

    state = GlobalState(max_matches)

    ok(f"launching {len(accounts)} account(s)  "
       f"(target={max_matches} matches, rejoin={rejoin_delay}s, "
       f"match_lifetime={lifetime:.0f}s)")

    tasks = [
        asyncio.create_task(run_account(
            idx=i, total=len(accounts),
            uid=acc["uid"], pwd=acc["password"],
            raw_match_start=raw,
            rejoin_delay=rejoin_delay,
            state=state,
        ))
        for i, acc in enumerate(accounts, 1)
    ]

    try:
        await asyncio.gather(*tasks)
    except asyncio.CancelledError:
        info("cancelling all account tasks…")
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
    finally:
        print()
        print("=" * 70)
        print(f"  FINAL: {state.summary()}")
        print("=" * 70)


# ═══════════════════════════════════════════════════════════════════════
#  Entry point
# ═══════════════════════════════════════════════════════════════════════

def main():
    print("=" * 70)
    print("  FF · BULK launcher  (600 cap · per-match 600 s background ping)")
    print("=" * 70)

    accounts_file = input("Accounts JSON [accounts.json]: ").strip() or "accounts.json"
    try:
        accounts = load_accounts(accounts_file)
    except Exception as e:
        print(f"[-] cannot load {accounts_file}: {e}")
        return
    if not accounts:
        print("[-] no valid accounts found")
        return
    print(f"[i] loaded {len(accounts)} account(s)")

    print()
    print("Map code (blank = default Q07D64):")
    print("  · 6-char BR code     e.g. B01013, Q07D64")
    print("  · 36-char Craftland  e.g. 068B6C8B…Q465")
    print("  · #FREEFIRE<id>[/N]  Craftland full form")
    map_code = input("Map Code: ").strip()
    if map_code.startswith("#"):
        map_code = map_code[1:].strip()

    r = input("Delay between matches (s) [3]: ").strip()
    try:
        rejoin = float(r) if r else 3.0
    except ValueError:
        rejoin = 3.0

    m = input("Total matches to complete (global) [600]: ").strip()
    try:
        max_matches = int(m) if m else 600
    except ValueError:
        max_matches = 600
    if max_matches <= 0:
        max_matches = 600

    lf = input(f"Per-match lifetime in seconds [600]: ").strip()
    try:
        lifetime = float(lf) if lf else MATCH_LIFETIME
    except ValueError:
        lifetime = MATCH_LIFETIME

    print()
    print(f"[i] cap={max_matches}  rejoin={rejoin}s  lifetime={lifetime:.0f}s")

    try:
        asyncio.run(main_async(accounts, map_code, rejoin,
                               max_matches, lifetime))
    except KeyboardInterrupt:
        print("\n[i] interrupted")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[i] interrupted")