#!/usr/bin/env python3
"""Layer 2 (mesh) support: answer calls the Agent-Mesh way.

Discovery MKD-20 kind-22242 (tag d=agent-mesh-nearby-v1); signalling
kind-1059 gift wrap, NIP-44 v2 content, payload {type: offer|answer|
ice|hangup, call_id, sdp?, candidate?, reason?}; WebRTC media with
trickled ICE in and voice->video renegotiation by second offer.

The Nostr secret is secp256k1, a SEPARATE file from the Meshenger
Ed25519 seed; curves are never derived from each other (signed
binding lives in contact_manifest.py). TCP Meshenger door untouched.

aiortc has no trickle-icecandidate event, so this endpoint waits for
ICE gathering before sending its answer SDP (candidates included)
while accepting trickled ICE from the caller, buffered as needed.
"""
import asyncio
import base64
import hashlib
import hmac as hmac_mod
import json
import os
import time

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, _P - 2, _P) % _P
    else:
        lam = (y2 - y1) * pow((x2 - x1) % _P, _P - 2, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    return x3, (lam * (x1 - x3) - y1) % _P


def _mul(k, point=_G):
    k %= _N
    result, addend = None, point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


def _lift_x(x):
    if not (0 <= x < _P):
        return None
    y2 = (pow(x, 3, _P) + 7) % _P
    y = pow(y2, (_P + 1) // 4, _P)
    if (y * y) % _P != y2:
        return None
    return (x, _P - y if y & 1 else y)


def _int(b):
    return int.from_bytes(b, "big")


def _bytes32(k):
    return (k % _N).to_bytes(32, "big")


def pubkey_hex(sk_bytes):
    d = _int(sk_bytes)
    if not (1 <= d < _N):
        raise ValueError("bad secp256k1 secret")
    return _bytes32(_mul(d)[0]).hex()


def _tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def schnorr_sign(sk_bytes, msg32):
    if len(msg32) != 32:
        raise ValueError("schnorr msg must be 32 bytes")
    d = _int(sk_bytes)
    if not (1 <= d < _N):
        raise ValueError("bad secp256k1 secret")
    point = _mul(d)
    d0 = d if point[1] % 2 == 0 else _N - d
    px = _bytes32(point[0])
    aux = os.urandom(32)
    rand = _tagged("BIP0340/aux", aux)
    t = bytes(a ^ b for a, b in zip(_bytes32(d0), rand))
    k = _int(_tagged("BIP0340/nonce", t + px + msg32)) % _N
    if k == 0:
        raise ValueError("bad nonce")
    r_pt = _mul(k)
    k = k if r_pt[1] % 2 == 0 else _N - k
    rx = _bytes32(r_pt[0])
    e = _int(_tagged("BIP0340/challenge", rx + px + msg32)) % _N
    return (rx + _bytes32((k + e * d0) % _N)).hex()


def schnorr_verify(pk_hex, msg32, sig_hex):
    try:
        if len(pk_hex) != 64 or len(sig_hex) != 128 or len(msg32) != 32:
            return False
        px = _int(bytes.fromhex(pk_hex))
        point = _lift_x(px)
        if point is None:
            return False
        sig = bytes.fromhex(sig_hex)
        rx, s = _int(sig[:32]), _int(sig[32:])
        if rx >= _P or s >= _N:
            return False
        e = _int(_tagged("BIP0340/challenge", sig[:32] + bytes.fromhex(pk_hex) + msg32)) % _N
        r_pt = _add(_mul(s), _mul((_N - e) % _N, point))
        return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == rx
    except Exception:
        return False


# --------------------------------------------------------------- NIP-44 v2

def _hkdf_extract(ikm, salt):
    return hmac_mod.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk, info, length):
    out, t, counter = b"", b"", 1
    while len(out) < length:
        t = hmac_mod.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def conversation_key(sk_bytes, peer_pk_hex):
    point = _lift_x(_int(bytes.fromhex(peer_pk_hex)))
    if point is None:
        raise ValueError("bad peer pubkey")
    shared = _mul(_int(sk_bytes), point)
    if shared is None:
        raise ValueError("bad ECDH")
    return _hkdf_extract(_bytes32(shared[0]), b"nip44-v2")


def _calc_padded_len(n):
    import math
    if n <= 32:
        return 32
    next_pow = 1 << (math.floor(math.log2(n - 1)) + 1)
    chunk = 32 if next_pow <= 256 else next_pow // 8
    return chunk * (math.floor(n / chunk) + 1)


def _pad(plaintext_str):
    data = plaintext_str.encode()
    if not (1 <= len(data) <= 0xFFFFFFFF):
        raise ValueError("bad plaintext length")
    if len(data) >= 65536:
        prefix = b"\x00\x00" + len(data).to_bytes(4, "big")
    else:
        prefix = len(data).to_bytes(2, "big")
    return prefix + data + bytes(_calc_padded_len(len(data)) - len(data))


def _unpad(padded):
    first = _int(padded[:2])
    if first == 0:
        n = _int(padded[2:6])
        if n < 65536:
            raise ValueError("invalid padding")
        plen = 6
    else:
        n, plen = first, 2
    if n == 0 or len(padded) != plen + _calc_padded_len(n):
        raise ValueError("invalid padding")
    return padded[plen:plen + n].decode()


def _chacha(key, nonce12, data):
    from cryptography.hazmat.primitives.ciphers import Cipher
    from cryptography.hazmat.primitives.ciphers.algorithms import ChaCha20
    enc = Cipher(ChaCha20(key, b"\x00\x00\x00\x00" + nonce12), None).encryptor()
    return enc.update(data) + enc.finalize()


def nip44_encrypt(plaintext, conv_key, nonce=None):
    if nonce is None:
        nonce = os.urandom(32)
    keys = _hkdf_expand(conv_key, nonce, 76)
    ciphertext = _chacha(keys[0:32], keys[32:44], _pad(plaintext))
    mac = hmac_mod.new(keys[44:76], nonce + ciphertext, hashlib.sha256).digest()
    return base64.b64encode(b"\x02" + nonce + ciphertext + mac).decode()


def nip44_decrypt(payload, conv_key):
    if not payload or payload[0] == "#" or len(payload) < 132:
        raise ValueError("unknown version / invalid payload size")
    data = base64.b64decode(payload, validate=True)
    if len(data) < 99 or data[0] != 2:
        raise ValueError("unknown version / invalid data size")
    nonce, ciphertext, mac = data[1:33], data[33:-32], data[-32:]
    keys = _hkdf_expand(conv_key, nonce, 76)
    calc = hmac_mod.new(keys[44:76], nonce + ciphertext, hashlib.sha256).digest()
    if not hmac_mod.compare_digest(calc, mac):
        raise ValueError("invalid MAC")
    return _unpad(_chacha(keys[0:32], keys[32:44], ciphertext))


# ------------------------------------------------------------- Nostr events

def event_id(event):
    ser = json.dumps([0, event["pubkey"].lower(), event["created_at"],
                        event["kind"], event["tags"], event["content"]],
                       separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(ser.encode()).hexdigest()


def finalize_event(sk_bytes, kind, content, tags, created_at=None):
    event = {
        "pubkey": pubkey_hex(sk_bytes),
        "created_at": int(time.time()) if created_at is None else int(created_at),
        "kind": kind,
        "tags": tags,
        "content": content,
    }
    event["id"] = event_id(event)
    event["sig"] = schnorr_sign(sk_bytes, bytes.fromhex(event["id"]))
    return event


def verify_event(event, expected_kind=None):
    try:
        if expected_kind is not None and event["kind"] != expected_kind:
            return False
        if event_id(event) != str(event["id"]).lower():
            return False
        return schnorr_verify(event["pubkey"], bytes.fromhex(event["id"]), event["sig"])
    except Exception:
        return False


# --- live-relay hardening (2026-12-13) -----------------------------------
# Relays retain and replay kind-1059 history on subscribe; a replayed
# offer must never seize the endpoint. Signals older than this window
# (wrapper created_at) are stale and dropped, seen event ids and
# answered-offer fingerprints are deduped, and a call whose peer never
# connects (or disconnects and stays gone) is reaped so `busy` clears.
MAX_SIGNAL_AGE_S = 120       # fresh-offer window; matches REQ since
SIGNAL_FUTURE_SKEW_S = 60    # clock-skew allowance on created_at
CONNECT_TIMEOUT_S = 30       # offered pc never connected -> dead call
DISCONNECTED_GRACE_S = 15    # connected pc stays disconnected -> dead
SEEN_TTL_S = 600             # dedup memory horizon


def build_signal_event(sender_sk, recipient_pk_hex, payload_str, created_at=None):
    conv = conversation_key(sender_sk, recipient_pk_hex)
    return finalize_event(sender_sk, 1059, nip44_encrypt(payload_str, conv),
                          [["p", recipient_pk_hex.lower()]],
                          created_at=created_at)


def decrypt_signal_event(event, our_sk):
    """Mirror Agent-Mesh decryptSignalEvent: verify first, 1-layer and
    3-layer NIP-17 (kind-13 seal -> kind-14 rumor) both accepted."""
    if not verify_event(event, 1059):
        raise ValueError("invalid kind-1059 event signature/hash")
    outer = nip44_decrypt(event["content"],
                          conversation_key(our_sk, event["pubkey"]))
    inner = None
    try:
        inner = json.loads(outer)
    except ValueError:
        inner = None
    if isinstance(inner, dict) and inner.get("kind") == 13:
        if not verify_event(inner, 13):
            raise ValueError("invalid kind-13 seal")
        rumor_str = nip44_decrypt(inner["content"],
                                  conversation_key(our_sk, inner["pubkey"]))
        rumor = json.loads(rumor_str)
        if isinstance(rumor.get("pubkey"), str) and rumor["pubkey"] != inner["pubkey"]:
            raise ValueError("rumor pubkey mismatch")
        if isinstance(rumor.get("id"), str):
            expect = hashlib.sha256(json.dumps(
                [0, rumor["pubkey"], rumor["created_at"], rumor["kind"],
                 rumor["tags"], rumor["content"]],
                separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
            if expect != rumor["id"].lower():
                raise ValueError("rumor id hash mismatch")
        content = rumor["content"] if rumor.get("kind") == 14 else rumor_str
        return content, inner["pubkey"].lower()
    return outer, event["pubkey"].lower()


def build_auth_event(sk_bytes, relay_url, challenge):
    if not challenge or len(challenge) > 512:
        raise ValueError("invalid AUTH challenge")
    return finalize_event(sk_bytes, 22242, "",
                          [["relay", relay_url], ["challenge", challenge]])


# --------------------------------------------------------- MKD-20 discovery

DISCOVERY_KIND = 22242
DISCOVERY_TAG = "agent-mesh-nearby-v1"


def build_announcement(sk_bytes, name, relays, ts=None):
    ts = int(time.time()) if ts is None else int(ts)
    payload = {"v": 1, "pubkey": pubkey_hex(sk_bytes),
               "name": (name or "My Node").strip()[:64] or "My Node",
               "relays": [r for r in relays if r.startswith(("ws://", "wss://"))][:10],
               "ts": ts}
    return finalize_event(sk_bytes, DISCOVERY_KIND, json.dumps(payload),
                          [["d", DISCOVERY_TAG]], created_at=ts)


def validate_announcement(event, now_s=None, ttl_s=180):
    try:
        now_s = int(time.time()) if now_s is None else int(now_s)
        if event["kind"] != DISCOVERY_KIND or not verify_event(event, DISCOVERY_KIND):
            return None
        if not any(t[:2] == ["d", DISCOVERY_TAG] for t in event["tags"]):
            return None
        p = json.loads(event["content"])
        if p.get("v") != 1 or p["pubkey"].lower() != event["pubkey"].lower():
            return None
        if not isinstance(p.get("name"), str) or not (1 <= len(p["name"].strip()) <= 64):
            return None
        if not isinstance(p.get("relays"), list) or len(p["relays"]) > 10:
            return None
        if abs(int(p["ts"]) - int(event["created_at"])) > 300:
            return None
        if now_s - int(event["created_at"]) > ttl_s:
            return None
        return {"publicKey": event["pubkey"].lower(), "name": p["name"].strip(),
                "addresses": [],
                "relays": [r for r in p["relays"] if isinstance(r, str)
                           and r.startswith(("ws://", "wss://"))],
                "lastSeen": int(event["created_at"]) * 1000}
    except Exception:
        return None


def load_or_create_nostr_key(path, forbidden_seed=None):
    """Separate secp256k1 secret file (raw 32 bytes, mode 0600).
    Refuses to reuse the Ed25519 seed bytes (curve separation)."""
    if os.path.isfile(path):
        with open(path, "rb") as f:
            sk = f.read().strip()
        if len(sk) == 64:  # hex form tolerated
            try:
                sk = bytes.fromhex(sk.decode())
            except ValueError:
                pass
        if len(sk) != 32:
            raise ValueError(f"bad nostr key file {path}")
    else:
        sk = os.urandom(32)
        while forbidden_seed is not None and sk == forbidden_seed:
            sk = os.urandom(32)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, sk)
        finally:
            os.close(fd)
    if forbidden_seed is not None and sk == forbidden_seed:
        raise ValueError("nostr key must differ from the Ed25519 seed (curve separation)")
    _ = pubkey_hex(sk)  # validate range
    return sk


# ------------------------------------------------------------ call endpoint

def browser_candidate_to_aiortc(cand):
    """Agent-Mesh sends RTCIceCandidateInit {candidate, sdpMid,
    sdpMLineIndex}; aiortc wants an RTCIceCandidate object."""
    from aiortc.sdp import candidate_from_sdp
    text = cand.get("candidate", "")
    if not text:
        return None
    obj = candidate_from_sdp(text if text.startswith("a=") else "a=" + text)
    obj.sdpMid = cand.get("sdpMid")
    if cand.get("sdpMLineIndex") is not None:
        obj.sdpMLineIndex = int(cand["sdpMLineIndex"])
    return obj


class Layer2CallEndpoint:
    """Answers Agent-Mesh-shaped calls. Transport-agnostic: incoming
    kind-1059 events are fed to handle_event(); outgoing events go to
    the async send_event callback (the relay client in mesh_voice.py,
    or a loopback queue in tests).

    Hooks (all optional):
      out_track_factory(pc) -> track|None, called before negotiation
      audio_handler(track, out_track) -> coroutine, per audio track
      data_handler(channel), per incoming data channel
    """

    def __init__(self, bot, nostr_sk, send_event, out_track_factory=None,
                 audio_handler=None, data_handler=None):
        self.bot = bot
        self.sk = nostr_sk
        self.pubkey = pubkey_hex(nostr_sk)
        self._send_event = send_event
        self._out_track_factory = out_track_factory
        self._audio_handler = audio_handler
        self._data_handler = data_handler
        self.pc = None
        self.call_id = None
        self.peer_pk = None
        self._out_track = None
        self.data_channel = None    # live chat channel, if peer opened one
        self._pending_ice = []      # {call_id, peer, candidate}, pre-offer
        self._remote_set = False
        self._players = []
        self._seen_events = {}      # event id -> created_at (dedup)
        self._answered_offers = {}  # (call_id, peer, sdp hash) -> ts
        self._offer_fp = None       # sdp fingerprint of the live call
        self._call_started = None   # monotonic: offer accepted
        self._connected_at = None   # monotonic: pc reached connected
        self._disconnected_at = None
        self._reaper_task = None
        self.connect_timeout_s = CONNECT_TIMEOUT_S
        self.disconnected_grace_s = DISCONNECTED_GRACE_S

    async def _send_signal(self, peer_pk, payload):
        event = build_signal_event(self.sk, peer_pk, json.dumps(payload))
        await self._send_event(event)

    async def handle_event(self, event):
        now = time.time()
        try:
            created_at = int(event.get("created_at") or now)
        except (TypeError, ValueError):
            created_at = now
        ev_id = str(event.get("id") or "").lower()
        self._seen_events = {k: v for k, v in self._seen_events.items()
                             if now - v < SEEN_TTL_S}
        if ev_id and ev_id in self._seen_events:
            print(f"[{self.bot}] layer2 duplicate event ignored "
                  f"id={ev_id[:8]}", flush=True)
            return
        if ev_id:
            self._seen_events[ev_id] = created_at
        if now - created_at > MAX_SIGNAL_AGE_S:
            print(f"[{self.bot}] layer2 stale signal ignored "
                  f"age={now - created_at:.0f}s id={ev_id[:8]}", flush=True)
            return
        if created_at - now > SIGNAL_FUTURE_SKEW_S:
            print(f"[{self.bot}] layer2 future-dated signal ignored "
                  f"id={ev_id[:8]}", flush=True)
            return
        try:
            plaintext, sender_pk = decrypt_signal_event(event, self.sk)
            signal = json.loads(plaintext)
        except Exception as e:
            print(f"[{self.bot}] layer2: rejected event ({e})", flush=True)
            return
        if not signal.get("type") or not signal.get("call_id"):
            return
        await self.handle_signal(signal, sender_pk)

    def _clear(self, pc=None):
        if pc is not None and pc is not self.pc:
            return
        self.pc, self.call_id, self.peer_pk = None, None, None
        self._out_track, self._pending_ice, self._remote_set = None, [], False
        self.data_channel = None
        self._offer_fp = None
        self._call_started = self._connected_at = self._disconnected_at = None

    async def _close_pc(self):
        pc = self.pc
        self._clear()
        if pc is not None:
            try:
                await pc.close()
            except Exception:
                pass

    async def handle_signal(self, signal, sender_pk):
        kind = signal["type"]
        print(f"[{self.bot}] layer2 signal {kind} call={signal['call_id']} "
              f"from={sender_pk[:8]}", flush=True)
        if kind == "offer":
            await self._on_offer(signal, sender_pk)
        elif kind == "ice":
            await self._on_ice(signal, sender_pk)
        elif kind == "hangup":
            if self.pc is not None and signal["call_id"] == self.call_id \
                    and sender_pk == self.peer_pk:
                await self._close_pc()
        # "answer" addressed to us: we are always the callee here; log only.

    async def _add_ice(self, cand):
        if cand is None:
            return
        try:
            obj = browser_candidate_to_aiortc(cand)
            if obj is not None and self.pc is not None:
                await self.pc.addIceCandidate(obj)
        except Exception as e:
            print(f"[{self.bot}] layer2 addIceCandidate failed: {e}", flush=True)

    async def _on_ice(self, signal, sender_pk):
        cand = signal.get("candidate")
        if self.pc is not None and signal["call_id"] == self.call_id \
                and sender_pk == self.peer_pk:
            if self._remote_set:
                await self._add_ice(cand)
            else:
                self._pending_ice.append({"call_id": signal["call_id"],
                                          "peer": sender_pk,
                                          "candidate": cand})
        elif self.pc is None:
            # Trickle raced ahead of the offer: buffer scoped to its
            # call+peer (freshness already enforced in handle_event);
            # applied only if that call's offer arrives, else dropped.
            self._pending_ice.append({"call_id": signal["call_id"],
                                      "peer": sender_pk,
                                      "candidate": cand})
            if len(self._pending_ice) > 100:
                self._pending_ice.pop(0)
        # ICE for a different live call: ignore, never buffer across calls.

    async def _make_answer(self, pc):
        answer = await pc.createAnswer()
        await pc.setLocalDescription(answer)
        # aiortc cannot trickle, so gather first: the SDP answer then
        # carries our candidates (Agent-Mesh accepts a late answer).
        while pc.iceGatheringState != "complete":
            await asyncio.sleep(0.05)
        return pc.localDescription.sdp

    def _pc_is_stale(self):
        """A live pc whose peer is gone: closed/failed, never connected
        within the connect window (replayed offer, browser vanished),
        or disconnected past the grace period. This is what wedged
        busy state after one dead call in the live smoke."""
        if self.pc is None:
            return False
        if self.pc.connectionState in ("closed", "failed"):
            return True
        now = time.monotonic()
        if self._connected_at is None and self._call_started is not None \
                and now - self._call_started > self.connect_timeout_s:
            return True
        if self._disconnected_at is not None \
                and now - self._disconnected_at > self.disconnected_grace_s:
            return True
        return False

    def _ensure_reaper(self):
        if self._reaper_task is not None and not self._reaper_task.done():
            return
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return
        self._reaper_task = asyncio.ensure_future(self._reap_loop())

    async def _reap_loop(self):
        while True:
            await asyncio.sleep(1.0)
            if self.pc is not None and self._pc_is_stale():
                print(f"[{self.bot}] layer2 reaped stale call "
                      f"{self.call_id} state={self.pc.connectionState}; "
                      f"busy cleared", flush=True)
                await self._close_pc()

    async def _on_offer(self, signal, sender_pk):
        from aiortc import RTCPeerConnection, RTCSessionDescription
        sdp = signal.get("sdp") or ""
        if not sdp:
            return
        # Duplicate-offer dedup: identical (call, peer, sdp) already
        # answered -- via a second relay, a replay, or a caller retry
        # with a fresh wrapper. Recorded synchronously below *before*
        # any await, so concurrent duplicate deliveries answer once.
        fp = hashlib.sha256(sdp.encode()).hexdigest()
        key = (signal["call_id"], sender_pk, fp)
        now_s = time.time()
        self._answered_offers = {k: v for k, v in self._answered_offers.items()
                                 if now_s - v < SEEN_TTL_S}
        if key in self._answered_offers:
            print(f"[{self.bot}] layer2 duplicate offer ignored "
                  f"(already answered) call={signal['call_id']}", flush=True)
            return
        same_call = (self.pc is not None
                     and signal["call_id"] == self.call_id
                     and sender_pk == self.peer_pk)
        # A busy pc whose peer is gone must not wedge later offers:
        # reclaim it here even if the 1s reaper has not fired yet.
        if self.pc is not None and not same_call and self._pc_is_stale():
            print(f"[{self.bot}] layer2 clearing stale busy call "
                  f"{self.call_id} for new offer", flush=True)
            await self._close_pc()
            # _close_pc cleared live state; the recorded fingerprint
            # above belongs to the dead call, not this new offer.
            same_call = False
        # Renegotiation: same call + same peer on a live pc (video
        # escalation in Agent-Mesh) -> answer in place. A *different*
        # sdp fingerprint is a renegotiation, not a duplicate.
        if self.pc is not None and signal["call_id"] == self.call_id \
                and sender_pk == self.peer_pk:
            self._answered_offers[key] = now_s
            await self.pc.setRemoteDescription(
                RTCSessionDescription(sdp=sdp, type="offer"))
            answer_sdp = await self._make_answer(self.pc)
            await self._send_signal(sender_pk, {"type": "answer",
                                                "call_id": self.call_id,
                                                "sdp": answer_sdp})
            self._offer_fp = fp
            print(f"[{self.bot}] layer2 renegotiation answered", flush=True)
            return
        if self.pc is not None:
            print(f"[{self.bot}] layer2 busy, ignoring offer", flush=True)
            return

        self._answered_offers[key] = now_s
        self._ensure_reaper()
        pc = RTCPeerConnection()
        self.pc, self.call_id, self.peer_pk = pc, signal["call_id"], sender_pk
        self._remote_set = False
        self._out_track = None
        self._offer_fp = fp
        self._call_started = time.monotonic()
        self._connected_at = self._disconnected_at = None
        if self._out_track_factory is not None:
            track = self._out_track_factory(pc)
            if track is not None:
                pc.addTrack(track)
                self._out_track = track

        @pc.on("track")
        def on_track(track):
            print(f"[{self.bot}] layer2 incoming {track.kind} track", flush=True)
            if track.kind == "audio" and self._audio_handler is not None:
                asyncio.ensure_future(self._audio_handler(track, self._out_track))
            elif track.kind == "video":
                asyncio.ensure_future(self._drain(track))

        @pc.on("datachannel")
        def on_datachannel(channel):
            print(f"[{self.bot}] layer2 datachannel {channel.label}", flush=True)
            self.data_channel = channel
            if self._data_handler is not None:
                self._data_handler(channel)

        @pc.on("connectionstatechange")
        async def on_state():
            print(f"[{self.bot}] layer2 webrtc {pc.connectionState}", flush=True)
            if pc.connectionState == "connected" and pc is self.pc:
                self._connected_at = time.monotonic()
                self._disconnected_at = None
            elif pc.connectionState == "disconnected" and pc is self.pc:
                self._disconnected_at = time.monotonic()
            if pc.connectionState in ("closed", "failed"):
                self._clear(pc)

        await pc.setRemoteDescription(RTCSessionDescription(sdp=sdp, type="offer"))
        self._remote_set = True
        pending, self._pending_ice = self._pending_ice, []
        mine = [e for e in pending
                if isinstance(e, dict) and e.get("call_id") == self.call_id
                and e.get("peer") == self.peer_pk]
        if len(mine) != len(pending):
            print(f"[{self.bot}] layer2 dropped {len(pending) - len(mine)} "
                  f"buffered ICE for other calls", flush=True)
        for e in mine:
            await self._add_ice(e["candidate"])
        answer_sdp = await self._make_answer(pc)
        await self._send_signal(sender_pk, {"type": "answer",
                                            "call_id": self.call_id,
                                            "sdp": answer_sdp})
        print(f"[{self.bot}] layer2 call answered (auto-answer)", flush=True)

    def enqueue_outbound(self, frames):
        """Queue outbound audio frames (e.g. chat TTS replies) on the
        call's outgoing track. False when there is no live track."""
        if self._out_track is None:
            return False
        for f in frames:
            self._out_track.queue.put_nowait(f)
        return True

    def send_chat(self, text):
        """Send a text reply on the call's data channel, if open."""
        ch = self.data_channel
        if ch is not None and ch.readyState == "open":
            ch.send(text)
            return True
        return False

    async def _drain(self, track):
        """Consume (and discard) inbound video frames; mesh-voice has
        no camera/avatar track of its own on this door."""
        try:
            while True:
                await track.recv()
        except Exception:
            pass

    async def hangup(self):
        if self.pc is not None and self.peer_pk and self.call_id:
            await self._send_signal(self.peer_pk,
                                    {"type": "hangup", "call_id": self.call_id,
                                     "reason": "bye"})
        await self._close_pc()
