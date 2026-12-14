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

from card_genesis import MESHENGER_ABILITIES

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
# Agent-Mesh's 3-layer wrap randomises both the wrap and seal created_at up
# to 120 s into the past (nip17.ts), so a 120 s window would drop a slice of
# legitimate offers at the boundary; 180 s keeps the replay defence (relay
# history older than this is never requested) while accepting their jitter.
MAX_SIGNAL_AGE_S = 180       # fresh-offer window; drives the relay REQ since
SIGNAL_FUTURE_SKEW_S = 60    # clock-skew allowance on created_at
CONNECT_TIMEOUT_S = 30       # offered pc never connected -> dead call
DISCONNECTED_GRACE_S = 15    # connected pc stays disconnected -> dead
GATHER_TIMEOUT_S = 10        # answer SDP gathering; never wait forever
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



MAX_CONCURRENT_SESSIONS = 4   # distinct callers answered at once
RESUME_WINDOW_S = 60          # a dropped call may resume on a new offer


class CallSession:
    """One caller's Layer-2 call: peer binding, its pc and outbound track.

    A session deliberately outlives a single RTCPeerConnection. When the
    caller's transport dies (browser reload, network blip) inside the
    grace window, the caller's next offer reattaches a fresh pc to this
    same session object, so one call keeps one agent session and no
    second one is leaked. Queued audio of the dead pc is counted and
    discarded, never replayed to the resumed call.
    """

    def __init__(self, call_id, peer_pk):
        self.call_id = call_id
        self.peer_pk = peer_pk
        self.pc = None
        self.out_track = None
        self.data_channel = None
        self.offer_fp = None
        self.remote_set = False
        self.call_started = None
        self.connected_at = None
        self.disconnected_at = None
        self.ended_at = None
        self.ended_reason = None
        self.resumes = 0
        self.dropped_frames = 0

    @property
    def key(self):
        return (self.call_id, self.peer_pk)

    def __repr__(self):
        state = self.pc.connectionState if self.pc is not None else None
        return (f"<session {self.call_id[:8]}/{self.peer_pk[:8]} "
                f"pc={state} resumes={self.resumes}>")


class Layer2CallEndpoint:
    """Answers Agent-Mesh-shaped calls. Transport-agnostic: incoming
    kind-1059 events are fed to handle_event(); outgoing events go to
    the async send_event callback (the relay client in mesh_voice.py,
    or a loopback queue in tests).

    Several callers are handled at once, each as its own CallSession
    with its own pc, outbound track and data channel, so audio never
    crosses between calls and a busy line never blocks a new one.

    Hooks (all optional):
      out_track_factory(pc, session) -> track|None, before negotiation
      audio_handler(track, out_track) -> coroutine, per audio track
      data_handler(channel), per incoming data channel
      card_verifier(card, sender_pk) -> dict(ok=..., reason=...), the
        inbound Card Genesis gate: a refused card creates no media at all.

    `card` is this endpoint's own signed Card Genesis (card_genesis.py); it
    rides on every answer payload in the shared adapter's `card` field, so a
    caller can authenticate mesh-voice before audio starts. `caps` is the
    declared capability set for this door (same `caps` field).

    `binding` is the canonical helix.agent-identity-binding/1 record
    (card_genesis.build_binding_record): the (sid_id, card_id, acting_hash)
    triple with its own signature, since the genesis signature attests the
    genesis, not the triple. It rides beside the card on the answer as
    `binding`; a caller may present either carrier for its own identity.
    """

    def __init__(self, bot, nostr_sk, send_event, out_track_factory=None,
                 audio_handler=None, data_handler=None, card=None,
                 card_verifier=None, caps=None, binding=None):
        self.bot = bot
        self.sk = nostr_sk
        self.pubkey = pubkey_hex(nostr_sk)
        self._send_event = send_event
        self._out_track_factory = out_track_factory
        self._audio_handler = audio_handler
        self._data_handler = data_handler
        self.card = card
        self.binding = binding
        self._card_verifier = card_verifier
        self.caps = dict(caps or MESHENGER_ABILITIES)
        self._sessions = {}         # (call_id, peer) -> live CallSession
        self._ended = {}            # key -> resumable CallSession
        self._primary = None        # key of the most recent session
        self._pending_ice = []      # {call_id, peer, candidate}, pre-offer
        self._players = []
        self._seen_events = {}      # event id -> created_at (dedup)
        self._answered_offers = {}  # (call_id, peer, sdp hash) -> ts
        self._reaper_task = None
        self.connect_timeout_s = CONNECT_TIMEOUT_S
        self.disconnected_grace_s = DISCONNECTED_GRACE_S
        self.resume_window_s = RESUME_WINDOW_S

    # -- single-call compatibility views (first/most recent session) ------
    def _current(self):
        if self._primary is not None and self._primary in self._sessions:
            return self._sessions[self._primary]
        live = self.active_sessions()
        return (live[-1] if live else None)

    @property
    def pc(self):
        s = self._current()
        return s.pc if s is not None else None

    @property
    def call_id(self):
        s = self._current()
        return s.call_id if s is not None else None

    @property
    def peer_pk(self):
        s = self._current()
        return s.peer_pk if s is not None else None

    @property
    def data_channel(self):
        s = self._current()
        return s.data_channel if s is not None else None

    def active_sessions(self):
        """Sessions with a live pc, oldest first."""
        return [s for s in self._sessions.values() if s.pc is not None]

    def session_for_channel(self, channel):
        for s in self._sessions.values():
            if s.data_channel is channel:
                return s
        return None

    def _session_for(self, channel=None):
        if channel is not None:
            return self.session_for_channel(channel)
        live = self.active_sessions()
        return live[0] if len(live) == 1 else None

    # -- signalling -------------------------------------------------------
    async def _send_signal(self, peer_pk, payload, with_card=False):
        body = dict(payload)
        if with_card:
            if self.card is not None:
                body["card"] = self.card
            if self.binding is not None:
                body["binding"] = self.binding
            body["caps"] = self.caps
        event = build_signal_event(self.sk, peer_pk, json.dumps(body))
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

    async def handle_signal(self, signal, sender_pk):
        kind = signal["type"]
        print(f"[{self.bot}] layer2 signal {kind} call={signal['call_id']} "
              f"from={sender_pk[:8]}", flush=True)
        if kind == "offer":
            await self._on_offer(signal, sender_pk)
        elif kind == "ice":
            await self._on_ice(signal, sender_pk)
        elif kind == "hangup":
            key = (signal["call_id"], sender_pk)
            self._ended.pop(key, None)
            sess = self._sessions.get(key)
            if sess is not None:
                await self._end_session(sess, "hangup", resumable=False)
        elif kind == "chat":
            # The shared adapter allows chat as a signal-path fallback. This
            # endpoint answers chat on the SCTP data channel only; say so
            # instead of dropping the text silently.
            print(f"[{self.bot}] layer2 chat signal not supported on this "
                  f"endpoint (use the chat data channel) call="
                  f"{signal['call_id']}", flush=True)
        # "answer" addressed to us: we are always the callee here; log only.

    # -- session lifecycle ------------------------------------------------
    def _pc_is_stale(self, sess=None):
        """A live pc whose peer is gone: closed/failed, never connected
        within the connect window (replayed offer, browser vanished),
        or disconnected past the grace period. This is what wedged
        busy state after one dead call in the live smoke."""
        s = sess if sess is not None else self._current()
        if s is None or s.pc is None:
            return False
        if s.pc.connectionState in ("closed", "failed"):
            return True
        now = time.monotonic()
        if s.connected_at is None and s.call_started is not None \
                and now - s.call_started > self.connect_timeout_s:
            return True
        if s.disconnected_at is not None \
                and now - s.disconnected_at > self.disconnected_grace_s:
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
            for sess in list(self._sessions.values()):
                if self._pc_is_stale(sess):
                    print(f"[{self.bot}] layer2 reaped stale call "
                          f"{sess.call_id} state={sess.pc.connectionState}; "
                          f"session kept {self.resume_window_s}s for resume",
                          flush=True)
                    await self._end_session(sess, "stale", resumable=True)
            cutoff = time.monotonic() - self.resume_window_s
            for key, sess in list(self._ended.items()):
                if sess.ended_at is not None and sess.ended_at < cutoff:
                    print(f"[{self.bot}] layer2 resume window closed "
                          f"call={sess.call_id}", flush=True)
                    del self._ended[key]

    async def _end_session(self, sess, reason, resumable=True):
        """Detach the pc and drop its queued audio. The session object
        is kept (resumable) or forgotten (hangup/endpoint close)."""
        pc = sess.pc
        if pc is None:
            return
        sess.pc = None
        sess.remote_set = False
        sess.disconnected_at = None
        sess.ended_at = time.monotonic()
        sess.ended_reason = reason
        track = sess.out_track
        sess.out_track = None
        if track is not None:
            while True:
                try:
                    track.queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
                sess.dropped_frames += 1
            if sess.dropped_frames:
                print(f"[{self.bot}] layer2 dropped {sess.dropped_frames} "
                      f"queued frame(s) of call {sess.call_id}: never "
                      f"replayed after a drop", flush=True)
        sess.data_channel = None
        self._sessions.pop(sess.key, None)
        if resumable:
            self._ended[sess.key] = sess
        if self._primary == sess.key:
            self._primary = None
        try:
            await pc.close()
        except Exception:
            pass

    async def _close_pc(self, pc=None):
        """Close one pc (or every session when pc is None)."""
        if pc is None:
            for sess in list(self._sessions.values()):
                self._ended.pop(sess.key, None)
                await self._end_session(sess, "closed by endpoint",
                                        resumable=False)
            self._ended.clear()
            return
        for sess in list(self._sessions.values()):
            if sess.pc is pc:
                self._ended.pop(sess.key, None)
                await self._end_session(sess, "closed by endpoint",
                                        resumable=False)
                return

    # -- media plumbing ---------------------------------------------------
    async def _add_ice(self, sess, cand):
        if cand is None or sess.pc is None:
            return
        try:
            obj = browser_candidate_to_aiortc(cand)
            if obj is not None:
                await sess.pc.addIceCandidate(obj)
        except Exception as e:
            print(f"[{self.bot}] layer2 addIceCandidate failed: {e}", flush=True)

    async def _on_ice(self, signal, sender_pk):
        cand = signal.get("candidate")
        key = (signal["call_id"], sender_pk)
        sess = self._sessions.get(key)
        if sess is not None and sess.pc is not None:
            if sess.remote_set:
                await self._add_ice(sess, cand)
            else:
                self._pending_ice.append({"call_id": signal["call_id"],
                                          "peer": sender_pk,
                                          "candidate": cand})
            return
        # Trickle raced ahead of the offer: buffer scoped to its
        # call+peer (freshness already enforced in handle_event);
        # applied only if that call's offer arrives, else dropped.
        self._pending_ice.append({"call_id": signal["call_id"],
                                  "peer": sender_pk,
                                  "candidate": cand})
        if len(self._pending_ice) > 200:
            self._pending_ice.pop(0)

    async def _make_answer(self, pc):
        answer = await pc.createAnswer()
        await pc.setLocalDescription(answer)
        # aiortc cannot trickle, so gather first: the SDP answer then
        # carries our candidates (Agent-Mesh accepts a late answer).
        # Bounded: a malformed or unpinnable remote SDP can leave gathering
        # running forever, and answering must not hang the whole offer path.
        deadline = time.monotonic() + GATHER_TIMEOUT_S
        while pc.iceGatheringState != "complete" and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
        if pc.iceGatheringState != "complete":
            print(f"[{self.bot}] layer2 ICE gathering still "
                  f"{pc.iceGatheringState} after {GATHER_TIMEOUT_S}s; "
                  f"answering with the candidates we have", flush=True)
        return pc.localDescription.sdp

    def _attach_pc(self, sess):
        """Build the caller's pc for this session and wire its events."""
        import inspect

        from aiortc import RTCPeerConnection
        pc = RTCPeerConnection()
        sess.pc = pc
        sess.offer_fp = None
        sess.remote_set = False
        sess.data_channel = None
        sess.call_started = time.monotonic()
        sess.connected_at = sess.disconnected_at = None
        sess.ended_at = sess.ended_reason = None
        if self._out_track_factory is not None:
            f = self._out_track_factory
            try:
                nargs = len(inspect.signature(f).parameters)
            except (TypeError, ValueError):
                nargs = 2
            track = f(pc, sess) if nargs >= 2 else f(pc)
            if track is not None:
                pc.addTrack(track)
                sess.out_track = track

        @pc.on("track")
        def on_track(track):
            print(f"[{self.bot}] layer2 incoming {track.kind} track "
                  f"call={sess.call_id}", flush=True)
            if track.kind == "audio" and self._audio_handler is not None:
                asyncio.ensure_future(self._audio_handler(track, sess.out_track))
            elif track.kind == "video":
                asyncio.ensure_future(self._drain(track))

        @pc.on("datachannel")
        def on_datachannel(channel):
            print(f"[{self.bot}] layer2 datachannel {channel.label} "
                  f"call={sess.call_id}", flush=True)
            sess.data_channel = channel
            if self._data_handler is not None:
                self._data_handler(channel)

        @pc.on("connectionstatechange")
        async def on_state():
            print(f"[{self.bot}] layer2 webrtc {pc.connectionState} "
                  f"call={sess.call_id}", flush=True)
            if sess.pc is not pc:
                return
            if pc.connectionState == "connected":
                sess.connected_at = time.monotonic()
                sess.disconnected_at = None
            elif pc.connectionState == "disconnected":
                sess.disconnected_at = time.monotonic()
            elif pc.connectionState in ("closed", "failed"):
                await self._end_session(sess, pc.connectionState, resumable=True)
        return pc

    async def _apply_pending_ice(self, sess):
        pending, self._pending_ice = self._pending_ice, []
        mine, others = [], []
        for e in pending:
            if isinstance(e, dict) and e.get("call_id") == sess.call_id \
                    and e.get("peer") == sess.peer_pk:
                mine.append(e)
            else:
                others.append(e)
        self._pending_ice = others  # other callers' ICE stays theirs
        for e in mine:
            await self._add_ice(sess, e["candidate"])

    def _check_card(self, signal, sender_pk):
        """Card Genesis gate. Runs before a session or any media object
        exists; a refusal here is the whole answer -- no pc, no answer,
        no audio."""
        if self._card_verifier is None:
            return True
        verdict = self._card_verifier(signal.get("card"), sender_pk)
        if not verdict.get("ok"):
            print(f"[{self.bot}] layer2 card refused "
                  f"({verdict.get('reason')}) from={sender_pk[:8]}; "
                  f"no media created", flush=True)
            return False
        print(f"[{self.bot}] layer2 card accepted fp="
              f"{str(verdict.get('fingerprint'))[:16]} from={sender_pk[:8]}",
              flush=True)
        return True

    async def _on_offer(self, signal, sender_pk):
        from aiortc import RTCSessionDescription
        sdp = signal.get("sdp") or ""
        if not sdp:
            return
        if not self._check_card(signal, sender_pk):
            return
        call_id = signal["call_id"]
        key = (call_id, sender_pk)
        fp = hashlib.sha256(sdp.encode()).hexdigest()
        ofp = (call_id, sender_pk, fp)
        now_s = time.time()
        self._answered_offers = {k: v for k, v in self._answered_offers.items()
                                 if now_s - v < SEEN_TTL_S}
        sess = self._sessions.get(key)
        live_here = sess is not None and sess.pc is not None
        if ofp in self._answered_offers:
            # This exact (call, peer, sdp) was answered before: a second
            # relay, a replay from relay history, or a replayed offer
            # from a dead call. Never answer it again and never let it
            # seize the endpoint; a real reconnect or renegotiation
            # carries fresh ICE credentials, so its SDP differs.
            print(f"[{self.bot}] layer2 duplicate/replayed offer ignored "
                  f"(already answered, live={live_here}) call={call_id}",
                  flush=True)
            return
        self._answered_offers[ofp] = now_s

        # Renegotiation: same call + same peer on a live pc (video
        # escalation in Agent-Mesh) -> answer in place.
        if live_here:
            sess.offer_fp = fp
            await sess.pc.setRemoteDescription(
                RTCSessionDescription(sdp=sdp, type="offer"))
            sess.remote_set = True
            answer_sdp = await self._make_answer(sess.pc)
            await self._send_signal(sender_pk, {"type": "answer",
                                                "call_id": call_id,
                                                "sdp": answer_sdp},
                                    with_card=True)
            print(f"[{self.bot}] layer2 renegotiation answered", flush=True)
            return

        # Resume: the same caller came back inside the window. One
        # session object, one agent session, fresh pc and empty queue.
        resumed = False
        if sess is None:
            ended = self._ended.get(key)
            if ended is not None and ended.ended_at is not None \
                    and time.monotonic() - ended.ended_at <= self.resume_window_s:
                sess = ended
                self._ended.pop(key, None)
                sess.resumes += 1
                resumed = True
                print(f"[{self.bot}] layer2 resume call={call_id} "
                      f"same session (resume #{sess.resumes}), "
                      f"{sess.dropped_frames} stale frame(s) already dropped",
                      flush=True)

        if len(self.active_sessions()) >= MAX_CONCURRENT_SESSIONS:
            print(f"[{self.bot}] layer2 at {MAX_CONCURRENT_SESSIONS} live "
                  f"calls, ignoring offer call={call_id}", flush=True)
            return

        if sess is None:
            sess = CallSession(call_id, sender_pk)
        self._sessions[key] = sess
        self._primary = key
        pc = self._attach_pc(sess)
        self._ensure_reaper()

        await pc.setRemoteDescription(RTCSessionDescription(sdp=sdp, type="offer"))
        sess.remote_set = True
        sess.offer_fp = fp
        await self._apply_pending_ice(sess)
        answer_sdp = await self._make_answer(pc)
        await self._send_signal(sender_pk, {"type": "answer",
                                            "call_id": call_id,
                                            "sdp": answer_sdp},
                                with_card=True)
        print(f"[{self.bot}] layer2 call answered (auto-answer) "
              f"call={call_id} sessions={len(self.active_sessions())}"
              f"{' resumed' if resumed else ''}", flush=True)

    # -- outbound ---------------------------------------------------------
    def enqueue_outbound(self, frames, channel=None):
        """Queue outbound audio (e.g. chat TTS replies) on one call's
        outgoing track. Bound to `channel` so two callers can never hear
        each other's reply; with a single live call, channel may be
        omitted. False when there is no live track."""
        sess = self._session_for(channel)
        if sess is None or sess.out_track is None:
            return False
        for f in frames:
            sess.out_track.queue.put_nowait(f)
        return True

    def send_chat(self, text, channel=None):
        """Send a text reply on one call's data channel, if open."""
        ch = channel if channel is not None else (
            self._session_for(None).data_channel
            if self._session_for(None) is not None else None)
        if ch is not None and ch.readyState == "open":
            ch.send(text)
            return True
        return False

    def close_channel(self, channel):
        """Caller hung up on `channel`: end that session only."""
        sess = self.session_for_channel(channel)
        if sess is None:
            return False
        self._ended.pop(sess.key, None)
        asyncio.ensure_future(self._end_session(sess, "hangup",
                                                resumable=False))
        return True

    async def _drain(self, track):
        """Consume (and discard) inbound video frames; mesh-voice has
        no camera/avatar track of its own on this door."""
        try:
            while True:
                await track.recv()
        except Exception:
            pass

    async def hangup(self):
        for sess in self.active_sessions():
            try:
                await self._send_signal(sess.peer_pk,
                                        {"type": "hangup",
                                         "call_id": sess.call_id,
                                         "reason": "bye"})
            except Exception:
                pass
        await self._close_pc()
