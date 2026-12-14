#!/usr/bin/env python3
"""Card Genesis tests for the Meshenger door (WAVE 1, section 7B item 1).

The shared mesh adapter (Agent-Mesh, docs/mesh-adapter.md) authenticates a
peer at handshake with a signed card. This suite proves:

  * byte parity with Agent-Mesh's primitives (canonical JSON, fingerprint,
    Ed25519 signature, binding proof) -- the same numbers their verifier
    computes;
  * one acceptance: a valid caller card is answered and mesh-voice's own
    card on the answer authenticates its secp256k1 key and carries the
    SID/CARD binding;
  * three refusals that happen BEFORE any media object exists: missing
    card, tampered body, mismatched SID/CARD binding. In each case the
    endpoint holds no pc, sends no answer and has no session.

Run: ./venv/bin/python test_card_genesis.py
"""
import asyncio
import copy
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aiortc import RTCPeerConnection
from aiortc.contrib.media import MediaPlayer

import card_genesis as cg
from card_genesis import (build_card, canonical_json, digest_of, encode_qr_payload,
                          decode_qr_payload, verify_card)
from nostr_layer2 import (Layer2CallEndpoint, build_signal_event,
                          decrypt_signal_event, pubkey_hex)

CHECKS = []


def check(name, ok):
    CHECKS.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'}  {name}", flush=True)


BOT_SEED = bytes(range(32))
BOT_NOSTR = os.urandom(32)
CALLER_NOSTR = os.urandom(32)
SID_ID = "sid_mesh-voice-bot"
CARD_ID = "dna_meshvoice0001"
ACTING = "a1" * 32


def bot_card():
    return build_card(BOT_SEED, pubkey_hex(BOT_NOSTR),
                      relays=["wss://relay.primal.net"],
                      expiry=int(time.time()) + 86400,
                      sid_id=SID_ID, card_id=CARD_ID, acting_hash=ACTING)


def caller_card(**kw):
    kw.setdefault("sid_id", "sid_caller-agent")
    kw.setdefault("acting_hash", "b2" * 32)
    return build_card(os.urandom(32), pubkey_hex(CALLER_NOSTR),
                      relays=["wss://relay.primal.net"],
                      expiry=int(time.time()) + 3600, **kw)


def test_wire_shape():
    card = bot_card()
    body = {k: v for k, v in card.items() if k not in ("fingerprint", "signature")}
    check("card fingerprint = sha256(canonical body, sorted+compact)",
          card["fingerprint"] == digest_of(body))
    # Known vector: Agent-Mesh's verifier returned exactly this fingerprint
    # for the card built from seed bytes(range(32)) + nostr 0x0e*32 with
    # these fields (see test output / PORT-AUDIT.md §Card Genesis).
    fixed = build_card(bytes(range(32)), "0e" * 32,
                       relays=["wss://relay.primal.net", "wss://nos.lol"],
                       expiry=1786000000, issued_at=1785900000,
                       sid_id=SID_ID, card_id=CARD_ID, acting_hash="1f" * 32)
    # Vector: Agent-Mesh's own verifyCardGenesis() on this exact body returns
    # ok:true, peerPk 0e..0e and this fingerprint (cross-check run recorded in
    # PORT-AUDIT.md, Card Genesis).
    check("fingerprint matches the Agent-Mesh cross-check vector",
          fixed["fingerprint"] ==
          "c0620e353493593bba7150d3431aa41d97383fc3b8dc04fc4cd719b55d69bf77")
    check("fixed vector verifies here too",
          verify_card(fixed, sender_pk="0e" * 32, now=1785950000,
                      require_identity=True)["ok"])
    check("Ed25519 issuer identity is the Meshenger device key",
          card["identity"] == BOT_SEED and card["curve"] == "ed25519"
          or card["identity"] == __import__("nacl.signing").signing.SigningKey(
              BOT_SEED).verify_key.encode().hex())
    check("nostr binding is secp256k1 and never derived from the Ed25519 seed",
          card["bindings"][0]["curve"] == "secp256k1"
          and card["bindings"][0]["public_key"] == pubkey_hex(BOT_NOSTR)
          and card["bindings"][0]["public_key"] != card["identity"])
    check("SID + CARD reference is signed inside the binding",
          card["bindings"][0]["sid_id"] == SID_ID
          and card["bindings"][0]["acting_hash"] == ACTING
          and card["bindings"][0]["card_id"] == CARD_ID)
    check("card QR round-trips and verifies offline",
          decode_qr_payload(encode_qr_payload(card), require_identity=True,
                            sender_pk=pubkey_hex(BOT_NOSTR))["fingerprint"]
          == card["fingerprint"])
    # Refusal matrix at the primitive level.
    check("unsigned card refused", verify_card({"v": 1})["ok"] is False)
    tampered = copy.deepcopy(card)
    tampered["abilities"]["audio"] = False
    check("tampered body refused (fingerprint)",
          verify_card(tampered)["reason"] == "card fingerprint does not match its body")
    check("wrong sender refused",
          verify_card(card, sender_pk=pubkey_hex(CALLER_NOSTR))["ok"] is False)
    check("expired card refused",
          verify_card(card, now=int(time.time()) + 86401)["ok"] is False)
    check("wrong door refused",
          verify_card(card, protocol="agent-mesh-native")["ok"] is False)
    check("absent SID/CARD reference fails closed when identity is required",
          verify_card(caller_card().__class__ and build_card(
              os.urandom(32), pubkey_hex(CALLER_NOSTR),
              expiry=int(time.time()) + 600),
              require_identity=True)["reason"].startswith("binding lacks a SID id"))
    check("mismatched acting_hash refused (self card, stale CARD)",
          verify_card(card, expected_acting_hash="c3" * 32,
                      self_public_keys={card["identity"],
                                        card["bindings"][0]["public_key"]})["ok"]
          is False)


def test_published_card_preference():
    """A caller may pin the QR's card fingerprint, so the service must serve
    the published card, not a freshly minted one with a new issued_at."""
    import tempfile

    from mesh_voice import resolve_card
    from card_genesis import verify_card as vc

    pub = pubkey_hex(BOT_NOSTR)
    ident = {"sid_id": SID_ID, "card_id": CARD_ID, "acting_hash": ACTING}
    with tempfile.TemporaryDirectory() as td:
        card = build_card(BOT_SEED, pub, relays=[], expiry=int(time.time()) + 3600,
                          sid_id=SID_ID, card_id=CARD_ID, acting_hash=ACTING)
        path = os.path.join(td, "qcard-card.json")
        with open(path, "w") as f:
            json.dump(card, f)
        loaded = resolve_card("qcard", BOT_SEED, pub, [], ident, qr_dir=td)
        check("published card is served as-is (pinned QR fingerprint holds)",
              loaded["fingerprint"] == card["fingerprint"])

        stale = copy.deepcopy(card)
        stale["bindings"][0]["acting_hash"] = "ff" * 32   # fingerprint now stale
        with open(path, "w") as f:
            json.dump(stale, f)
        minted = resolve_card("qcard", BOT_SEED, pub, [], ident, qr_dir=td)
        verdict = vc(minted, sender_pk=pub, protocol="meshenger-compat",
                     require_identity=True, expected_sid_id=SID_ID,
                     expected_acting_hash=ACTING)
        check("unverified published card is ignored and a valid one minted",
              minted["fingerprint"] != card["fingerprint"] and verdict["ok"])


# ---------------------------------------------------------------- endpoint gate

class Harness:
    """One endpoint plus a fake Agent-Mesh caller that only sends offers."""

    def __init__(self, require_card=True):
        self.caller_sk = CALLER_NOSTR
        self.bot_sk = BOT_NOSTR
        self.bot_pub = pubkey_hex(BOT_NOSTR)
        self.sent = []
        self.pcs = []
        self.endpoint = None
        self.require_card = require_card

    def make(self, card):
        async def send_event(event):
            self.sent.append(event)

        self_pub = __import__("nacl.signing").signing.SigningKey(
            BOT_SEED).verify_key.encode().hex()

        def verifier(card_obj, sender_pk):
            return verify_card(
                card_obj, sender_pk=sender_pk,
                protocol="meshenger-compat", require_identity=True,
                expected_sid_id=SID_ID, expected_acting_hash=ACTING,
                self_public_keys={self_pub, self.bot_pub})

        self.endpoint = Layer2CallEndpoint(
            "card-bot", self.bot_sk, send_event,
            card=card, card_verifier=verifier if self.require_card else None)
        return self.endpoint

    async def offer(self, call_id, card_field="__valid__", card_obj=None):
        pc = RTCPeerConnection()
        self.pcs.append(pc)
        player = MediaPlayer(os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "greeting.mp3"))
        pc.addTrack(player.audio)
        await pc.setLocalDescription(await pc.createOffer())
        payload = {"type": "offer", "call_id": call_id,
                   "sdp": pc.localDescription.sdp}
        if card_field == "__valid__":
            payload["card"] = card_obj if card_obj is not None else caller_card()
        elif card_field is not None:
            payload["card"] = card_field
        await self.endpoint.handle_event(build_signal_event(
            self.caller_sk, self.bot_pub, json.dumps(payload)))
        return pc

    def answers(self):
        out = []
        for ev in self.sent:
            try:
                text, _ = decrypt_signal_event(ev, self.caller_sk)
            except Exception:
                continue
            sig = json.loads(text)
            if sig.get("type") == "answer":
                out.append(sig)
        return out

    async def close(self):
        if self.endpoint is not None:
            await self.endpoint._close_pc()
        for pc in self.pcs:
            try:
                await pc.close()
            except Exception:
                pass


async def wait_for(cond, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cond():
            return True
        await asyncio.sleep(0.05)
    return cond()


async def test_endpoint_accept():
    h = Harness()
    ep = h.make(bot_card())
    good = caller_card()
    await h.offer("cardok00000000000001", card_obj=good)
    check("accept: valid caller card is answered",
          await wait_for(lambda: len(h.answers()) == 1))
    check("accept: media created (one session with a pc)",
          len(ep.active_sessions()) == 1)
    answer = h.answers()[0]
    check("accept: mesh-voice's answer carries its Card Genesis",
          isinstance(answer.get("card"), dict)
          and answer["card"]["fingerprint"] == ep.card["fingerprint"])
    verdict = verify_card(answer["card"], sender_pk=h.bot_pub,
                          protocol="meshenger-compat", require_identity=True,
                          expected_sid_id=SID_ID, expected_acting_hash=ACTING)
    check("accept: a caller can authenticate mesh-voice from that card",
          verdict["ok"] and verdict["sid_id"] == SID_ID)
    check("accept: capabilities are declared with the card",
          answer.get("caps") == cg.MESHENGER_ABILITIES)
    await h.close()


async def test_refusals_create_no_media():
    # 1) Missing card.
    h = Harness()
    ep = h.make(bot_card())
    await h.offer("nocall00000000000001", card_field=None)
    check("refusal 1 (missing card): no session, no pc, no answer",
          ep.pc is None and not ep.active_sessions()
          and len(h.answers()) == 0)
    await h.close()

    # 2) Tampered body.
    h = Harness()
    ep = h.make(bot_card())
    bad = caller_card()
    bad["abilities"] = dict(bad["abilities"], audio=False)  # body changed, fp stale
    await h.offer("tamper00000000000001", card_obj=bad)
    check("refusal 2 (tampered body): no session, no pc, no answer",
          ep.pc is None and not ep.active_sessions()
          and len(h.answers()) == 0)
    await h.close()

    # 3) Mismatched SID/CARD binding: a card that claims THIS endpoint's
    #    Ed25519 identity but another character's SID/CARD (stale operator
    #    card) is refused. A different caller keeps its own SID by design.
    h = Harness()
    ep = h.make(bot_card())
    stale_self = build_card(BOT_SEED, pubkey_hex(BOT_NOSTR),
                            relays=["wss://relay.primal.net"],
                            expiry=int(time.time()) + 3600,
                            sid_id="sid_other-agent", acting_hash="d4" * 32)
    await h.offer("mismatch000000000001", card_obj=stale_self)
    check("refusal 3 (mismatched SID/CARD binding): no media",
          ep.pc is None and not ep.active_sessions()
          and len(h.answers()) == 0)
    await h.close()

    # And the gate is off by default: existing callers (no card) still work.
    h = Harness(require_card=False)
    ep = h.make(None)
    await h.offer("legacycall0000000001", card_field=None)
    check("gate off by default: cardless caller still answered (no regression)",
          await wait_for(lambda: len(h.answers()) == 1))
    await h.close()


async def main():
    test_wire_shape()
    test_published_card_preference()
    try:
        await asyncio.wait_for(test_endpoint_accept(), timeout=90)
        await asyncio.wait_for(test_refusals_create_no_media(), timeout=120)
    except Exception as e:
        check(f"card endpoint tests completed ({e!r})", False)
    failed = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed")
    if failed:
        print("FAILED:", failed)
        sys.exit(1)
    print("test_card_genesis PASS")


if __name__ == "__main__":
    asyncio.run(main())
