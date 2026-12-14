#!/usr/bin/env python3
"""Inbound 3-layer NIP-17 gift wrap (WAVE 2, item 3).

Agent-Mesh's meshenger-compat door sends 3-layer NIP-17 outbound
(kind 1059 signed by a throwaway key -> kind 13 seal signed by the real
sender -> kind 14 rumor carrying the payload) while this endpoint stays
1-layer outbound. This suite proves the inbound unwrap:

  * a fixture built by Agent-Mesh's own buildNip17SignalEvent() (read-only
    import, fixtures/nip17-wrapped-offer.json) decrypts here to the exact
    offer payload, with the sender attributed to the caller, not to the
    throwaway wrap key;
  * the same bytes feed a real Layer2CallEndpoint and get an answer, and our
    outbound answer is still 1-layer (the contract we did not change);
  * tampered layers are refused: bad outer signature, damaged seal, a rumor
    whose pubkey does not match the seal, and a stale wrap;
  * the freshness window is wide enough for their jitter (a 170 s old wrap is
    accepted, a 600 s old one is dropped as stale).

Run: ./venv/bin/python test_nip17_wrap.py
"""
import asyncio
import copy
import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aiortc import RTCPeerConnection
from aiortc.contrib.media import MediaPlayer

from nostr_layer2 import (
    Layer2CallEndpoint,
    build_signal_event,
    conversation_key,
    decrypt_signal_event,
    finalize_event,
    nip44_decrypt,
    nip44_encrypt,
    pubkey_hex,
    verify_event,
)

CHECKS = []


def check(name, ok):
    CHECKS.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'}  {name}", flush=True)


HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "fixtures", "nip17-wrapped-offer.json")
# Test-only keys; the fixture was built with exactly these.
CALLER_SK = hashlib.sha256(b"mesh-voice nip17 fixture caller").digest()
BOT_SK = hashlib.sha256(b"mesh-voice nip17 fixture bot").digest()
CALLER_PUB = pubkey_hex(CALLER_SK)
BOT_PUB = pubkey_hex(BOT_SK)


def load_fixture():
    with open(FIXTURE) as f:
        return json.load(f)["event"]


def build_wrapped(sender_sk, recipient_pk, payload, *, created_at=None,
                  seal_created_at=None, rumor_pubkey=None, age_s=0):
    """Mirror of Agent-Mesh's buildNip17SignalEvent (nip17.ts).

    Two independent layers of NIP-44 encryption and an unsigned rumor, with
    a throwaway key on the outer wrap. Used only to build fresh events for
    the live endpoint test: the cross-implementation proof is the checked-in
    fixture, which came from their code.
    """
    now = int(time.time()) - age_s
    rumor = {
        "kind": 14,
        "pubkey": rumor_pubkey or pubkey_hex(sender_sk),
        "created_at": now,
        "tags": [["p", recipient_pk]],
        "content": json.dumps(payload),
        "id": "",
    }
    rumor["id"] = hashlib.sha256(json.dumps(
        [0, rumor["pubkey"], rumor["created_at"], rumor["kind"],
         rumor["tags"], rumor["content"]],
        separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
    seal = finalize_event(
        sender_sk, 13,
        nip44_encrypt(json.dumps(rumor),
                      conversation_key(sender_sk, recipient_pk)),
        [], created_at=(now - 5 if seal_created_at is None else seal_created_at))
    eph = os.urandom(32)
    return finalize_event(
        eph, 1059,
        nip44_encrypt(json.dumps(seal), conversation_key(eph, recipient_pk)),
        [["p", recipient_pk]],
        created_at=(now if created_at is None else created_at))


def test_fixture_from_agent_mesh():
    ev = load_fixture()
    check("fixture outer event is a valid kind 1059", verify_event(ev, 1059))
    # Layer 2 is the seal, not the payload: this really is a 3-layer wrap.
    seal = json.loads(nip44_decrypt(ev["content"],
                                    conversation_key(BOT_SK, ev["pubkey"])))
    check("fixture layer 2 is a kind-13 seal (3 layers, not 1)",
          seal.get("kind") == 13 and "sdp" not in seal)
    text, sender = decrypt_signal_event(ev, BOT_SK)
    payload = json.loads(text)
    check("fixture unwraps to the offer payload",
          payload["type"] == "offer"
          and payload["call_id"] == "nip17fixture0000000001"
          and payload["sdp"].startswith("v=0"))
    check("sender is the caller from the seal, not the throwaway wrap key",
          sender == CALLER_PUB and sender != ev["pubkey"])

    # Refusals on the same bytes.
    bad = copy.deepcopy(ev)
    bad["sig"] = ("00" if not ev["sig"].startswith("00") else "ff") + ev["sig"][2:]
    try:
        decrypt_signal_event(bad, BOT_SK)
        check("tampered outer signature refused", False)
    except Exception:
        check("tampered outer signature refused", True)

    bad = copy.deepcopy(ev)
    content = bad["content"]
    bad["content"] = content[:-4] + ("AAAA" if not content.endswith("AAAA") else "BBBB")
    try:
        decrypt_signal_event(bad, BOT_SK)
        check("damaged wrap content refused", False)
    except Exception:
        check("damaged wrap content refused", True)


def test_refusals_on_fresh_wraps():
    payload = {"type": "offer", "call_id": "nip17refusals000001", "sdp": "v=0\r\n"}
    # Rumor claims another pubkey than the seal that carries it.
    forged = build_wrapped(CALLER_SK, BOT_PUB, payload,
                           rumor_pubkey=os.urandom(32).hex())
    try:
        decrypt_signal_event(forged, BOT_SK)
        check("rumor pubkey different from seal refused", False)
    except ValueError as e:
        check("rumor pubkey different from seal refused",
              "rumor pubkey mismatch" in str(e))

    # A seal that is signed by someone other than the claimed sender: rebuild
    # with a different key but keep the outer wrap valid for us.
    other_sk = os.urandom(32)
    mix = build_wrapped(other_sk, BOT_PUB, payload)
    try:
        text, sender = decrypt_signal_event(mix, BOT_SK)
        check("seal signed by another key still attributes to the seal signer",
              sender == pubkey_hex(other_sk) and sender != CALLER_PUB)
    except Exception:
        check("seal signed by another key still attributes to the seal signer", False)


async def test_endpoint_answers_wrapped_offer():
    bot_sk, caller_sk = BOT_SK, CALLER_SK
    bot_pub = BOT_PUB
    sent = []

    async def send_event(event):
        sent.append(event)

    endpoint = Layer2CallEndpoint("nip17-bot", bot_sk, send_event)

    pc = RTCPeerConnection()
    player = MediaPlayer(os.path.join(HERE, "greeting.mp3"))
    pc.addTrack(player.audio)
    pc.createDataChannel("chat")
    await pc.setLocalDescription(await pc.createOffer())
    while pc.iceGatheringState != "complete":
        await asyncio.sleep(0.02)
    payload = {"type": "offer", "call_id": "nip17wrapped00000001",
               "sdp": pc.localDescription.sdp}

    wrapped = build_wrapped(caller_sk, bot_pub, payload)
    await endpoint.handle_event(wrapped)
    for _ in range(100):
        if sent:
            break
        await asyncio.sleep(0.05)
    check("endpoint answers a 3-layer wrapped offer",
          len(sent) == 1 and endpoint.pc is not None)
    answer = sent[0]
    check("answer is still 1-layer outbound (unchanged contract)",
          answer["kind"] == 1059
          and json.loads(nip44_decrypt(
              answer["content"],
              conversation_key(caller_sk, answer["pubkey"]))).get("type") == "answer")
    text, sender = decrypt_signal_event(answer, caller_sk)
    sig = json.loads(text)
    check("caller can read the answer and the call id matches",
          sender == bot_pub and sig["call_id"] == payload["call_id"]
          and sig.get("caps", {}).get("audio") is True)

    await endpoint.handle_event(build_signal_event(
        caller_sk, bot_pub, json.dumps(
            {"type": "hangup", "call_id": payload["call_id"], "reason": "bye"})))
    await endpoint._close_pc()
    try:
        await pc.close()
    except Exception:
        pass


async def test_freshness_window():
    sent = []

    async def send_event(event):
        sent.append(event)

    endpoint = Layer2CallEndpoint("nip17-fresh", BOT_SK, send_event)
    # A real SDP: a malformed one legitimately cannot be answered.
    pc = RTCPeerConnection()
    pc.addTrack(MediaPlayer(os.path.join(HERE, "greeting.mp3")).audio)
    await pc.setLocalDescription(await pc.createOffer())
    while pc.iceGatheringState != "complete":
        await asyncio.sleep(0.02)
    sdp = pc.localDescription.sdp
    payload = {"type": "offer", "call_id": "nip17stale000000001", "sdp": sdp}

    # 170 s old: inside the widened window (their jitter is up to 120 s).
    await endpoint.handle_event(build_wrapped(CALLER_SK, BOT_PUB, payload,
                                              age_s=170))
    accepted = len(sent) == 1
    check("a 170 s old wrapped offer is still accepted (their 120 s jitter)",
          accepted)
    await endpoint._close_pc()

    # 600 s old: relay history, must not seize the endpoint.
    sent.clear()
    stale = dict(payload, call_id="nip17stale000000002")
    await endpoint.handle_event(build_wrapped(CALLER_SK, BOT_PUB, stale,
                                              age_s=600))
    check("a 600 s old wrapped offer is dropped as stale (no media)",
          not sent and endpoint.pc is None)
    await endpoint._close_pc()


async def main():
    test_fixture_from_agent_mesh()
    test_refusals_on_fresh_wraps()
    try:
        await asyncio.wait_for(test_endpoint_answers_wrapped_offer(), timeout=90)
        await asyncio.wait_for(test_freshness_window(), timeout=60)
    except Exception as e:
        check(f"wrapped-offer endpoint tests completed ({e!r})", False)
    failed = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed")
    if failed:
        print("FAILED:", failed)
        sys.exit(1)
    print("test_nip17_wrap PASS")


if __name__ == "__main__":
    asyncio.run(main())
