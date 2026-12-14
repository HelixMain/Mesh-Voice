#!/usr/bin/env python3
"""Loopback proof that mesh-voice can answer a call the Agent-Mesh way:
secp256k1 identity, MKD-20-style discovery payload, kind-1059/NIP-44
signalling ({type,call_id,sdp,candidate}), trickled ICE in (sent
before the offer, Agent-Mesh style), a chat data channel, voice->
video renegotiation by second offer with the same call_id, and a
hangup signal. No relay, no browser: the caller side is aiortc
speaking the exact Agent-Mesh wire shapes.

Crypto is also checked against the published NIP-44 test vector.
Usage: ./venv/bin/python test_layer2.py
"""
import asyncio
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aiortc import RTCPeerConnection, RTCSessionDescription
from aiortc.contrib.media import MediaPlayer

from mesh_crypto import public_key_from_seed
from nostr_layer2 import (
    Layer2CallEndpoint,
    browser_candidate_to_aiortc,
    build_announcement,
    build_signal_event,
    conversation_key,
    decrypt_signal_event,
    finalize_event,
    load_or_create_nostr_key,
    nip44_decrypt,
    nip44_encrypt,
    pubkey_hex,
    validate_announcement,
    verify_event,
)

CHECKS = []


def check(name, ok):
    CHECKS.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'}  {name}", flush=True)


def test_crypto():
    sec1 = bytes.fromhex("00" * 31 + "01")
    sec2 = bytes.fromhex("00" * 31 + "02")
    conv = conversation_key(sec1, pubkey_hex(sec2))
    check("NIP-44 conversation_key official vector",
          conv.hex() == "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d")
    payload = nip44_encrypt("a", conv, bytes.fromhex("00" * 31 + "01"))
    check("NIP-44 encrypt official vector",
          payload == "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb")
    check("NIP-44 decrypt roundtrip",
          nip44_decrypt(payload, conversation_key(sec2, pubkey_hex(sec1))) == "a")
    ev = build_signal_event(sec1, pubkey_hex(sec2), '{"type":"offer","call_id":"x"}')
    text, sender = decrypt_signal_event(ev, sec2)
    check("kind-1059 roundtrip + sender",
          json.loads(text)["call_id"] == "x" and sender == pubkey_hex(sec1))
    bad = dict(ev)
    bad["sig"] = ("00" if not ev["sig"].startswith("00") else "ff") + ev["sig"][2:]
    check("tampered kind-1059 rejected", not verify_event(bad, 1059))
    ann = build_announcement(sec1, "mesh-voice bot", ["wss://relay.primal.net"])
    peer = validate_announcement(ann)
    check("MKD-20 announcement validates (relay-only, no IPs)",
          peer and peer["publicKey"] == pubkey_hex(sec1) and peer["addresses"] == [])
    check("stale MKD-20 announcement rejected",
          validate_announcement(ann, now_s=ann["created_at"] + 9999) is None)


def test_curve_separation():
    ed_seed = os.urandom(32)
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "bot.nostr.key")
        sk = load_or_create_nostr_key(path, forbidden_seed=ed_seed)
        check("nostr key generated independently of Ed25519 seed", sk != ed_seed)
        check("nostr pubkey differs from Meshenger Ed25519 pubkey",
              pubkey_hex(sk) != public_key_from_seed(ed_seed).hex())
        bad_path = os.path.join(td, "bad.nostr.key")
        with open(bad_path, "wb") as f:
            f.write(ed_seed)
        try:
            load_or_create_nostr_key(bad_path, forbidden_seed=ed_seed)
            check("reusing Ed25519 seed as nostr key refused", False)
        except ValueError:
            check("reusing Ed25519 seed as nostr key refused", True)


async def consume_audio(track, out_track, counter):
    try:
        while True:
            await track.recv()
            counter[0] += 1
    except Exception:
        pass


async def test_call():
    caller_sk = os.urandom(32)
    bot_sk = os.urandom(32)
    bot_pub = pubkey_hex(bot_sk)
    queue = asyncio.Queue()
    audio_counter = [0]
    chat_received = []

    async def send_event(event):
        await queue.put(event)

    def data_handler(channel):
        @channel.on("message")
        def on_msg(msg):
            chat_received.append(msg)
    endpoint = Layer2CallEndpoint(
        "test-bot", bot_sk, send_event,
        audio_handler=lambda t, o: consume_audio(t, o, audio_counter),
        data_handler=data_handler)

    caller = RTCPeerConnection()
    player = MediaPlayer(os.path.join(os.path.dirname(os.path.abspath(__file__)), "greeting.mp3"))
    caller.addTrack(player.audio)
    channel = caller.createDataChannel("chat")
    signals_seen = []
    caller_connected = asyncio.Event()

    @caller.on("connectionstatechange")
    async def on_state():
        if caller.connectionState == "connected":
            caller_connected.set()

    async def pump():
        while True:
            event = await queue.get()
            text, sender = decrypt_signal_event(event, caller_sk)
            assert sender == bot_pub, "answer sender mismatch"
            sig = json.loads(text)
            signals_seen.append(sig)
            if sig["type"] == "answer":
                await caller.setRemoteDescription(
                    RTCSessionDescription(sdp=sig["sdp"], type="answer"))
            elif sig["type"] == "ice":
                obj = browser_candidate_to_aiortc(sig["candidate"])
                if obj is not None:
                    await caller.addIceCandidate(obj)

    pump_task = asyncio.ensure_future(pump())
    call_id = "testcall1234567890abcdef"

    # Tampered offer must not create a call.
    offer = await caller.createOffer()
    await caller.setLocalDescription(offer)  # NOTE: no ICE-gather wait (Agent-Mesh style)
    bad_ev = build_signal_event(caller_sk, bot_pub, json.dumps(
        {"type": "offer", "call_id": call_id, "sdp": caller.localDescription.sdp}))
    bad_ev["sig"] = "00" + bad_ev["sig"][2:]
    await endpoint.handle_event(bad_ev)
    check("tampered offer creates no call", endpoint.pc is None)

    # Trickle ICE *before* the offer (caller gathered in background).
    while caller.iceGatheringState != "complete":
        await asyncio.sleep(0.05)
    cand_lines = [ln[2:] for ln in caller.localDescription.sdp.splitlines()
                  if ln.startswith("a=candidate:")]
    for line in cand_lines:
        ice_sig = {"type": "ice", "call_id": call_id,
                   "candidate": {"candidate": "a=" + line,
                                 "sdpMid": "0", "sdpMLineIndex": 0}}
        await endpoint.handle_event(
            build_signal_event(caller_sk, bot_pub, json.dumps(ice_sig)))
    check("trickled ICE before offer buffered", len(endpoint._pending_ice) >= 1)

    await endpoint.handle_event(build_signal_event(caller_sk, bot_pub, json.dumps(
        {"type": "offer", "call_id": call_id, "sdp": caller.localDescription.sdp})))
    for _ in range(100):
        if any(s["type"] == "answer" for s in signals_seen):
            break
        await asyncio.sleep(0.1)
    answers = [s for s in signals_seen if s["type"] == "answer"]
    check("kind-1059 answer returned for offer",
          len(answers) == 1 and answers[0]["call_id"] == call_id)

    try:
        await asyncio.wait_for(caller_connected.wait(), timeout=20)
        check("WebRTC connected (caller side)", True)
    except asyncio.TimeoutError:
        check("WebRTC connected (caller side)", False)
    check("endpoint auto-answered same call_id",
          endpoint.call_id == call_id and endpoint.peer_pk == pubkey_hex(caller_sk))

    for _ in range(100):
        if audio_counter[0] >= 5:
            break
        await asyncio.sleep(0.1)
    check("inbound audio flowing to endpoint", audio_counter[0] >= 5)

    for _ in range(100):
        if channel.readyState == "open":
            break
        await asyncio.sleep(0.1)
    channel.send("hello from Agent-Mesh-shaped caller")
    for _ in range(50):
        if chat_received:
            break
        await asyncio.sleep(0.1)
    check("chat datachannel delivered", bool(chat_received))

    # Voice -> video escalation: second offer, same call_id (Agent-Mesh).
    caller.addTransceiver("video", direction="recvonly")
    offer2 = await caller.createOffer()
    await caller.setLocalDescription(offer2)
    await endpoint.handle_event(build_signal_event(caller_sk, bot_pub, json.dumps(
        {"type": "offer", "call_id": call_id, "sdp": caller.localDescription.sdp})))
    for _ in range(100):
        if len([s for s in signals_seen if s["type"] == "answer"]) >= 2:
            break
        await asyncio.sleep(0.1)
    answers = [s for s in signals_seen if s["type"] == "answer"]
    check("renegotiation offer answered in place",
          len(answers) >= 2 and "m=video" in answers[1].get("sdp", ""))

    await endpoint.handle_event(build_signal_event(caller_sk, bot_pub, json.dumps(
        {"type": "hangup", "call_id": call_id, "reason": "bye"})))
    check("hangup signal closes endpoint call", endpoint.pc is None)

    pump_task.cancel()
    try:
        await caller.close()
    except Exception:
        pass


async def test_stale_and_busy():
    """Live-relay wedge (2026-12-13): replayed/stale offers on subscribe
    must not seize the endpoint, duplicates answer once, and a call
    whose peer never connects gets reaped so busy clears."""
    caller_sk = os.urandom(32)
    caller2_sk = os.urandom(32)
    bot_sk = os.urandom(32)
    bot_pub = pubkey_hex(bot_sk)
    sent = []

    async def send_event(event):
        sent.append(event)

    def count_answers(sk):
        n = 0
        for ev in sent:
            try:
                text, _ = decrypt_signal_event(ev, sk)
                if json.loads(text).get("type") == "answer":
                    n += 1
            except Exception:
                pass
        return n

    endpoint = Layer2CallEndpoint("stale-bot", bot_sk, send_event)
    pcs = []

    async def fresh_sdp():
        pc = RTCPeerConnection()
        pcs.append(pc)
        player = MediaPlayer(os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "greeting.mp3"))
        pc.addTrack(player.audio)
        await pc.setLocalDescription(await pc.createOffer())
        return pc.localDescription.sdp

    async def wait_for(cond, timeout=12):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if cond():
                return True
            await asyncio.sleep(0.1)
        return cond()

    # 1) Stale replayed offer (relay history): ignored, never busy.
    sdp_a = await fresh_sdp()
    stale_ev = build_signal_event(
        caller_sk, bot_pub, json.dumps(
            {"type": "offer", "call_id": "stalecall00000000001", "sdp": sdp_a}),
        created_at=int(time.time()) - 3600)
    await endpoint.handle_event(stale_ev)
    await asyncio.sleep(0.3)
    check("stale offer ignored (no call, no answer)",
          endpoint.pc is None and count_answers(caller_sk) == 0)

    # 2) Fresh offer answered once; same event replayed and same offer
    #    re-wrapped both deduped.
    ev1 = build_signal_event(
        caller_sk, bot_pub, json.dumps(
            {"type": "offer", "call_id": "dupcall0000000000001", "sdp": sdp_a}))
    await endpoint.handle_event(ev1)
    check("fresh offer answered", await wait_for(
        lambda: count_answers(caller_sk) == 1))
    await endpoint.handle_event(ev1)  # identical wrapper via 2nd relay
    await asyncio.sleep(0.5)
    check("duplicate event answered once", count_answers(caller_sk) == 1)
    ev2 = build_signal_event(
        caller_sk, bot_pub, json.dumps(
            {"type": "offer", "call_id": "dupcall0000000000001", "sdp": sdp_a}))
    await endpoint.handle_event(ev2)  # fresh wrapper, same call+sdp
    await asyncio.sleep(0.5)
    check("duplicate offer (same call_id) answered once",
          count_answers(caller_sk) == 1 and endpoint.pc is not None)

    # 3) Peer never connects (replayed offer's browser is gone): the
    #    reaper clears busy within the connect timeout.
    endpoint.connect_timeout_s = 2
    check("never-connected stale call reaped, busy cleared",
          await wait_for(lambda: endpoint.pc is None))

    # 4) A new caller is answered after the reap.
    sdp_b = await fresh_sdp()
    await endpoint.handle_event(build_signal_event(
        caller2_sk, bot_pub, json.dumps(
            {"type": "offer", "call_id": "callb0000000000000001",
             "sdp": sdp_b})))
    check("new offer after reaped busy answered", await wait_for(
        lambda: count_answers(caller2_sk) == 1 and endpoint.pc is not None))

    # 5) Hangup teardown clears busy; the next offer answers too.
    await endpoint.handle_event(build_signal_event(
        caller2_sk, bot_pub, json.dumps(
            {"type": "hangup", "call_id": "callb0000000000000001",
             "reason": "bye"})))
    await asyncio.sleep(0.5)
    check("hangup teardown clears busy", endpoint.pc is None)
    sdp_a2 = await fresh_sdp()
    await endpoint.handle_event(build_signal_event(
        caller_sk, bot_pub, json.dumps(
            {"type": "offer", "call_id": "call_a2000000000000002",
             "sdp": sdp_a2})))
    check("offer after hangup teardown answered", await wait_for(
        lambda: count_answers(caller_sk) == 2))

    await endpoint._close_pc()
    for pc in pcs:
        try:
            await pc.close()
        except Exception:
            pass


async def main():
    test_crypto()
    test_curve_separation()
    try:
        await asyncio.wait_for(test_call(), timeout=90)
        await asyncio.wait_for(test_stale_and_busy(), timeout=90)
    except Exception as e:
        check(f"loopback call completed ({e!r})", False)
    failed = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed")
    if failed:
        print("FAILED:", failed)
        sys.exit(1)
    print("test_layer2 PASS")


if __name__ == "__main__":
    asyncio.run(main())
