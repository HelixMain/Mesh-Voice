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


def _tone_frames(n=40, amp=6000, freq=440):
    """Loud 440 Hz s16 frames, so 'the caller heard a reply' is
    measurable while an idle endpoint track sends silence. A sine, not a
    constant: the Opus encoder band-limits a DC offset away."""
    import numpy as np
    from av import AudioFrame
    out = []
    for i in range(n):
        t = (np.arange(960) + i * 960) / 48000.0
        f = AudioFrame(format="s16", layout="mono", samples=960)
        f.sample_rate = 48000
        f.planes[0].update((amp * np.sin(2 * np.pi * freq * t)).astype(np.int16).tobytes())
        out.append(f)
    return out


async def test_reconnect_within_grace():
    """WAVE 1, 7B item 2: a caller drops mid-call and comes back inside
    the grace window. The same session (one agent session) resumes, the
    dead call's queued audio is dropped and never replayed, and a
    replayed old offer cannot wedge the endpoint again."""
    from speech_pipeline import QueuedAudioTrack

    caller_sk = os.urandom(32)
    bot_sk = os.urandom(32)
    bot_pub = pubkey_hex(bot_sk)
    queue = asyncio.Queue()
    seen = []
    tracks_seen = []
    handler_tracks = []

    async def send_event(event):
        await queue.put(event)

    def factory(pc, session):
        track = QueuedAudioTrack()
        tracks_seen.append(track)
        check(f"out track bound to session {session.call_id[:8]}",
              session.pc is pc)
        return track

    async def audio_handler(track, out_track):
        handler_tracks.append(out_track)
        await consume_audio(track, out_track, [0])

    endpoint = Layer2CallEndpoint("reconnect-bot", bot_sk, send_event,
                                  out_track_factory=factory,
                                  audio_handler=audio_handler)

    async def pump():
        while True:
            event = await queue.get()
            text, sender = decrypt_signal_event(event, caller_sk)
            assert sender == bot_pub
            sig = json.loads(text)
            seen.append(sig)
            if sig["type"] == "answer" and caller.pc is not None:
                await caller.pc.setRemoteDescription(
                    RTCSessionDescription(sdp=sig["sdp"], type="answer"))

    class Caller:
        pc = None

    caller = Caller()
    pump_task = asyncio.ensure_future(pump())
    call_id = "reconnectcall00000001"

    async def offer(pc):
        player = MediaPlayer(os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "greeting.mp3"))
        pc.addTrack(player.audio)
        await pc.setLocalDescription(await pc.createOffer())
        while pc.iceGatheringState != "complete":
            await asyncio.sleep(0.02)
        return pc.localDescription.sdp

    # 1) First offer: answered, one session.
    pc1 = RTCPeerConnection()
    caller.pc = pc1
    sdp1 = await offer(pc1)
    await endpoint.handle_event(build_signal_event(caller_sk, bot_pub, json.dumps(
        {"type": "offer", "call_id": call_id, "sdp": sdp1})))
    for _ in range(100):
        if any(s["type"] == "answer" for s in seen):
            break
        await asyncio.sleep(0.05)
    sess = endpoint._current()
    check("first call answered, session bound to the caller",
          sess is not None and sess.call_id == call_id
          and sess.peer_pk == pubkey_hex(caller_sk))

    # 2) A reply is queued but never delivered, then the caller drops.
    for f in _tone_frames(5):
        sess.out_track.queue.put_nowait(f)
    queued_before = sess.out_track.queue.qsize()
    old_track = sess.out_track
    await endpoint._end_session(sess, "forced-disconnect", resumable=True)
    check("forced disconnect drops the queued reply instead of holding it",
          queued_before > 0 and old_track.queue.qsize() == 0
          and sess.dropped_frames == queued_before)
    check("dropped call is not live (no busy wedge)", endpoint.pc is None)

    # 3) Same call_id, fresh SDP (a real reconnect renegotiates ICE): resume.
    pc2 = RTCPeerConnection()
    caller.pc = pc2
    sdp2 = await offer(pc2)
    await endpoint.handle_event(build_signal_event(caller_sk, bot_pub, json.dumps(
        {"type": "offer", "call_id": call_id, "sdp": sdp2})))
    for _ in range(100):
        if len([s for s in seen if s["type"] == "answer"]) >= 2:
            break
        await asyncio.sleep(0.05)
    resumed = endpoint._current()
    check("reconnect inside grace resumes the same session object",
          resumed is sess and resumed.resumes == 1)
    check("exactly one session for the resumed call (no leaked agent session)",
          len(endpoint._sessions) == 1 and len(endpoint.active_sessions()) == 1)
    check("resumed call has a fresh, empty outbound track (no stale audio)",
          resumed.out_track is not old_track and resumed.out_track.queue.qsize() == 0)
    # Both transports (the dead one and the resumed one) feed the same
    # session: one agent session, not two.
    check("both transports of the resumed call feed the one session",
          len(handler_tracks) == 2 and handler_tracks[-1] is resumed.out_track)

    # 4) A replay of the dead call's original offer must not resume or
    #    wedge anything: identical SDP with no live call is a replay.
    await endpoint.handle_event(build_signal_event(caller_sk, bot_pub, json.dumps(
        {"type": "offer", "call_id": call_id, "sdp": sdp1})))
    await asyncio.sleep(0.4)
    check("replayed old offer ignored (no third answer, call still live)",
          len([s for s in seen if s["type"] == "answer"]) == 2
          and endpoint.pc is not None and endpoint._current() is sess)

    await endpoint.handle_event(build_signal_event(caller_sk, bot_pub, json.dumps(
        {"type": "hangup", "call_id": call_id, "reason": "bye"})))
    check("hangup ends the resumed call", endpoint.pc is None
          and not endpoint._sessions and call_id not in
          {s.call_id for s in endpoint._ended.values()})

    pump_task.cancel()
    for pc in (pc1, pc2):
        try:
            await pc.close()
        except Exception:
            pass


async def test_multi_peer():
    """WAVE 1, 7B item 3: two callers at once are two sessions, and a
    reply queued for one caller never reaches the other."""
    import numpy as np
    from speech_pipeline import QueuedAudioTrack

    sk_a, sk_b = os.urandom(32), os.urandom(32)
    bot_sk = os.urandom(32)
    bot_pub = pubkey_hex(bot_sk)
    queue = asyncio.Queue()
    seen = {sk_a: [], sk_b: []}
    loud = {sk_a: 0, sk_b: 0}
    pcs = {sk_a: RTCPeerConnection(), sk_b: RTCPeerConnection()}
    channels = {}
    tracks = {}

    async def send_event(event):
        await queue.put(event)

    def factory(pc, session):
        track = QueuedAudioTrack()
        tracks[session.peer_pk] = track
        return track

    def data_handler(channel):
        channels.setdefault("channels", []).append(channel)

    async def audio_handler(track, out_track):
        await consume_audio(track, out_track, [0])

    endpoint = Layer2CallEndpoint("multi-bot", bot_sk, send_event,
                                  out_track_factory=factory,
                                  audio_handler=audio_handler,
                                  data_handler=data_handler)

    async def pump():
        while True:
            event = await queue.get()
            for sk in (sk_a, sk_b):
                try:
                    text, sender = decrypt_signal_event(event, sk)
                except Exception:
                    continue
                assert sender == bot_pub
                sig = json.loads(text)
                seen[sk].append(sig)
                if sig["type"] == "answer":
                    await pcs[sk].setRemoteDescription(
                        RTCSessionDescription(sdp=sig["sdp"], type="answer"))
                break

    pump_task = asyncio.ensure_future(pump())

    for sk in (sk_a, sk_b):
        pc = pcs[sk]
        player = MediaPlayer(os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "greeting.mp3"))
        pc.addTrack(player.audio)
        pc.createDataChannel("chat")

        @pc.on("track")
        def on_track(track, sk=sk):
            async def read():
                try:
                    while True:
                        frame = await track.recv()
                        try:
                            arr = frame.to_ndarray().reshape(-1)
                            if arr.size and int(np.abs(arr).max()) > 100:
                                loud[sk] += 1
                        except Exception:
                            pass
                except Exception:
                    pass  # MediaStreamError on teardown
            asyncio.ensure_future(read())

        await pc.setLocalDescription(await pc.createOffer())

    sdp = {sk: pcs[sk].localDescription.sdp for sk in (sk_a, sk_b)}
    for sk in (sk_a, sk_b):
        while pcs[sk].iceGatheringState != "complete":
            await asyncio.sleep(0.02)
        sdp[sk] = pcs[sk].localDescription.sdp

    tasks = [asyncio.ensure_future(endpoint.handle_event(build_signal_event(
        sk, bot_pub, json.dumps(
            {"type": "offer", "call_id": f"multicall{sk.hex()[:10]}",
             "sdp": sdp[sk]})))) for sk in (sk_a, sk_b)]
    await asyncio.gather(*tasks)

    for _ in range(100):
        if all(any(s["type"] == "answer" for s in seen[sk])
               for sk in (sk_a, sk_b)):
            break
        await asyncio.sleep(0.05)
    check("two simultaneous callers became two sessions",
          len(endpoint.active_sessions()) == 2)
    check("both callers got their own answer",
          all(any(s["type"] == "answer" for s in seen[sk])
              for sk in (sk_a, sk_b)))

    sess_a = next(s for s in endpoint._sessions.values()
                  if s.peer_pk == pubkey_hex(sk_a))
    sess_b = next(s for s in endpoint._sessions.values()
                  if s.peer_pk == pubkey_hex(sk_b))
    check("each call has its own outbound track",
          sess_a.out_track is not sess_b.out_track)
    for _ in range(200):
        if sess_a.data_channel is not None and sess_b.data_channel is not None:
            break
        await asyncio.sleep(0.05)
    check("each call opened its own data channel",
          sess_a.data_channel is not None
          and sess_b.data_channel is not sess_a.data_channel)
    check("a channel resolves to exactly its own session",
          endpoint.session_for_channel(sess_a.data_channel) is sess_a
          and endpoint.session_for_channel(sess_b.data_channel) is sess_b)

    for _ in range(300):
        if all(pcs[sk].connectionState == "connected" for sk in (sk_a, sk_b)):
            break
        await asyncio.sleep(0.05)
    check("both WebRTC connections are up", all(
        pcs[sk].connectionState == "connected" for sk in (sk_a, sk_b)))

    # A reply for caller A only: B's track must stay empty, and with two
    # live calls the endpoint refuses an unaddressed reply (no broadcast
    # to everybody, which is how audio bleeds between callers).
    check("chat/reply bound to a channel reaches only that caller",
          endpoint.enqueue_outbound(_tone_frames(30), sess_a.data_channel))
    check("unaddressed reply refused while two calls are live (no bleed)",
          endpoint.enqueue_outbound(_tone_frames(5)) is False)
    check("other caller's outbound queue stayed empty",
          sess_b.out_track.queue.qsize() == 0)

    for _ in range(200):
        if loud[sk_a] >= 3:
            break
        await asyncio.sleep(0.05)
    await asyncio.sleep(1.0)
    check("caller A heard the reply on its own call", loud[sk_a] >= 3)
    check("caller B heard none of caller A's reply (no audio bleed)",
          loud[sk_b] == 0)

    # One caller hangs up: only its session ends, the other call continues.
    check("hangup on one channel closes only that session",
          endpoint.close_channel(sess_a.data_channel))
    for _ in range(40):
        if len(endpoint.active_sessions()) == 1:
            break
        await asyncio.sleep(0.05)
    check("second caller unaffected by the first caller's hangup",
          len(endpoint.active_sessions()) == 1
          and endpoint._current() is sess_b)

    await endpoint._close_pc()
    pump_task.cancel()
    for pc in pcs.values():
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
        await asyncio.wait_for(test_reconnect_within_grace(), timeout=90)
        await asyncio.wait_for(test_multi_peer(), timeout=120)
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
