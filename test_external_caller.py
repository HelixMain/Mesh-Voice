#!/usr/bin/env python3
"""External-caller interop proof (Layer-2 caveat fix).

A caller that is NOT mesh-voice and NOT test_phone.py -- an
independent aiortc + websockets client speaking the Agent-Mesh wire
format (secp256k1, kind-1059/NIP-44 signals, trickled ICE, hangup)
-- initiates a call to a real mesh_voice.py subprocess over loopback
through a minimal fake relay (broadcast-only websocket server in
this file). The service runs its real SpeechPipeline wiring with
fake engines allowed for this smoke (StubSTT -> local agent ->
ToneTTS, see --stt-backend stub / --tts-backend tone): caller audio
in, spoken-reply audio frames back, hangup signal closes the call.

Also generates the signed contact-manifest QR for the mesh-voice
bot in a scratch copy of the sources (never the live qr/: an
identity-less regen there would clobber the identity-bound published
manifest, which gen_bot_qr.py now refuses) and verifies it loads.

Usage: ./venv/bin/python test_external_caller.py
"""
import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from aiortc import RTCPeerConnection, RTCSessionDescription
from aiortc.contrib.media import MediaPlayer

from contact_manifest import decode_qr_payload, encode_qr_payload, verify_manifest
from nostr_layer2 import (
    browser_candidate_to_aiortc,
    build_signal_event,
    decrypt_signal_event,
    pubkey_hex,
)

CHECKS = []


def check(name, ok):
    CHECKS.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'}  {name}", flush=True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def bot_nostr_pub():
    path = os.path.expanduser("~/.config/mesh-voice/mesh-voice.nostr.key")
    with open(path, "rb") as f:
        return pubkey_hex(f.read().strip())


def test_manifest_qr():
    repo = os.path.dirname(os.path.abspath(__file__))
    tmp = tempfile.mkdtemp(prefix="mv-ext-manifest-")
    try:
        for name in os.listdir(repo):
            if name.endswith(".py"):
                shutil.copy(os.path.join(repo, name), tmp)
        out = subprocess.run(
            [sys.executable, os.path.join(tmp, "gen_bot_qr.py"),
             "--bot", "mesh-voice", "--name", "Mesh Voice",
             "--ip", "100.68.40.50", "--manifest",
             "--nostr-pubkey", bot_nostr_pub(),
             "--relay", "wss://relay.primal.net"],
            capture_output=True, text=True, timeout=60, cwd=tmp)
        check("gen_bot_qr --manifest ran", out.returncode == 0)
        contact = json.loads(out.stdout.strip().splitlines()[0])
        check("legacy Meshenger QR payload unchanged shape",
              set(contact) == {"name", "public_key", "addresses"})
        mjson = os.path.join(tmp, "qr", "mesh-voice-manifest.json")
        mpng = os.path.join(tmp, "qr", "mesh-voice-manifest.png")
        check("manifest JSON + QR PNG written",
              os.path.isfile(mjson) and os.path.getsize(mpng) > 0)
        with open(mjson) as f:
            manifest = json.load(f)
        verified = verify_manifest(manifest)
        check("signed manifest verifies (issuer + bindings)",
              verified["abilities"] == {"voice": True, "video": False})
        roundtrip = decode_qr_payload(encode_qr_payload(manifest))
        check("manifest QR payload decodes back to signed manifest",
              roundtrip["signature"] == manifest["signature"])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


async def relay_handler(ws, clients):
    # clients: ws -> subscription id (from its REQ), like a real relay.
    clients[ws] = None
    try:
        async for raw in ws:
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if msg[0] == "REQ" and len(msg) > 1:
                clients[ws] = msg[1]
            elif msg[0] == "EVENT":  # deliver as ["EVENT", sub, event] per subscriber
                for other, sub in list(clients.items()):
                    if other is not ws and sub:
                        await other.send(json.dumps(["EVENT", sub, msg[1]]))
    finally:
        clients.pop(ws, None)


async def consume_inbound_audio(track, counter):
    """Count non-silent frames (the bot's queued track plays silence
    when idle, so frames alone prove nothing)."""
    import numpy as np
    try:
        while True:
            frame = await track.recv()
            try:
                arr = frame.to_ndarray().reshape(-1)
                rms = float((arr.astype("float64") ** 2).mean() ** 0.5) if arr.size else 0.0
                if arr.dtype.kind == "f":  # float samples in [-1, 1]
                    rms *= 32768.0
            except Exception:
                rms = 0.0
            if rms > 100:  # int16 scale; tone reply is ~0.3 amplitude
                counter[0] += 1
    except Exception:
        pass


async def test_external_call():
    from websockets.asyncio.client import connect as ws_connect
    from websockets.asyncio.server import serve as ws_serve

    repo = os.path.dirname(os.path.abspath(__file__))
    relay_port, svc_port = free_port(), free_port()
    clients = {}
    relay = await ws_serve(lambda ws: relay_handler(ws, clients),
                           "127.0.0.1", relay_port)
    log_path = os.path.join(repo, "test_external_service.log")
    log_f = open(log_path, "wb")
    svc = subprocess.Popen(
        [sys.executable, os.path.join(repo, "mesh_voice.py"),
         "--bot", "mesh-voice", "--bind", "127.0.0.1", "--port", str(svc_port),
         "--speech", "--stt-backend", "stub", "--tts-backend", "tone",
         "--layer2", "--relay", f"ws://127.0.0.1:{relay_port}", "--no-announce"],
        stdout=log_f, stderr=subprocess.STDOUT, cwd=repo)
    caller_sk = os.urandom(32)
    targets = pubkey_hex(caller_sk)
    bot_pub = bot_nostr_pub()
    caller = RTCPeerConnection()
    player = MediaPlayer(os.path.join(repo, "greeting.mp3"))
    caller.addTrack(player.audio)
    channel = caller.createDataChannel("chat")
    chat_replies = []

    @channel.on("message")
    def on_chat_message(message):
        chat_replies.append(str(message))
    remote_audio = [0]
    connected = asyncio.Event()
    gone = asyncio.Event()
    answers = []

    @caller.on("track")
    def on_track(track):
        if track.kind == "audio":
            asyncio.ensure_future(consume_inbound_audio(track, remote_audio))

    @caller.on("connectionstatechange")
    async def on_state():
        print(f"[external] webrtc {caller.connectionState}", flush=True)
        if caller.connectionState == "connected":
            connected.set()
        if caller.connectionState in ("disconnected", "closed", "failed"):
            gone.set()

    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            with open(log_path) as f:
                if "layer2 relay connected" in f.read():
                    break
            if svc.poll() is not None:
                break
            await asyncio.sleep(0.25)
        check("service subprocess up + subscribed to fake relay",
              svc.poll() is None and len(clients) >= 1)

        call_id = "externalinterop123456"
        async with ws_connect(f"ws://127.0.0.1:{relay_port}") as ws:
            await ws.send(json.dumps(
                ["REQ", "ext-caller", {"kinds": [1059], "#p": [targets]}]))

            async def pump_incoming():
              try:
                async for raw in ws:
                    msg = json.loads(raw)
                    if msg[0] != "EVENT":
                        continue
                    event = msg[2] if len(msg) > 2 else msg[1]  # relay EVENT envelope
                    text, sender = decrypt_signal_event(event, caller_sk)
                    assert sender == bot_pub, "answer from wrong sender"
                    sig = json.loads(text)
                    if sig["type"] == "answer":
                        answers.append(sig)
                        await caller.setRemoteDescription(
                            RTCSessionDescription(sdp=sig["sdp"], type="answer"))
                    elif sig["type"] == "ice":
                        obj = browser_candidate_to_aiortc(sig["candidate"])
                        if obj is not None:
                            await caller.addIceCandidate(obj)
              except asyncio.CancelledError:
                raise
              except Exception as e:
                print(f"[external] pump failed: {e!r}", flush=True)

            pump = asyncio.ensure_future(pump_incoming())

            async def send_signal(payload):
                ev = build_signal_event(caller_sk, bot_pub, json.dumps(payload))
                await ws.send(json.dumps(["EVENT", ev]))

            offer = await caller.createOffer()
            await caller.setLocalDescription(offer)  # no gather wait: Agent-Mesh style
            await send_signal({"type": "offer", "call_id": call_id,
                               "sdp": caller.localDescription.sdp})
            while caller.iceGatheringState != "complete":
                await asyncio.sleep(0.05)
            cand_lines = [ln[2:] for ln in caller.localDescription.sdp.splitlines()
                          if ln.startswith("a=candidate:")]
            for line in cand_lines:
                await send_signal({"type": "ice", "call_id": call_id,
                                   "candidate": {"candidate": "a=" + line,
                                                 "sdpMid": "0", "sdpMLineIndex": 0}})
            check("trickled ICE sent to service via relay", len(cand_lines) >= 1)

            try:
                await asyncio.wait_for(connected.wait(), timeout=25)
                check("external caller connected to mesh-voice service", True)
            except asyncio.TimeoutError:
                check("external caller connected to mesh-voice service", False)
            check("kind-1059 answer from service received", len(answers) >= 1)

            # Caller audio -> StubSTT -> local agent -> ToneTTS: wait for
            # non-silent reply frames on the caller's inbound track.
            deadline = time.time() + 45
            while time.time() < deadline and remote_audio[0] < 5:
                await asyncio.sleep(0.25)
            check("spoken reply audio received from service", remote_audio[0] >= 5)

            # Layer-2 chat: plain text on the chat channel must route
            # through the speech pipeline and come back as BOTH a text
            # reply on the channel and spoken (non-silent) audio.
            baseline_loud = remote_audio[0]
            for _ in range(100):
                if channel.readyState == "open":
                    break
                await asyncio.sleep(0.1)
            channel.send("hello chat")
            deadline = time.time() + 20
            while time.time() < deadline and not chat_replies:
                await asyncio.sleep(0.25)
            check("chat text reply received on same call",
                  bool(chat_replies) and "Hello" in chat_replies[0])
            deadline = time.time() + 30
            while time.time() < deadline and remote_audio[0] < baseline_loud + 5:
                await asyncio.sleep(0.25)
            check("chat reply also spoken as outbound audio",
                  remote_audio[0] >= baseline_loud + 5)

            await send_signal({"type": "hangup", "call_id": call_id, "reason": "bye"})
            try:
                await asyncio.wait_for(gone.wait(), timeout=15)
                check("hangup signal tore down the WebRTC call", True)
            except asyncio.TimeoutError:
                with open(log_path) as f:
                    log = f.read()
                check("hangup signal tore down the WebRTC call",
                      "layer2 signal hangup" in log and "webrtc closed" in log)
            pump.cancel()
    finally:
        try:
            await caller.close()
        except Exception:
            pass
        relay.close()
        await relay.wait_closed()
        svc.terminate()
        try:
            svc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            svc.kill()
        log_f.close()
        with open(log_path) as f:
            log = f.read()
        check("service logged transcript->reply + chat reply through pipeline",
              "transcript:" in log and "reply:" in log
              and "layer2 chat reply:" in log)
        if any(not ok for _, ok in CHECKS):
            print("--- service log ---\n" + log + "\n--- end service log ---", flush=True)
        os.unlink(log_path)


async def main():
    test_manifest_qr()
    try:
        await asyncio.wait_for(test_external_call(), timeout=150)
    except Exception as e:
        check(f"external call completed ({e!r})", False)
    failed = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed")
    if failed:
        print("FAILED:", failed)
        sys.exit(1)
    print("test_external_caller PASS")


if __name__ == "__main__":
    asyncio.run(main())
