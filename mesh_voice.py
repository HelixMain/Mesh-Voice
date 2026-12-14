#!/usr/bin/env python3
"""mesh-voice: a Meshenger-compatible voice endpoint for bots.

A user scans the bot's QR code with the Meshenger app, taps the bot contact,
and hits call. The app opens TCP <bot-ip>:10001 and runs Meshenger's
signaling handshake (see RTCPeerConnection.kt / RTCCall.kt in
meshenger-android). This server speaks that protocol:

  phone -> bot : {"action":"ping"}                        -> {"action":"pong"}
  phone -> bot : {"action":"call","offer":"<SDP>"}        -> {"action":"ringing"}
                                                          -> {"action":"connected","answer":"<SDP>"}
  both ways    : {"action":"keep_alive"}  (every ~2.5s, 5s timeout)
  data channel : {"state_change":"hangup"}

Every signaling message is framed (4-byte big-endian length) and encrypted
exactly like the app: crypto_sign(own key) prepended with own public key,
then crypto_box_seal() to the peer's ed25519->curve25519 key.

Media is standard WebRTC (aiortc). The bot auto-answers — no human taps
"accept". With --speech, inbound audio goes through the local speech
pipeline (STT -> agent reply -> TTS, see speech_pipeline.py) and the
reply is queued onto a persistent outbound audio track. Without it,
v1 behaviour applies: the greeting MP3 is played and inbound audio is
only counted.

Layer 2 (Agent-Mesh way, optional --layer2): also answers
kind-1059/NIP-44 relay calls from MKD-20-discovered peers using a
separate secp256k1 key (nostr_layer2.py); Meshenger identity and
the TCP door above are unchanged. See README "Access layers".

Usage:
    mesh_voice.py --bot grok-bot --bind 100.109.5.90 [--port 10001]
Key: ~/.config/mesh-voice/<bot>.key (created by gen_bot_qr.py)
"""

import argparse
import asyncio
import json
import os
import sys
import time

from aiortc import RTCPeerConnection, RTCSessionDescription
from aiortc.contrib.media import MediaPlayer

from speech_pipeline import (
    OUT_SR,
    QueuedAudioTrack,
    SpeechPipeline,
    UnavailableSTT,
    UnavailableTTS,
    UtteranceCollector,
    make_agent,
    make_stt,
    make_tts,
    out_frames_from_wav,
)

from mesh_crypto import (
    decrypt_message,
    encode_frame,
    encrypt_message,
    public_key_from_seed,
    read_frame,
)

from nostr_layer2 import (
    MAX_SIGNAL_AGE_S,
    Layer2CallEndpoint,
    build_announcement,
    build_auth_event,
    load_or_create_nostr_key,
    pubkey_hex,
)

from card_genesis import (
    CardError,
    build_binding_record,
    verify_binding_record,
    MESHENGER_ABILITIES,
    build_card,
    card_label,
    verify_card,
)
from contact_manifest import ManifestError, verify_endpoint_identity

CONFIG_DIR = os.path.expanduser("~/.config/mesh-voice")
QR_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "qr")
SERVER_PORT = 10001
# Door 1 is unauthenticated by design (any Meshenger user with the QR may
# call), so its resource use is bounded: a large SDP or an endless stream of
# calls must not exhaust the process.
MAX_DOOR1_CALLS = 8
MAX_SDP_CHARS = 262_144
MAX_CHAT_CHARS = 2000  # one Layer-2 chat message; longer is truncated


def env_flag(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def resolve_card(bot, seed, nostr_pub, relays, identity, expiry_days=90,
                 qr_dir=QR_DIR):
    """Prefer the Card Genesis already published in qr/<bot>-card.json.

    A caller may pin the fingerprint from that QR; presenting a freshly
    minted card with a different `issued_at` would then look like a mismatch.
    So: load the published card when it still verifies for this bot, key and
    SID/CARD; otherwise mint a new one and say that the published QR is stale
    (with the exact command to regenerate it). Never serves an unverified card.
    """
    path = os.path.join(qr_dir, f"{bot}-card.json")
    if os.path.isfile(path):
        try:
            with open(path) as f:
                card = json.load(f)
            verdict = verify_card(
                card, sender_pk=nostr_pub, protocol="meshenger-compat",
                require_identity=identity is not None,
                expected_sid_id=(identity or {}).get("sid_id"),
                expected_acting_hash=(identity or {}).get("acting_hash"),
                self_public_keys={public_key_from_seed(seed).hex(), nostr_pub})
        except (OSError, ValueError) as e:
            verdict = {"ok": False, "reason": f"unreadable ({e})"}
        if verdict.get("ok"):
            print(f"[{bot}] card genesis loaded from {path} "
                  f"fp={card['fingerprint'][:16]}… (pinned QR stays valid)",
                  flush=True)
            return card
        print(f"[{bot}] published card ignored ({verdict.get('reason')}); "
              f"minting a new one. Regenerate the QR with: gen_bot_qr.py "
              f"--bot {bot} --manifest --sid-id … --acting-hash …", flush=True)
    card = build_card(
        seed, nostr_pub, relays=relays, abilities=MESHENGER_ABILITIES,
        expiry=int(time.time()) + expiry_days * 86400,
        sid_id=identity["sid_id"], card_id=identity["card_id"],
        acting_hash=identity["acting_hash"])
    print(f"[{bot}] card genesis minted fp={card['fingerprint'][:16]}… "
          f"(no published card for this identity/key yet)", flush=True)
    return card


class VoiceEndpoint:
    def __init__(self, bot, seed, bind, port, ring_seconds=1.5, greeting=None,
                 speech=None):
        self.bot = bot
        self.seed = seed
        self.own_pub = public_key_from_seed(seed)
        self.bind = bind
        self.port = port
        self.ring_seconds = ring_seconds
        self.greeting = greeting
        self.speech = speech  # SpeechPipeline or None (v1 greeting-only)
        self.calls = []
        self._players = []  # keep MediaPlayers alive for the call duration

    async def run(self):
        try:
            server = await asyncio.start_server(self.on_connect,
                                                self.bind, self.port)
        except OSError as e:
            # Named, fail-closed: a bad --bind/--port (e.g. an IP this host
            # does not own) must say so in one line, not a traceback, and
            # must not leave a half-started process behind.
            sys.exit(f"bind: cannot listen on {self.bind}:{self.port} "
                     f"({e}); refusing to serve")
        print(f"[{self.bot}] listening on {self.bind}:{self.port}", flush=True)
        async with server:
            await server.serve_forever()

    async def send(self, writer, recipient_pub, obj):
        payload = encrypt_message(json.dumps(obj).encode(), recipient_pub, self.seed)
        writer.write(encode_frame(payload))
        await writer.drain()

    async def on_connect(self, reader, writer):
        peer = writer.get_extra_info("peername")
        try:
            raw = await read_frame(reader)
            if raw is None:
                return
            sender_pub, plaintext = decrypt_message(raw, self.seed)
            try:
                msg = json.loads(plaintext.decode())
            except (ValueError, UnicodeDecodeError):
                return
            action = msg.get("action")
            print(f"[{self.bot}] {peer} action={action}", flush=True)
            if action == "ping":
                await self.send(writer, sender_pub, {"action": "pong"})
            elif action == "call":
                await self.handle_call(reader, writer, sender_pub, msg)
            # status_change / unknown: ignore, close
        except Exception as e:
            print(f"[{self.bot}] connection error: {e}", flush=True)
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def handle_call(self, reader, writer, sender_pub, msg):
        offer_sdp = msg.get("offer", "")
        if not offer_sdp or not isinstance(offer_sdp, str):
            await self.send(writer, sender_pub, {"action": "dismissed"})
            return
        if len(offer_sdp) > MAX_SDP_CHARS:
            print(f"[{self.bot}] call refused: offer SDP too large "
                  f"({len(offer_sdp)} chars)", flush=True)
            await self.send(writer, sender_pub, {"action": "dismissed"})
            return
        live = [pc for pc in self.calls
                if pc.connectionState not in ("closed", "failed")]
        if len(live) >= MAX_DOOR1_CALLS:
            print(f"[{self.bot}] call refused: {len(live)} calls already "
                  f"live (max {MAX_DOOR1_CALLS})", flush=True)
            await self.send(writer, sender_pub, {"action": "dismissed"})
            return

        pc = RTCPeerConnection()
        self.calls.append(pc)

        # Outgoing audio: with --speech, one persistent queued track is
        # added before negotiation (aiortc cannot add tracks mid-call);
        # greeting frames and later TTS replies are queued onto it.
        out_track = None
        if self.speech is not None:
            out_track = QueuedAudioTrack()
            pc.addTrack(out_track)
            if self.greeting and os.path.isfile(self.greeting):
                asyncio.ensure_future(self._pump_greeting(out_track))
        # greeting: played to the caller when the call connects (v1 voice)
        elif self.greeting and os.path.isfile(self.greeting):
            try:
                player = MediaPlayer(self.greeting)
                if player.audio:
                    pc.addTrack(player.audio)
                    player._voice_pc = pc  # tag for cleanup
                    self._players.append(player)
                    print(f"[{self.bot}] greeting track added", flush=True)
            except Exception as e:
                print(f"[{self.bot}] greeting failed: {e}", flush=True)

        @pc.on("track")
        def on_track(track):
            print(f"[{self.bot}] incoming {track.kind} track", flush=True)
            if track.kind == "audio":
                if self.speech is not None:
                    asyncio.ensure_future(self.on_speech_track(track, out_track))
                else:
                    asyncio.ensure_future(self.on_audio_track(track))

        @pc.on("datachannel")
        def on_datachannel(channel):
            @channel.on("message")
            def on_message(message):
                try:
                    o = json.loads(message)
                except ValueError:
                    return
                print(f"[{self.bot}] datachannel: {o}", flush=True)
                if o.get("state_change") == "hangup":
                    asyncio.ensure_future(pc.close())

        @pc.on("connectionstatechange")
        async def on_connectionstatechange():
            print(f"[{self.bot}] webrtc {pc.connectionState}", flush=True)
            if pc.connectionState in ("closed", "failed"):
                if pc in self.calls:
                    self.calls.remove(pc)
                self._players = [p for p in self._players
                                 if getattr(p, "_voice_pc", None) is not pc]

        await pc.setRemoteDescription(RTCSessionDescription(sdp=offer_sdp, type="offer"))
        answer = await pc.createAnswer()
        await pc.setLocalDescription(answer)
        # wait for ICE gathering so the answer carries real candidates
        while pc.iceGatheringState != "complete":
            await asyncio.sleep(0.1)

        await self.send(writer, sender_pub, {"action": "ringing"})
        await asyncio.sleep(self.ring_seconds)
        await self.send(
            writer, sender_pub,
            {"action": "connected", "answer": pc.localDescription.sdp},
        )
        print(f"[{self.bot}] call connected", flush=True)

        # The app closes the signaling socket once WebRTC is up; until then,
        # swallow keep_alives / dismissed. The RTCPeerConnection lives on.
        try:
            while True:
                raw = await read_frame(reader)
                if raw is None:
                    break
                try:
                    _, plaintext = decrypt_message(raw, self.seed)
                    m = json.loads(plaintext.decode())
                except Exception:
                    break
                if m.get("action") == "dismissed":
                    await pc.close()
                    break
        except (ConnectionError, asyncio.IncompleteReadError):
            pass

    async def _pump_greeting(self, out_track):
        """Decode the greeting MP3 and queue it onto the speech track."""
        from av import AudioFrame
        from av.audio.resampler import AudioResampler
        resampler = AudioResampler(format="s16", layout="mono", rate=OUT_SR)
        player = MediaPlayer(self.greeting)
        buf = bytearray()
        try:
            while True:
                try:
                    frame = await player.audio.recv()
                except Exception:
                    break
                for f in resampler.resample(frame):
                    buf.extend(bytes(f.planes[0])[: f.samples * 2])
                while len(buf) >= 1920:  # 960 samples * 2 bytes = 20 ms
                    chunk = bytes(buf[:1920]); del buf[:1920]
                    of = AudioFrame(format="s16", layout="mono", samples=960)
                    of.sample_rate = OUT_SR
                    of.planes[0].update(chunk)
                    out_track.queue.put_nowait(of)
        except Exception as e:
            print(f"[{self.bot}] greeting pump failed: {e}", flush=True)

    async def on_speech_track(self, track, out_track):
        """STT -> agent -> TTS per utterance; replies queued to the caller."""
        collector = UtteranceCollector()

        async def handle(utt):
            loop = asyncio.get_running_loop()
            result = await loop.run_in_executor(None, self.speech.process_pcm16, utt)
            print(f"[{self.bot}] transcript: {result['transcript']!r}", flush=True)
            print(f"[{self.bot}] reply: {result['reply']!r} spoken={result['spoken']}",
                  flush=True)
            if result.get("tts_error"):
                print(f"[{self.bot}] tts unavailable: {result['tts_error']}", flush=True)
            if result["spoken"] and result["tts_wav"]:
                for f in out_frames_from_wav(result["tts_wav"]):
                    out_track.queue.put_nowait(f)
                try: os.unlink(result["tts_wav"])
                except OSError: pass

        try:
            while True:
                frame = await track.recv()
                for utt in collector.feed(frame):
                    await handle(utt)
        except Exception as e:
            print(f"[{self.bot}] speech audio track ended ({e})", flush=True)
        for utt in collector.flush():
            await handle(utt)

    async def on_audio_track(self, track):
        """v1 mode: consume and count inbound audio (no speech pipeline)."""
        frames = 0
        try:
            while True:
                frame = await track.recv()
                frames += 1
                if frames == 1:
                    print(f"[{self.bot}] first audio frame: {frame.format.name} "
                          f"{frame.sample_rate}Hz", flush=True)
        except Exception as e:
            print(f"[{self.bot}] audio track ended after {frames} frames ({e})", flush=True)


def resolve_binding(card, seed, bot, *, door="mesh", qr_dir=QR_DIR,
                    expiry_days=90):
    """Prefer the published identity-binding record, same reason as the card:
    a caller may have pinned the record from qr/<bot>-binding.json, so the one
    on the answer should be the same object, not a re-signed lookalike."""
    path = os.path.join(qr_dir, f"{bot}-binding.json")
    if os.path.isfile(path):
        try:
            with open(path) as f:
                record = json.load(f)
            verdict = verify_binding_record(
                record, card=card, expected_door=door,
                pinned_signer=card.get("identity"))
        except (OSError, ValueError) as e:
            verdict = {"ok": False, "reason": f"unreadable ({e})"}
        if verdict.get("ok"):
            print(f"[{bot}] identity binding loaded from {path} "
                  f"(door={record['door']} issued={record['issued_at']})",
                  flush=True)
            return record
        print(f"[{bot}] published binding record ignored "
              f"({verdict.get('reason')}); signing a new one. Regenerate with: "
              f"gen_bot_qr.py --bot {bot} --manifest --sid-id … --acting-hash …",
              flush=True)
    return build_binding_record(
        card, seed, door=door,
        expires_at=int(time.time()) + expiry_days * 86400,
        carrier_ref=card["fingerprint"][:16])


def main():
    ap = argparse.ArgumentParser(description="Meshenger-compatible voice endpoint for a bot")
    ap.add_argument("--bot", required=True)
    ap.add_argument("--bind", default=os.environ.get("MESH_VOICE_BIND", "127.0.0.1"),
                    help="IP to listen on (default: $MESH_VOICE_BIND or "
                         "127.0.0.1; use the tailnet IP only on the host "
                         "whose namespace owns it, see SERVICE.md)")
    ap.add_argument("--port", type=int, default=SERVER_PORT)
    ap.add_argument("--ring-seconds", type=float, default=1.5)
    ap.add_argument("--greeting", default=None,
                    help="MP3 played to the caller on connect (v1 voice)")
    ap.add_argument("--speech", action="store_true",
                    help="enable STT -> agent -> TTS pipeline (speech_pipeline.py)")
    ap.add_argument("--stt-backend", default="auto",
                    help="auto|faster-whisper|command|stub|none (default auto)")
    ap.add_argument("--stt-cmd", default=None,
                    help="STT command; WAV path substituted for {file} or appended")
    ap.add_argument("--whisper-model", default="tiny")
    ap.add_argument("--agent-cmd", default=None,
                    help="agent command: text on stdin, reply on stdout "
                         "(default: local_agent.py)")
    ap.add_argument("--tts-backend", default="auto",
                    help="auto|espeak|command|tone|none (default auto; tone is test-only)")
    ap.add_argument("--tts-cmd", default=None,
                    help="TTS command: reply text on stdin, WAV bytes on stdout")
    ap.add_argument("--piper-model", default=None,
                    help="Piper voice .onnx (default: $MESH_VOICE_PIPER_MODEL or models/piper/*.onnx)")
    ap.add_argument("--piper-bin", default=None, help="piper binary (default: venv/PATH)")
    ap.add_argument("--key-hex", default=None,
                    help="ed25519 seed as hex (overrides the key file; handy for deploy)")
    ap.add_argument("--layer2", action="store_true",
                    help="also answer Agent-Mesh-style calls: kind-1059 "
                         "relay signalling + MKD-20 discovery (nostr_layer2.py)")
    ap.add_argument("--relay", action="append", default=None,
                    help="relay URL (repeatable; default primal + nos.lol, "
                         "the Agent-Mesh defaults)")
    ap.add_argument("--no-announce", action="store_true",
                    help="with --layer2, do not publish MKD-20 discovery announcements")
    ap.add_argument("--nostr-key-hex", default=None,
                    help="secp256k1 secret for Layer 2 as hex (overrides "
                         "~/.config/mesh-voice/<bot>.nostr.key; must differ "
                         "from the Ed25519 seed)")
    ap.add_argument("--sid-id", default=os.environ.get("MESH_VOICE_SID_ID"),
                    help="SID id (sid_...) this endpoint stands for "
                         "(default: $MESH_VOICE_SID_ID)")
    ap.add_argument("--card-id", default=os.environ.get("MESH_VOICE_CARD_ID"),
                    help="CARD id (dna_...) of the acting card "
                         "(default: $MESH_VOICE_CARD_ID)")
    ap.add_argument("--card-acting-hash",
                    default=os.environ.get("MESH_VOICE_CARD_ACTING_HASH"),
                    help="CARD acting_hash over the 7 acting keys "
                         "(default: $MESH_VOICE_CARD_ACTING_HASH)")
    ap.add_argument("--require-identity", action="store_true",
                    default=env_flag("MESH_VOICE_REQUIRE_IDENTITY"),
                    help="refuse to serve unless the SID/CARD binding is "
                         "present and matches (fail closed)")
    ap.add_argument("--require-card", action="store_true",
                    default=env_flag("MESH_VOICE_REQUIRE_CARD"),
                    help="with --layer2, refuse callers that present no valid "
                         "Card Genesis (no media created on refusal)")
    ap.add_argument("--card-expiry-days", type=int, default=90,
                    help="validity of the endpoint's Card Genesis (default 90)")
    args = ap.parse_args()

    if args.key_hex:
        try:
            seed = bytes.fromhex(args.key_hex)
        except ValueError:
            sys.exit("bad --key-hex (expected 64 hex chars)")
        if len(seed) != 32:
            sys.exit("bad --key-hex (expected 32-byte seed)")
    else:
        key_path = os.path.join(CONFIG_DIR, f"{args.bot}.key")
        if not os.path.isfile(key_path):
            sys.exit(f"no key for bot '{args.bot}' at {key_path} "
                     f"(run gen_bot_qr.py first, or pass --key-hex)")
        with open(key_path, "rb") as f:
            seed = f.read()
        if len(seed) != 32:
            sys.exit("bad key file (expected 32-byte seed)")

    # -- identity binding (SID + CARD acting_hash), fail closed -----------
    identity = None
    if args.sid_id or args.card_id or args.card_acting_hash:
        if not (args.sid_id and args.card_acting_hash):
            sys.exit("identity: --sid-id and --card-acting-hash are required "
                     "together (a SID without its CARD acting_hash is not a "
                     "binding); refusing to serve")
        from card_genesis import validate_identity
        try:
            identity = validate_identity(args.sid_id, args.card_acting_hash,
                                         args.card_id or "")
        except CardError as e:
            sys.exit(f"identity: {e}; refusing to serve unbound")
    if args.require_identity and identity is None:
        sys.exit("identity: --require-identity needs MESH_VOICE_SID_ID and "
                 "MESH_VOICE_CARD_ACTING_HASH; refusing to serve unbound")
    if identity is not None:
        # The published manifest (QR) must agree with what we were started
        # with: a stale card is a refusal, not a warning.
        manifest_path = os.path.join(QR_DIR, f"{args.bot}-manifest.json")
        if os.path.isfile(manifest_path):
            with open(manifest_path) as f:
                manifest = json.load(f)
            try:
                verify_endpoint_identity(
                    manifest, sid_id=identity["sid_id"],
                    acting_hash=identity["acting_hash"],
                    card_id=identity["card_id"] or None)
            except ManifestError as e:
                sys.exit(f"identity: {e}; regenerate the manifest QR "
                         f"(gen_bot_qr.py --manifest --sid-id --acting-hash)")

    speech = None
    if args.speech:
        try:
            speech = SpeechPipeline(
                stt=make_stt(args.stt_backend, args.stt_cmd, args.whisper_model),
                agent=make_agent(args.agent_cmd),
                tts=make_tts(args.tts_backend, args.tts_cmd,
                             args.piper_model, args.piper_bin))
        except Exception as e:
            sys.exit(f"speech: {e}; refusing to serve without the requested engine")
        print(f"[{args.bot}] speech pipeline: stt={type(speech.stt).__name__} "
              f"agent={type(speech.agent).__name__} tts={type(speech.tts).__name__}",
              flush=True)
        # Fail closed instead of serving silent/deaf calls: in --speech mode
        # the declared engines must resolve, unless the operator explicitly
        # asked for a no-engine backend with --stt-backend/--tts-backend none.
        missing = []
        if isinstance(speech.tts, UnavailableTTS) and args.tts_backend != "none":
            missing.append(
                "no Piper voice model found in models/piper/ "
                "(download en_US-lessac-medium.onnx + .json, see SERVICE.md), "
                "espeak absent, no --tts-cmd")
        if isinstance(speech.stt, UnavailableSTT) and args.stt_backend != "none":
            missing.append(
                "faster-whisper not importable "
                "(./venv/bin/python -m pip install -r requirements-speech.txt)")
        if missing:
            sys.exit(f"speech: {'; '.join(missing)} "
                     f"(stt-backend={args.stt_backend} "
                     f"tts-backend={args.tts_backend}); refusing to serve")

    ep = VoiceEndpoint(args.bot, seed, args.bind, args.port,
                       args.ring_seconds, args.greeting, speech=speech)

    async def serve():
        tasks = [ep.run()]
        if args.layer2:
            from websockets.asyncio.client import connect as ws_connect
            if args.nostr_key_hex:
                try:
                    nostr_sk = bytes.fromhex(args.nostr_key_hex)
                except ValueError:
                    sys.exit("bad --nostr-key-hex (expected 64 hex chars)")
                if len(nostr_sk) != 32 or nostr_sk == seed:
                    sys.exit("bad --nostr-key-hex (32 bytes, must differ from Ed25519 seed)")
            else:
                nostr_sk = load_or_create_nostr_key(
                    os.path.join(CONFIG_DIR, f"{args.bot}.nostr.key"),
                    forbidden_seed=seed)
            relays = args.relay or ["wss://relay.primal.net", "wss://nos.lol"]
            sockets = set()

            async def send_event(event):
                for ws in list(sockets):
                    try:
                        await ws.send(json.dumps(["EVENT", event]))
                    except Exception:
                        pass

            def out_track_factory(pc):
                if ep.speech is not None:
                    track = QueuedAudioTrack()
                    if ep.greeting and os.path.isfile(ep.greeting):
                        asyncio.ensure_future(ep._pump_greeting(track))
                    return track
                if ep.greeting and os.path.isfile(ep.greeting):
                    try:
                        player = MediaPlayer(ep.greeting)
                        if player.audio:
                            pc.addTrack(player.audio)
                            player._voice_pc = pc
                            ep._players.append(player)
                    except Exception as e:
                        print(f"[{ep.bot}] layer2 greeting failed: {e}", flush=True)
                return None

            async def audio_handler(track, out_track):
                if ep.speech is not None:
                    await ep.on_speech_track(track, out_track)
                else:
                    await ep.on_audio_track(track)

            adapter_holder = [None]

            busy_channels = set()  # one agent/TTS run per call at a time

            async def handle_chat_text(text, channel):
                """Layer-2 chat -> speech pipeline -> spoken + text reply
                on the same call. Agent-Mesh chat is plain text on the
                `chat` data channel; JSON control objects stay control.

                Bounded on purpose: a caller's text is capped, and one
                reply per call runs at a time, so a peer cannot spawn
                unbounded agent/TTS work by pasting a flood.
                """
                if ep.speech is None:
                    print(f"[{ep.bot}] layer2 chat logged, no --speech "
                          f"pipeline to route it: {text!r}", flush=True)
                    return
                if len(text) > MAX_CHAT_CHARS:
                    print(f"[{ep.bot}] layer2 chat refused: {len(text)} chars "
                          f"(max {MAX_CHAT_CHARS})", flush=True)
                    text = text[:MAX_CHAT_CHARS]
                if channel in busy_channels:
                    print(f"[{ep.bot}] layer2 chat busy on this call, "
                          f"dropping: {text[:60]!r}", flush=True)
                    return
                busy_channels.add(channel)
                try:
                    await reply_on_channel(text, channel)
                finally:
                    busy_channels.discard(channel)

            async def reply_on_channel(text, channel):
                loop = asyncio.get_running_loop()
                result = await loop.run_in_executor(
                    None, ep.speech.process_text, text)
                print(f"[{ep.bot}] layer2 chat transcript: "
                      f"{result['transcript']!r}", flush=True)
                print(f"[{ep.bot}] layer2 chat reply: {result['reply']!r} "
                      f"spoken={result['spoken']}", flush=True)
                if result.get("tts_error"):
                    print(f"[{ep.bot}] layer2 chat tts unavailable: "
                          f"{result['tts_error']}", flush=True)
                if result["spoken"] and result["tts_wav"]:
                    ad = adapter_holder[0]
                    if ad is not None and not ad.enqueue_outbound(
                            out_frames_from_wav(result["tts_wav"]), channel):
                        print(f"[{ep.bot}] layer2 chat reply has no live call "
                              f"for this channel", flush=True)
                    try: os.unlink(result["tts_wav"])
                    except OSError: pass
                try:
                    if channel.readyState == "open":
                        channel.send(result["reply"])
                except Exception:
                    pass

            def data_handler(channel):
                @channel.on("message")
                def on_message(message):
                    if isinstance(message, bytes):
                        message = message.decode(errors="replace")
                    text = str(message).strip()
                    if not text:
                        return
                    if text.startswith("{"):
                        try:
                            o = json.loads(text)
                        except ValueError:
                            o = None
                        if isinstance(o, dict):
                            print(f"[{ep.bot}] layer2 datachannel: {o}",
                                  flush=True)
                            ad = adapter_holder[0]
                            if o.get("state_change") == "hangup" and ad is not None:
                                # end this caller's session only; another
                                # caller's call must keep running
                                ad.close_channel(channel)
                                return
                            otext = o.get("text") or o.get("message") or o.get("content")
                            if isinstance(otext, str) and otext.strip():
                                asyncio.ensure_future(
                                    handle_chat_text(otext.strip(), channel))
                            return  # other JSON control: logged only
                    print(f"[{ep.bot}] layer2 chat: {text!r}", flush=True)
                    asyncio.ensure_future(handle_chat_text(text, channel))

            # Card Genesis: our Ed25519 identity binds the secp256k1
            # signalling key, and (when configured) the SID/CARD it stands
            # for. It rides on every answer so a caller can authenticate us
            # before audio; with --require-card, callers must present one.
            our_card = None
            if identity is not None:
                try:
                    our_card = resolve_card(
                        ep.bot, seed, pubkey_hex(nostr_sk), relays, identity,
                        args.card_expiry_days)
                except CardError as e:
                    sys.exit(f"card: {e}; refusing to serve")
                print(f"[{ep.bot}] card genesis {card_label(our_card)} "
                      f"sid={identity['sid_id']} "
                      f"acting_hash={identity['acting_hash'][:16]}…",
                      flush=True)
            # Canonical binding record: our Ed25519 issuer key signs the
            # (sid_id, card_id, acting_hash) triple itself, so the fact does
            # not rest on a genesis signature that attests something else.
            our_binding = None
            if our_card is not None:
                try:
                    our_binding = resolve_binding(
                        our_card, seed, ep.bot,
                        expiry_days=args.card_expiry_days)
                except CardError as e:
                    sys.exit(f"identity binding: {e}; refusing to serve")
                print(f"[{ep.bot}] identity binding {our_binding['schema']} "
                      f"door={our_binding['door']} "
                      f"signer={our_binding['signer_pubkey']['value'][:16]}… "
                      f"pubkey={our_binding['pubkey']['alg']}/"
                      f"{our_binding['pubkey']['encoding']} "
                      f"issued={our_binding['issued_at']}",
                      flush=True)

            def card_check(card_obj, sender_pk):
                return verify_card(
                    card_obj, sender_pk=sender_pk,
                    protocol="meshenger-compat",
                    require_identity=(args.require_identity
                                      or identity is not None),
                    expected_sid_id=(identity or {}).get("sid_id"),
                    expected_acting_hash=(identity or {}).get("acting_hash"))

            adapter = Layer2CallEndpoint(
                ep.bot, nostr_sk, send_event,
                out_track_factory=out_track_factory,
                audio_handler=audio_handler, data_handler=data_handler,
                card=our_card, binding=our_binding,
                card_verifier=card_check if args.require_card else None)
            adapter_holder[0] = adapter
            print(f"[{ep.bot}] layer2 on: nostr_pub={adapter.pubkey} "
                  f"relays={relays} announce={not args.no_announce} "
                  f"require_card={args.require_card}", flush=True)

            async def announce_now():
                ev = build_announcement(nostr_sk, ep.bot, relays)
                await send_event(ev)

            async def relay_loop(url):
                backoff = 2.0
                sub = f"mv-{ep.bot}"
                answered = set()
                while True:
                    ws = None
                    try:
                        async with ws_connect(url, open_timeout=15) as ws:
                            sockets.add(ws)
                            backoff = 2.0
                            print(f"[{ep.bot}] layer2 relay connected {url}", flush=True)
                            # Match MAX_SIGNAL_AGE_S in nostr_layer2: older
                            # relay history is stale by definition and
                            # replayed offers there must not seize the
                            # endpoint on subscribe.
                            since = int(time.time()) - MAX_SIGNAL_AGE_S
                            await ws.send(json.dumps(
                                ["REQ", sub, {"kinds": [1059], "#p": [adapter.pubkey],
                                              "since": since}]))
                            if not args.no_announce:
                                ev = build_announcement(nostr_sk, ep.bot, relays)
                                await ws.send(json.dumps(["EVENT", ev]))
                            async for raw in ws:
                                try:
                                    msg = json.loads(raw)
                                except ValueError:
                                    continue
                                if msg[0] == "AUTH" and isinstance(msg[1], str):
                                    if msg[1] in answered:
                                        continue
                                    answered.add(msg[1])
                                    auth = build_auth_event(nostr_sk, url, msg[1])
                                    await ws.send(json.dumps(["AUTH", auth]))
                                elif msg[0] == "EVENT" and len(msg) > 2 and msg[1] == sub:
                                    asyncio.ensure_future(adapter.handle_event(msg[2]))
                    except asyncio.CancelledError:
                        raise
                    except Exception as e:
                        print(f"[{ep.bot}] layer2 relay {url} error: {e}", flush=True)
                    finally:
                        if ws is not None:
                            sockets.discard(ws)
                    await asyncio.sleep(backoff)
                    backoff = min(backoff * 1.5, 30.0)

            tasks.extend(relay_loop(u) for u in relays)
            if not args.no_announce:
                async def announce_loop():
                    while True:
                        await asyncio.sleep(60)
                        await announce_now()
                tasks.append(announce_loop())
        await asyncio.gather(*tasks)

    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
