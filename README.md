# mesh-voice — Meshenger-compatible voice endpoint for bots

A user scans the bot's QR code with the [Meshenger](https://github.com/meshenger-app/meshenger-android)
app, taps the bot contact, hits call — and talks to the agent. No accounts, no
servers, no internet: the app calls the bot's IP directly, exactly like
calling another Meshenger user.

## How it works

**QR code** (`gen_bot_qr.py`): encodes the exact contact JSON the Meshenger app
itself puts in QR codes — `{"name","public_key","addresses"}` — where the
public key is the bot's ed25519 identity and the addresses are the IPs the app
should call (TCP port 10001, `MainService.SERVER_PORT`). Each bot gets its own
keypair; the secret stays in `~/.config/mesh-voice/<bot>.key` (0600).

**Signaling** (`mesh_voice.py`): speaks the app's protocol byte-for-byte —
4-byte big-endian framing, `crypto_sign`+`crypto_box_seal` message crypto
(mirrors `Crypto.kt`), `ping`→`pong`, `call`→`ringing`→`connected`+SDP answer,
`keep_alive`, `dismissed`. The bot auto-answers; no human taps accept.

**Media**: standard WebRTC via aiortc. The app's SDP offer is answered, DTLS-SRTP
comes up, the user's audio arrives on an `audio` track, hangup arrives on the
`data` channel.

## Files

- `gen_bot_qr.py` — per-bot keypair + QR (`qr/<bot>.png`)
- `mesh_crypto.py` — Meshenger signaling crypto + framing (mirrors `Crypto.kt`, `PacketReader`/`PacketWriter`)
- `mesh_voice.py` — the endpoint: `--bot grok-bot --bind <tailnet-ip> [--port 10001] [--greeting greeting.mp3] [--speech ...]`
- `test_phone.py` — simulated Meshenger caller (aiortc + same crypto) for testing
- `speech_pipeline.py` — local speech pipeline: audio → STT → agent reply → TTS (pluggable backends, optional `--speech`)
- `test_pipeline.py` — offline smoke test for the speech pipeline (no models/network)
- `requirements.txt` / `requirements-speech.txt` — core deps / optional faster-whisper STT
- `mesh-voice.service` + `SERVICE.md` — persistent systemd service setup notes
- `venv/` — Python env (aiortc, pynacl, qrcode, pillow, numpy); create with `python3 -m venv venv && ./venv/bin/python -m pip install -r requirements.txt`

## Speech pipeline (local)

`speech_pipeline.py` turns an inbound utterance into a spoken reply:
audio frames are collected into utterances (silence-triggered, 16 kHz
mono), transcribed, answered, synthesized to WAV, and queued onto a
persistent outbound audio track. Enable it on the endpoint with
`--speech`; backends are commands/engines you choose:

- **STT**: `--stt-backend faster-whisper` (optional, `requirements-speech.txt`),
  `--stt-backend command --stt-cmd "<cmd> {file}"` (transcript on stdout), or
  `stub` for tests. Default `auto` uses faster-whisper if installed.
- **Agent**: `--agent-cmd "<cmd>"` (transcript on stdin, reply on stdout).
  Default is a local echo responder, so a bare `--speech` run is a loopback
  demo, not a brain.
- **TTS**: `--tts-backend espeak`, `--tts-backend command --tts-cmd "<cmd>"`
  (reply text on stdin, WAV bytes on stdout, e.g. a piper wrapper), or
  `tone` (test-only beep, not speech).
- Offline demo: `./venv/bin/python speech_pipeline.py --demo-text "hello" --tts-backend tone`

By default (no `--speech`) the endpoint keeps v1 behaviour: greeting MP3
only, inbound audio counted, not transcribed.

## Verified

- Full signaling handshake against the simulated caller: TCP connect →
  sealed `{"action":"call","offer"}` → `ringing` → `connected`+answer, with
  ed25519 mutual authentication (caller key checked on both ends). PASS.
- QR payload validated against the app's parser rules (`Contact.fromJSON`,
  `isValidName`, hex handling).
- 2026-12-12 loopback smoke on this host (venv + `requirements.txt`):
  `test_phone.py` PASS in both v1 greeting mode and `--speech` mode
  (signaling + WebRTC connected, greeting track added in v1; queued
  speech track in `--speech`). `test_pipeline.py` PASS 12/12 (utterance
  collection, stub STT → echo agent → tone TTS, command agent/TTS,
  16 kHz → 48 kHz frame conversion, queued track). Note: `test_phone.py`
  sends no microphone audio, so live utterance handling is covered by
  `test_pipeline.py` frame feeding, not by a real caller.

## Honest gaps

- **Real-phone/tailnet media unverified**: on loopback (127.0.0.1) ICE/DTLS
  completes and `test_phone.py` passes. A real Meshenger call over the
  tailnet (grokbot-box) is still the deploy-day check.
- **Speech backends not picked/installed on this host**: the pipeline is
  built locally, but no real STT/TTS/agent engine is wired in yet.
  faster-whisper is the STT pick (optional install); the previously noted
  `/opt/hatch/bin/tts` is not present on this host, so TTS is espeak,
  piper-via-command, or your `--tts-cmd`. The agent brain still needs a
  choice (`--agent-cmd`; DeepSeek via vault was noted for HelixMain).
- **Deploy blocked**: needs the Tailscale tunnel approval for grokbot-box
  (still not surfacing). When it opens: copy `mesh_voice.py`,
  `mesh_crypto.py`, the key, and run with `--bind 100.109.5.90`.

## Add a bot

```bash
./venv/bin/python gen_bot_qr.py --bot <id> --name "<Display Name>" --ip <tailnet-ip>
# hand the user qr/<id>.png to scan; run mesh_voice.py --bot <id> --bind <tailnet-ip>
```
