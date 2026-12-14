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

- `gen_bot_qr.py` — per-bot keypair + QR (`qr/<bot>.png`); `--manifest` also writes the signed contact-manifest QR/JSON (see below)
- `contact_manifest.py` — HELIX Contact Manifest v1: signed, expiring, offline-QR contact card (blueprint section J); `python contact_manifest.py <manifest.json>` verifies one
- `mesh_crypto.py` — Meshenger signaling crypto + framing (mirrors `Crypto.kt`, `PacketReader`/`PacketWriter`)
- `mesh_voice.py` — the endpoint: `--bot mesh-voice --bind <ip> [--port 10001] [--greeting greeting.mp3] [--speech ...]` (`--bind` defaults to `$MESH_VOICE_BIND` or `127.0.0.1`; use the tailnet IP only on the host that owns it, see SERVICE.md)
- `run-service.sh` — local detached runner (setsid/nohup + pidfile + log), no systemd needed: `./run-service.sh start|status|stop`
- `test_phone.py` — simulated Meshenger caller (aiortc + same crypto) for testing
- `speech_pipeline.py` — local speech pipeline: audio → STT → agent reply → TTS (pluggable backends, optional `--speech`)
- `test_pipeline.py` — offline smoke test for the speech pipeline (no models/network)
- `test_contact_manifest.py` — offline tests for the signed contact manifest and curve separation (no network)
- `test_external_caller.py` — external-caller interop: an independent aiortc/websocket caller (not `test_phone.py`) calls a real `mesh_voice.py` subprocess over loopback via a fake relay, completes spoken-reply audio -> hangup through the speech pipeline, and re-verifies the signed manifest QR
- `nostr_layer2.py` — Layer 2 (Agent-Mesh way): MKD-20 discovery + kind-1059/NIP-44 relay signalling + WebRTC call endpoint (separate secp256k1 key, see Access layers below)
- `test_layer2.py` — loopback proof for the Layer 2 door (Agent-Mesh wire shapes, no relay/network)
- `requirements.txt` / `requirements-speech.txt` — core deps / optional faster-whisper STT
- `mesh-voice.service` + `SERVICE.md` — persistent service notes: local runner on this host now, systemd unit on the host that owns the tailnet IP
- `venv/` — Python env (aiortc, pynacl, qrcode, pillow, numpy, websockets); create with `python3 -m venv venv && ./venv/bin/python -m pip install -r requirements.txt`

## Speech pipeline (local)

`speech_pipeline.py` turns an inbound utterance into a spoken reply:
audio frames are collected into utterances (silence-triggered, 16 kHz
mono), transcribed, answered, synthesized to WAV, and queued onto a
persistent outbound audio track. Enable it on the endpoint with
`--speech`; backends are commands/engines you choose:

- **STT**: faster-whisper `tiny` by default (`--stt-backend auto`, needs
  `requirements-speech.txt`); `--stt-backend command --stt-cmd "<cmd> {file}"`
  (transcript on stdout) or `stub` for tests stay behind flags.
- **Agent**: `--agent-cmd "<cmd>"` (transcript on stdin, reply on stdout).
  Default is the documented local command `local_agent.py` (deterministic
  local intents + echo, no hosted LLM); swap `--agent-cmd` for a real brain.
- **TTS**: Piper by default (`--tts-backend auto` finds the venv `piper`
  binary + `models/piper/*.onnx`, see SERVICE.md); `--tts-backend espeak`,
  `--tts-backend command --tts-cmd "<cmd>"` (reply text on stdin, WAV bytes
  on stdout), or `tone` (test-only beep, not speech) stay behind flags.
- Offline demo: `./venv/bin/python speech_pipeline.py --demo-text "hello" --tts-backend tone`

By default (no `--speech`) the endpoint keeps v1 behaviour: greeting MP3
only, inbound audio counted, not transcribed.

## Access layers (Layer 2: Agent-Mesh way)

Three doors, one bot: (1) Meshenger QR/TCP above, (2) this section,
(3) SIP elsewhere (not in this repo). Layer 2 needs no website QR and
no SIP: a peer discovers this bot the Agent-Mesh way and calls it
over a Nostr relay.

```bash
./venv/bin/python mesh_voice.py --bot <id> --bind 127.0.0.1 --speech --layer2
# relays: --relay wss://... (repeatable; default primal + nos.lol)
# stop announcements with --no-announce; key: --nostr-key-hex or
# ~/.config/mesh-voice/<bot>.nostr.key (auto-created, separate secret)
```

- **Discovery (MKD-20):** publishes/verifies ephemeral kind-22242
  announcements (tag `d=agent-mesh-nearby-v1`, relays only, no IPs),
  same shape Agent-Mesh validates.
- **Signalling:** subscribes `kinds:[1059], #p:<own pubkey>`, answers
  NIP-42 AUTH, verifies outer (and NIP-17 seal) signatures before
  decrypting, then handles `{type:call_id...}` payloads: `offer`
  auto-answered, trickled `ice` accepted (buffered if it races ahead
  of the offer), same-`call_id` second `offer` answered in place
  (voice-to-video renegotiation), `hangup` closes. Media is WebRTC;
  with `--speech` the same STT -> agent -> TTS pipeline answers, and
  the Meshenger TCP door keeps working in the same process.
- **Identity separation:** the Layer 2 key is secp256k1 x-only, in
  its own file, never derived from or equal to the Ed25519 seed
  (loading refuses that); the signed manifest still binds the two
  curves explicitly. Identity/context behind the door is unchanged.
- **aiortc limit:** aiortc has no trickle-ICE event, so the answer
  waits for gathering to complete (SDP carries candidates) instead
  of trickling out; incoming trickle is fully handled. Inbound video
  is drained/discarded (no camera/avatar track on this door), and
  Live-relay hardening: signals older than 120 s (wrapper
  `created_at`) are dropped as stale, duplicate events/offers
  (same event id, or same call+peer+sdp via a second relay) are
  answered once, pre-offer ICE is scoped to its call, and a call
  whose peer never connects (30 s) or stays disconnected (15 s)
  is reaped so busy state clears — a replayed offer on subscribe
  can no longer wedge later real calls.
  `chat` data-channel text is routed through the speech pipeline
  (`SpeechPipeline.process_text`): the agent reply is queued as
  spoken audio on the same call and also sent back as text on the
  channel (needs `--speech`; without it chat is logged only, and
  the Meshenger door's data channel stays log/hangup-only).

Verified 2026-12-13: `test_layer2.py` PASS 27/27 (official NIP-44
vector; kind-1059 roundtrip; Agent-Mesh-shaped loopback call with
pre-offer trickle, audio, chat, renegotiation, hangup; tamper and
curve-separation checks). The Python crypto was also cross-checked
both directions against Agent-Mesh's shipped `nostr-tools` (node):
JS-built kind-1059 events decrypt in Python and Python-built events
verify/decrypt in JS, as do MKD-20 announcements. A live smoke
connected to primal + nos.lol and stayed subscribed (`--no-announce`,
port 10002). Not yet proven: a real Agent-Mesh browser client calling
this runtime over a live relay (needs that client), and the physical
Meshenger phone LAN proof (blocked-physical, own item).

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
- 2026-12-13 external-caller interop (`test_external_caller.py`, PASS
  12/12): a caller that is not mesh-voice/test_phone initiates a
  Layer-2 call to a real service subprocess over loopback (fake
  relay, StubSTT -> local agent -> ToneTTS), receives non-silent
  spoken-reply audio, and hangs up; the signed manifest QR is
  regenerated and verifies. This proof found and fixed a real
  defect: `QueuedAudioTrack` frames carried no `pts`, crashing
  aiortc's Opus encoder and silently killing outbound audio —
  frames are now timestamp-stamped in `speech_pipeline.py`.
- 2026-12-12 real-engine smoke (`test_real_smoke.py`): Piper spoke a test
  sentence -> faster-whisper `tiny` transcribed it -> `local_agent.py`
  replied -> Piper spoke the reply. PASS. Versions: faster-whisper 1.2.1,
  piper-tts 1.9.1, voice en_US-lessac-medium.

## Honest gaps

- **Real-phone/tailnet media unverified**: on loopback (127.0.0.1) ICE/DTLS
  completes and `test_phone.py` passes. A real Meshenger call over the
  tailnet is still the deploy-day check. Deploy target is this host
  (cue-51e0c7edd107, tailnet 100.68.40.50), not grokbot-box, which shows
  offline last seen 45d ago (external fact, not a code gap).
- **Speech is real but the brain is local-only**: STT/TTS defaults are the
  real faster-whisper/Piper engines above. The agent defaults to
  `local_agent.py`; wire a real brain with `--agent-cmd`. There is no
  espeak on this host and `/opt/hatch/bin/tts` is absent; both remain
  optional fallbacks.
- **Service: systemd/tailnet still blocked here, local runner works**: the systemd user
  manager is unreachable in this namespace and 100.68.40.50 is not
  assignable from it (`Errno 99`), although `tailscale ip` reports
  it. Two paths (see SERVICE.md): (A) this host now, `./run-service.sh`
  on loopback, proven 2026-12-12 (started pid 3287784,
  `test_phone.py` PASS against the running process, then stopped
  cleanly); (B) proper host, `systemctl --user enable --now
  mesh-voice.service` binding 100.68.40.50:10001.

## Add a bot

```bash
./venv/bin/python gen_bot_qr.py --bot <id> --name "<Display Name>" --ip <tailnet-ip>
# hand the user qr/<id>.png to scan; run mesh_voice.py --bot <id> --bind <tailnet-ip>
```

## Signed contact manifest (blueprint section J)

`gen_bot_qr.py --manifest` additionally writes `qr/<bot>-manifest.png` +
`qr/<bot>-manifest.json`: a signed HELIX Contact Manifest v1 (version,
agent_id, name, owner/tenant, card_id + acting_hash, expiry, issuer pubkey +
signature, key bindings, transports, voice/video abilities). The offline QR
payload is `helix-contact-manifest:v1:<base64url>` — separate from, and never
replacing, the legacy Meshenger QR (`{"name","public_key","addresses"}`, which
the Meshenger app parses exactly; unchanged).

**Curve separation (J08/J12):** the manifest issuer is the bot's Meshenger
**Ed25519** key. A Nostr key is **secp256k1** and is only ever *bound* when
supplied externally (`--nostr-pubkey <x-only hex>`) as its own binding entry —
never derived from or converted from the Ed25519 seed. Verification fails
closed on: bad signature, expired manifest, wrong issuer curve, a binding
whose protocol/curve pair mismatches (`meshenger`↔`ed25519`,
`nostr`↔`secp256k1`), the same pubkey bytes under two curves, a bad binding
proof, non-IP meshenger addresses, non-https discovery URLs, secret fields,
or capabilities beyond `contact_discovery` (a scan grants no purchase or
other authority). A binding proof is the issuer's Ed25519 signature over the
binding statement; for an external Nostr key it proves the issuer *claims*
that key for this agent_id — it does not prove possession of the Nostr secret.

```bash
./venv/bin/python gen_bot_qr.py --bot mesh-voice --name "Mesh Voice" --ip 127.0.0.1 \
  --manifest [--nostr-pubkey <secp256k1 x-only hex>] [--relay wss://...]
./venv/bin/python test_contact_manifest.py   # 19 checks, offline
```

Honest gap: the real-device LAN proof (T06/T10 — a physical Meshenger phone
calling this endpoint WAN-free on a LAN) is still unverified; it needs a
physical phone + LAN setup. Loopback `test_phone.py` remains the local proof.
