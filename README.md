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
  NIP-42 AUTH, verifies the outer signature **and** unwraps inbound
  **3-layer NIP-17 gift wraps** (kind 1059 throwaway key -> kind 13 seal
  -> kind 14 rumor, sender taken from the seal, never the wrap key),
  then handles `{type:call_id...}` payloads: `offer`
  auto-answered, trickled `ice` accepted (buffered if it races ahead
  of the offer), same-`call_id` second `offer` answered in place
  (voice-to-video renegotiation), `hangup` closes. Media is WebRTC;
  with `--speech` the same STT -> agent -> TTS pipeline answers, and
  the Meshenger TCP door keeps working in the same process.
- **Identity separation:** the Layer 2 key is secp256k1 x-only, in
  its own file, never derived from or equal to the Ed25519 seed
  (loading refuses that); the signed manifest still binds the two
  curves explicitly. Identity/context behind the door is unchanged.
- **Card Genesis (shared mesh adapter handshake):** this endpoint
  Ed25519-issues a signed card (fingerprint = sha256 of the canonical
  body, signature over that digest, secp256k1 signalling key bound
  with its own proof) and puts it on every `answer` payload in the
  adapter's `card` field, with `caps` beside it. With
  `--require-card`, a caller that presents no valid card is refused
  before any media object exists. Byte-exact with Agent-Mesh's
  `src/services/mesh/card.ts`: either side recomputes the other's
  fingerprint.
- **Several callers at once:** each `(call_id, pubkey)` is its own
  session with its own pc, outbound track and data channel (up to 4
  live calls). A reply is bound to a channel, so one caller never
  hears another's answer; an unaddressed reply is refused rather than
  broadcast. A dropped caller may resume the same session within 60 s
  (same `call_id`, new SDP); the dead call's queued audio is counted
  and discarded, never replayed.
- **aiortc limit:** aiortc has no trickle-ICE event, so the answer
  waits for gathering to complete (SDP carries candidates) instead
  of trickling out; incoming trickle is fully handled. Inbound video
  is drained/discarded (no camera/avatar track on this door), and
  Live-relay hardening: signals older than 180 s (wrapper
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

Verified 2026-12-14 (WAVE 2): `test_nip17_wrap.py` PASS 13/13 — a fixture
built by Agent-Mesh's own `buildNip17SignalEvent()` unwraps here to the exact
offer with the caller (not the throwaway wrap key) as sender; a wrapped offer
is answered end-to-end while our outbound stays 1-layer; tampered/damaged/
mismatched layers and a 600 s stale wrap are refused, a 170 s one accepted
(their jitter is up to 120 s, so the window moved to 180 s in both the check
and the relay `REQ since`). Also `test_layer2.py` PASS 51/51 (adds: reconnect inside
the grace window resumes one session with no stale audio, replayed old
offers ignored, two simultaneous callers as two isolated sessions with no
audio bleed, one caller's hangup not ending the other's call) and
`test_card_genesis.py` PASS 25/25 (card accept + missing/tampered/
mismatched-binding refusals, each proven to create no media).

Earlier, 2026-12-13: `test_layer2.py` PASS 27/27 (official NIP-44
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

## Canonical identity binding record (helix.agent-identity-binding/1)

The SID/CARD fields above are signed *into the genesis*, which means that
signature attests the genesis, not the `(sid_id, card_id, acting_hash)` fact.
The same triple therefore also gets its own signed record, byte-compatible
with OMO's `agent-os/contracts/agent-identity-binding.json` (commit `9cf5108`),
so the browser, mesh and telephone doors can verify one shape:

```json
{"schema":"helix.agent-identity-binding/1","sid_id":"sid_mesh-voice-bot",
 "card_id":"dna_meshvoice0001","card_hash":"<bare 64 hex, the card's bytes>",
 "acting_hash":"<bare 64 hex>",
 "pubkey":{"alg":"ed25519","encoding":"hex","value":"<door key>"},
 "door":"mesh","issued_at":1797229090,"expires_at":1805005090,
 "signer_pubkey":{"alg":"ed25519","encoding":"hex","value":"<ed25519 hex>"},
 "signature":"<128 hex>",
 "carrier":{"kind":"card-genesis","ref":"<card fp prefix>"}}
```

- **Signed bytes:** the record minus `signature` and `carrier`, JSON keys
  sorted at every level, compact, UTF-8. Timestamps are **integer unix
  seconds**, not RFC 3339 strings: an instant has to have one spelling inside
  a signed body (OMO amendment after agent-phone `f54d536`). Every key,
  including `signer_pubkey`, is a `{alg, encoding, value}` object.
- **`card_hash` vs `acting_hash`:** `card_hash` pins the card's exact bytes
  (optional), `acting_hash` is the seven acting keys that decide authority, and
  `card_id` only names the card. A bookkeeping edit changes the first, not the
  second. OMO's own three fixtures verify
  against this code, and our records verify against their canonicaliser.
- **Which key signs:** `signer_pubkey` is the endpoint's Ed25519 issuer key,
  the same key as `card.identity` (the Meshenger Door-1 device key). The Nostr
  secp256k1 key stays bound *separately* inside the genesis `bindings[]` and
  never signs the record; the two curves are never derived from each other. A
  verifier pins `signer_pubkey` from the card/provisioning, never from the
  record it is validating; a provisioned company key can sign instead
  (`build_binding_record(..., signer_seed=...)`), and then only the pin is
  trusted.
- **Where it travels:** beside the card on the Layer-2 answer (`binding`), in
  `qr/<bot>-binding.png` + `.json`, and optionally inside a manifest as
  `identity_binding`. The full card plus this record overflow one QR, so the
  card and the record each get their own, as the card already did.
- **Either carrier is accepted:** a reader may verify the record, or the
  genesis's own signed identity fields. Both are cross-checked against the
  card's triple; a record that names another card, SID or acting_hash is
  refused, and so is a card with no signed triple at all.
- **Refused, in this order:** unknown schema, shape/extra fields, signature
  against the pinned signer, acting_hash mismatch with the card, wrong door,
  expiry/future-dated, disagreement with the card. Nothing about the card or
  media changes on a refusal.

Test: `./venv/bin/python test_identity_binding.py` (44 checks, includes OMO's
own fixtures and the refusal set).

## Identity binding: SID + CARD acting_hash (WAVE 1, section 7B)

A mesh-voice endpoint can be pinned to the character it stands for: a **SID
id** (`sid_...`) and the **CARD acting_hash** (sha256 over the card's seven
acting keys). Both are signed into the endpoint's Card Genesis binding and
into the contact manifest, so neither can be edited without breaking a
signature.

```bash
# build the card + manifest QR for this character (one-time, per bot)
./venv/bin/python gen_bot_qr.py --bot mesh-voice --name "Mesh Voice" \
  --ip <tailnet-ip> --manifest --relay wss://relay.primal.net \
  --sid-id sid_mesh-voice-bot --card-id dna_meshvoice0001 \
  --acting-hash <64 hex sha256>

# serve it: fail closed if the SID/CARD reference is missing or stale
MESH_VOICE_SID_ID=sid_mesh-voice-bot \
MESH_VOICE_CARD_ID=dna_meshvoice0001 \
MESH_VOICE_CARD_ACTING_HASH=<64 hex> \
MESH_VOICE_REQUIRE_IDENTITY=1 MESH_VOICE_LAYER2=1 ./run-service.sh start
# optional, stricter: refuse callers that present no valid card
MESH_VOICE_REQUIRE_CARD=1
```

Refusals (all fail closed, before any media):
- `--sid-id` without `--card-acting-hash` (half a reference) → no start;
- `--require-identity` with no reference → no start;
- a published `qr/<bot>-manifest.json` whose SID/CARD differs from the
  configured one → no start (regenerate the QR);
- a caller card whose body was tampered (fingerprint), whose binding lacks a
  SID/CARD when identity is required, or that claims *this* endpoint's key
  with another character's SID/CARD → no pc, no answer, no session.

The card is written to `qr/<bot>-card.png` + `qr/<bot>-card.json` (payload
prefix `helix-card-genesis:v1:`); the manifest QR keeps only its fingerprint
(`card_fingerprint`) because a full card beside the manifest exceeds QR
version 40. Both files verify offline.

```bash
./venv/bin/python test_card_genesis.py   # 25 checks: byte parity, accept, 3 refusals, QR pinning
```
