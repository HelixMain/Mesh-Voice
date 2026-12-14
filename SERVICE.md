# Persistent service notes for mesh-voice

Reality-checked 2026-12-12 on this host (cue-51e0c7edd107, tailnet
100.68.40.50). Deploy target is THIS host bound to its tailnet address
only. grokbot-box (bino-grokbot-box, 100.116.93.127) is offline, last
seen 45d ago: that is an external fact, not a code gap, and nothing here
deploys to it.

## Engines (chosen defaults, installed in the project venv)

| Stage | Default engine | Version / model |
|---|---|---|
| STT | faster-whisper, local | 1.2.1, model `tiny` (Systran, downloaded to the HF cache on first use) |
| TTS | Piper, local neural voice | piper-tts 1.9.1 (`venv/bin/piper`), voice `en_US-lessac-medium` 22050 Hz in `models/piper/` (gitignored, ~61 MB) |
| Agent | documented local command | `./venv/bin/python local_agent.py` (stdin transcript -> stdout reply; deterministic local intents + echo, no hosted LLM) |

Pinned in `requirements-speech.txt`:
`faster-whisper==1.2.1`, `piper-tts==1.9.1` (pulls onnxruntime 1.32.0,
ctranslate2 4.9.3). Espeak/command TTS and stub/tone test backends stay
available behind `--tts-backend`/`--stt-backend` flags; `auto` now
resolves to faster-whisper -> Piper, and the agent defaults to
`local_agent.py`. Note: faster-whisper 1.2.1's own file decode passes a
`metadata_errors` kwarg that current av rejects, so `FasterWhisperSTT`
decodes audio to a 16 kHz float array itself before transcribing.

Download the Piper voice (one time, needs network):

```bash
mkdir -p models/piper
curl -fLO https://huggingface.co/rhasspy/piper-voices/resolve/main/en/en_US/lessac/medium/en_US-lessac-medium.onnx
curl -fLO https://huggingface.co/rhasspy/piper-voices/resolve/main/en/en_US/lessac/medium/en_US-lessac-medium.onnx.json
# (move the two files into models/piper/ if downloaded elsewhere)
```

## This host's bot identity

```bash
./venv/bin/python gen_bot_qr.py --bot mesh-voice --name "Mesh Voice" --ip 100.68.40.50
# WARNING: if the endpoint runs with --require-identity, regenerating the
# manifest must carry --sid-id/--acting-hash (see Identity binding below):
# an identity-less regen used to silently replace the identity-bound
# manifest and the service then refused to restart. gen_bot_qr.py now
# refuses that overwrite (section 14 finding, 2026-12-14).
# key: ~/.config/mesh-voice/mesh-voice.key (mode 0600, already generated)
# QR:  qr/mesh-voice.png (scan with Meshenger to add the contact)
```

## Two ways to run it

**Bind is configurable.** `--bind` now defaults to `$MESH_VOICE_BIND`
or `127.0.0.1` (safe loopback default). Pass `--bind 100.68.40.50`
only on the host whose network namespace actually owns that tailnet
address.

**Path A (this host, now): local runner, no systemd.**
`run-service.sh` starts `mesh_voice.py --bot mesh-voice --speech`
detached via `setsid nohup`, with a pidfile and log:

```bash
./run-service.sh start    # env: MESH_VOICE_BIND (default 127.0.0.1),
                          # MESH_VOICE_PORT (10001), MESH_VOICE_BOT,
                          # MESH_VOICE_LOG, MESH_VOICE_PIDFILE,
                          # MESH_VOICE_LAYER2=1, MESH_VOICE_SID_ID,
                          # MESH_VOICE_CARD_ID, MESH_VOICE_CARD_ACTING_HASH,
                          # MESH_VOICE_REQUIRE_IDENTITY=1,
                          # MESH_VOICE_REQUIRE_CARD=1
./run-service.sh status   # pid + listening line from the log
./run-service.sh stop     # SIGTERM via pidfile, then SIGKILL
# log:    <repo>/mesh-voice.log
# pidfile:<repo>/mesh-voice.pid
```

**Path B (proper host): systemd unit.** On the host that owns the
tailnet IP, use `mesh-voice.service` as below:
`systemctl --user enable --now mesh-voice.service`.

## Service unit (proper host, tailnet bind only)

`mesh-voice.service` in this repo is a systemd *user* unit already
pointing at this checkout and this host: `--bot mesh-voice --bind
100.68.40.50 --greeting <checkout>/greeting.mp3 --speech` (real-engine
defaults). An installed copy lives at
`~/.config/systemd/user/mesh-voice.service`.

Intended start (on a host shell with a working systemd user manager):

```bash
systemctl --user daemon-reload
systemctl --user enable --now mesh-voice.service
systemctl --user status mesh-voice.service
journalctl --user -u mesh-voice -f
loginctl enable-linger "$USER"   # optional: keep it after logout
```

### Exercised 2026-12-12: two environment blockers, stated exactly

1. **systemd user manager unavailable in this agent environment:**
   `systemctl --user daemon-reload` -> "Reload daemon failed: Process
   org.freedesktop.systemd1 exited with status 1"; `enable --now` ->
   "Failed to enable unit: Process org.freedesktop.systemd1 exited with
   status 1". The unit file is installed and syntactically in place, but
   cannot be enabled/started from here. No sudo/root workaround attempted.
2. **Tailnet IP not bindable from this network namespace:**
   `tailscale ip -4` reports 100.68.40.50 and `tailscale status` shows
   this host, but there is no `tailscale0` interface in this namespace
   (`ip addr` shows only eth0 169.254.0.21/30), and binding fails:
   `OSError: [Errno 99] Cannot assign requested address` /
   `could not bind on any address out of [('100.68.40.50', 10001)]`.
   So the unit's ExecStart cannot succeed from the agent environment;
   it should run in the host network namespace where Tailscale assigns
   the address. Tailscale also reports a network health warning.

### Runner proof 2026-12-12 (Path A, this host)

`./run-service.sh start` -> `started pid 3287784 listening on
127.0.0.1:10001`; `ps` showed that pid as its own session leader
(detached, parent init) running
`mesh_voice.py --bot mesh-voice --bind 127.0.0.1 --port 10001
--greeting greeting.mp3 --speech`, and `ss` showed
`LISTEN 127.0.0.1:10001` owned by it. Against that running process:
`test_phone.py` PASS (exit 0, full signaling + WebRTC), and
`./run-service.sh status` still reported it running afterwards.
`test_pipeline.py` PASS 12/12 and `test_real_smoke.py` PASS in the
same session. Stopped cleanly afterwards with `./run-service.sh stop`
(not left running as a fake tailnet service); restart any time with
`./run-service.sh start`.

### What was exercised instead (same command, loopback bind)

The identical endpoint command with `--bind 127.0.0.1` (bot `mesh-voice`,
key file, `--speech` with default real backends) starts with
`stt=FasterWhisperSTT agent=CommandAgent(local_agent.py) tts=PiperTTS`
and passes `test_phone.py` (PASS, exit 0).


## Layer 2 (`--layer2`, Agent-Mesh way)

Optional second door in the same process (see README "Access
layers"): `--layer2 [--relay wss://...] [--no-announce]
[--nostr-key-hex ...]`. It uses its own secp256k1 key file
`~/.config/mesh-voice/<bot>.nostr.key` (auto-created 0600, never the
Ed25519 seed), subscribes kind-1059 on primal + nos.lol by default,
publishes MKD-20 announcements unless `--no-announce`, and answers
with the same speech pipeline when `--speech` is set. Enable it in
the local runner with `MESH_VOICE_LAYER2=1 ./run-service.sh start`.
Live smoke 2026-12-13 (port 10002, `--no-announce`): connected to
both default relays and stayed subscribed; loopback call proof is
`test_layer2.py` PASS 19/19. A real Agent-Mesh browser -> this
runtime call over a live relay is not yet exercised.

## Identity binding (SID + CARD) and Card Genesis

The endpoint can be pinned to one character. Set `MESH_VOICE_SID_ID` and
`MESH_VOICE_CARD_ACTING_HASH` (plus `MESH_VOICE_CARD_ID` when known) and
add `MESH_VOICE_REQUIRE_IDENTITY=1` to refuse serving without them. On
startup the process:

1. validates the SID id (`^sid_[a-z0-9][a-z0-9-]*$`) and the acting_hash
   (64 hex sha256, `sha256:` prefix accepted and normalised);
2. if `qr/<bot>-manifest.json` exists, refuses to start when its SID/CARD
   differ from the configured ones (a stale published card is a refusal);
3. Ed25519-issues its Card Genesis — or, when `qr/<bot>-card.json` still
   verifies for this bot, key and SID/CARD, **serves that published card**, so
   a caller that pinned the QR fingerprint is not surprised by a new
   `issued_at` (fingerprint + signature over the
   canonical body, secp256k1 signalling key bound by its own proof, SID and
   acting_hash signed into the binding) and logs
   `card genesis meshenger-compat/ed25519/<id>… fp=<fp>… sid=… acting_hash=…`;
4. puts that card on every Layer-2 `answer` (`card` + `caps` fields of the
   shared adapter payload).

`MESH_VOICE_REQUIRE_CARD=1` additionally refuses callers that present no
valid card, before any pc or media object exists. Off by default so the
current Agent-Mesh client (which does not yet send a card on its offer)
still gets answered.

Regenerate the published card/manifest whenever the SID, the CARD or the
Nostr key changes, then restart:

```bash
./venv/bin/python gen_bot_qr.py --bot mesh-voice --name "Mesh Voice" \
  --ip <ip> --manifest --relay wss://relay.primal.net \
  --sid-id <sid_...> --card-id <dna_...> --acting-hash <64 hex>
# writes qr/<bot>-manifest.{png,json} and qr/<bot>-card.{png,json}
```

## Verify

```bash
./venv/bin/python test_pipeline.py      # offline stub gate: PASS 12/12
./venv/bin/python test_real_smoke.py    # Piper -> whisper tiny -> local agent -> Piper
./venv/bin/python test_phone.py --bot-pubkey <bot pubkey> --host 127.0.0.1
./venv/bin/python test_layer2.py         # 51 checks: call, stale, reconnect, multi-peer
./venv/bin/python test_card_genesis.py   # 25 checks: card accept, refusals, QR pinning
./venv/bin/python test_nip17_wrap.py     # 13 checks: inbound 3-layer NIP-17 unwrap
./venv/bin/python test_identity_binding.py  # 44 checks with OMO fixtures (35 + 1 skip clean); helix.agent-identity-binding/1 (amended)
./venv/bin/python test_deploy_recovery.py  # 20 checks: section 14 named fail-closed refusals + kill/restart
./venv/bin/python test_contact_manifest.py  # 26 checks: manifest + identity binding
# phone: Meshenger contact "Mesh Voice" online -> Call -> greeting, then speak
```

Real-engine smoke result 2026-12-12: caller sentence spoken by Piper,
transcribed by faster-whisper tiny as "Hello, mesh voice. This is a
real engine test.", local agent replied, Piper spoke the reply
(22050 Hz mono WAV). `test_phone.py` sends no microphone audio, so live
caller speech into `on_speech_track()` is covered by feeding synthetic
frames (`test_pipeline.py`) plus the real-engine file round trip, not
yet by a human phone call over the tailnet.

## Update / rollback

```bash
git pull
./venv/bin/python -m pip install -r requirements.txt -r requirements-speech.txt
systemctl --user restart mesh-voice.service
```

Rollback: `git checkout <previous-commit>` + restart. No state outside
the key file, QR, piper model, and HF whisper cache.
