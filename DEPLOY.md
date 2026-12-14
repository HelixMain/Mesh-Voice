# Deploying the Meshenger voice endpoint on this host

Target: this host (cue-51e0c7edd107), bound to its tailnet address
100.68.40.50 only. grokbot-box is offline (last seen 45d ago) and is
not the deploy target. See SERVICE.md for the persistent user-service
setup and two environment blockers found 2026-12-12 (no systemd user
manager and no assignable tailnet IP inside the agent environment);
the loopback commands below were exercised successfully.

## 0. Deployment facts — ports, protocols, reachability (measured)

Every row was measured on the running process on 2026-12-14 (`ss -ltnp`,
`ss -unap`, `ss -tnp` filtered by the service pid), not assumed:

| What | Protocol / port | Bound to | Who must reach it |
|---|---|---|---|
| Meshenger door (Door 1) | **TCP 10001** (`--bind`, `--port`) | `127.0.0.1:10001` in this environment; `100.68.40.50:10001` on the host that owns the tailnet IP | the Meshenger phone app: same LAN, or same tailnet. This is the only socket the app dials |
| WebRTC media | **UDP, ephemeral** (OS-assigned, e.g. `169.254.0.21:59612` during a call) | the same address as `--bind` | the call peer, peer-to-peer. aiortc opens one UDP socket per call and closes it with the call; there is **no fixed media port range** and no TURN/STUN configured (host candidates only), so both ends must be mutually reachable |
| Layer 2 signalling (outbound) | **TCP 443 / WSS** to `wss://relay.primal.net`, `wss://nos.lol` | any local address (here `169.254.0.21:ephemeral`) | us → relay only. Nothing listens for this; we subscribe and authenticate (NIP-42) |
| Layer 2 media | UDP, ephemeral, same as above | same address | the remote peer, peer-to-peer |
| Card / manifest QR | none | file on disk (`qr/`) | scanned offline, no network |
| STT model download | TCP 443 to the Hugging Face host, first run only | — | outbound only |
| HTTP / dashboard / metrics | **none** | — | nothing exposes HTTP; do not expect a web port |

Consequences worth stating once:

- The Meshenger app needs **exactly one reachable port** (TCP 10001). Media
  then flows UDP between phone and host, so a NAT between them needs the
  peer-to-peer path to work; without TURN that is the limit (same LAN or same
  tailnet).
- In this agent environment only `127.0.0.1` and a link-local address exist
  (`tailscale ip` reports 100.68.40.50 but `ip addr` does not), so the service
  runs loopback here and the app cannot reach it from a phone. On the proper
  host the same commands with `--bind 100.68.40.50` are the deployment.
- Layer 2 needs **no inbound port at all**: the relay connection is outbound.

## 1. Get the code

```bash
git clone https://github.com/cryptonomicsed-byte/mesh-voice.git
cd mesh-voice
```

## 2. Install dependencies

```bash
python3 -m venv venv                       # may need the python3-venv package
./venv/bin/python -m pip install -r requirements.txt
# optional real speech-to-text:
./venv/bin/python -m pip install -r requirements-speech.txt
```

Piper (piper-tts) ships in `requirements-speech.txt`, but its voice
model does not: download `en_US-lessac-medium.onnx` (+ `.onnx.json`)
into `models/piper/` (commands in SERVICE.md). Espeak is not installed
on this host and `/opt/hatch/bin/tts` is absent; both remain optional
fallbacks behind `--tts-backend`.

## 3. Start the endpoint (commands below were run once, output quoted)

Identity is required for a real deployment: the endpoint refuses to start if
the SID/CARD reference is missing or does not match the published manifest,
and it puts the resulting Card Genesis on every Layer-2 answer.

```bash
export MESH_VOICE_LAYER2=1
export MESH_VOICE_SID_ID=sid_mesh-voice-bot            # sid_...
export MESH_VOICE_CARD_ID=dna_meshvoice0001            # dna_..., optional
export MESH_VOICE_CARD_ACTING_HASH=$(printf 'a1%.0s' {1..32})   # 64 hex
export MESH_VOICE_REQUIRE_IDENTITY=1
# optional, stricter: MESH_VOICE_REQUIRE_CARD=1 (cards mandatory)
./run-service.sh start
```

Exercised here on 2026-12-14 (loopback bind, all four env vars set):

```
$ ./run-service.sh start
started pid 3713413 listening on 127.0.0.1:10001 log=.../mesh-voice.log pidfile=.../mesh-voice.pid

$ ./run-service.sh status
running pid 3713413 bind=127.0.0.1 port=10001 log=.../mesh-voice.log
[mesh-voice] speech pipeline: stt=FasterWhisperSTT agent=CommandAgent tts=PiperTTS

$ ss -ltnp | grep 10001
LISTEN 0 100 127.0.0.1:10001 0.0.0.0:* users:(("python",pid=3713413,fd=8))

$ grep 'card genesis' mesh-voice.log | tail -1
[mesh-voice] card genesis meshenger-compat/ed25519/455670ba8b4b… fp=ee9277f0… sid=sid_mesh-voice-bot acting_hash=a1a1a1a1a1a1a1a1…
```

`./run-service.sh stop` stops it via the pidfile; `start` is idempotent (it
prints `already running pid …`). Without the env vars the same command starts
a discovery-only endpoint (no identity binding, no card on answers) — fine for
a lab, not for a deployment.

On a host that owns the tailnet IP, add `MESH_VOICE_BIND=100.68.40.50` (or the
equivalent `--bind` in the systemd unit) and open **TCP 10001** there.

Note on order: `test_external_caller.py` regenerates
`qr/<bot>-manifest.json` through `gen_bot_qr.py`. If the service is
identity-bound, export the same three identity vars before running it (the
generator reads them from the environment), otherwise the published manifest
loses its identity and the service then **refuses to start** — which is the
fail-closed guard doing its job, not a bug.

### Run once, verify once

```bash
./venv/bin/python -m pip install -r requirements.txt      # idempotent, pinned
./venv/bin/python test_pipeline.py                        # 12/12, offline
./venv/bin/python test_layer2.py                          # 51/51, loopback
./venv/bin/python test_card_genesis.py                    # 25/25
./venv/bin/python test_nip17_wrap.py                      # 13/13
./venv/bin/python test_identity_binding.py                # 44/44 with OMO fixtures, 35/35 + 1 skipped (OMO parity) in a clean checkout
./venv/bin/python test_contact_manifest.py                # 26/26
./venv/bin/python test_external_caller.py                 # 14/14, real subprocess
./venv/bin/python test_deploy_recovery.py                 # 20/20, section 14 failure probes
./venv/bin/python test_phone.py --bot-pubkey <ed25519 pub hex> --host 127.0.0.1
```

### Clean-install / upgrade / recovery exercised 2026-12-14 (section 14)

- Clean install: fresh temp copy + fresh venv, `pip install --no-cache-dir
  -r requirements-speech.txt` (exit 0, real faster-whisper 1.2.1 + piper-tts
  1.9.1), Piper voice fetched per SERVICE.md, suite green in the fresh venv
  (identity binding 35/35 + 1 OMO-parity skip without the sibling OMO repo).
- Upgrade: 97d8e0f checkout carrying `models/piper/`, `qr/` card + binding
  upgraded in place to current sources; the published card was loaded, not
  re-minted (`fp=abad4b36264b1a4d...`, card/binding files byte-identical).
- Recovery: `test_deploy_recovery.py` proves bad `--bind`, missing
  identity, missing key and missing Piper model are named fail-closed
  refusals (no listener), a dropped relay is named and retried while the
  door keeps listening, and a SIGKILL mid-call restarts clean with a fresh
  call passing and no stale audio (queues are in-memory; see
  `test_layer2.py` for reconnect/stale-queue checks).

## 3b. Start the endpoint

This host's bot is already generated (`--bot mesh-voice`, key file at
`~/.config/mesh-voice/mesh-voice.key`, QR in `qr/mesh-voice.png`); no
`--key-hex` needed when the key file is present:

```bash
nohup ./venv/bin/python mesh_voice.py \
  --bot mesh-voice \
  --bind 100.68.40.50 \
  --greeting greeting.mp3 \
  > mesh-voice.log 2>&1 &
```

Speech pipeline (defaults are the real local engines: faster-whisper
`tiny` STT, Piper TTS, `local_agent.py` agent — see README "Speech
pipeline" and SERVICE.md; stub/tone/espeak/command stay behind flags):

```bash
nohup ./venv/bin/python mesh_voice.py \
  --bot mesh-voice --bind 100.68.40.50 --greeting greeting.mp3 \
  --speech \
  > mesh-voice.log 2>&1 &
```

Check it's listening:

```bash
tail -3 mesh-voice.log
# expect: [mesh-voice] listening on 100.68.40.50:10001
```

## 4. Test from the phone

1. Open the Meshenger app — the **Mesh Voice** contact should flip to **online**
   (the app pings the endpoint; a pong proves the crypto works).
2. Tap the contact → **Call**. The bot auto-answers and plays the greeting.
3. Hang up from either side.

## 5. Deploy / rollback (single-host loopback, exercised 2026-12-14)

`deploy-rollback.sh` wraps `run-service.sh`: deploy checks out a commit,
restarts, and probes with a loopback `test_phone.py` call; rollback
checks out the recorded previous commit, restarts, probes again, and
verifies the `qr/` identity files are byte-identical to before the
deploy. A failed deploy probe rolls back automatically.

```bash
# identity env first (same names run-service.sh/service use):
export MESH_VOICE_LAYER2=1 MESH_VOICE_REQUIRE_IDENTITY=1
# MESH_VOICE_SID_ID, MESH_VOICE_CARD_ID, MESH_VOICE_CARD_ACTING_HASH set
./deploy-rollback.sh deploy <new-commit>   # records previous commit + qr hashes
./deploy-rollback.sh rollback              # back to that previous commit
./deploy-rollback.sh probe                 # listen + loopback call only
./deploy-rollback.sh status
```

Named fail-closed refusals (never guesses): unknown commit, dirty tree,
deploy target not a descendant of HEAD, missing rollback state, rollback
target tree missing or not an ancestor of HEAD, pidfile pid that is not
mesh-voice, port still bound after stop, changed identity hashes.
A stale pidfile (dead pid) is named and cleared.

Honest limits: one host only; restart downtime on every deploy/rollback
— **no zero-downtime, no rolling deploy, no off-host anything**. The
rollback is code-only: `qr/`, `models/` and the bot key are untouched
(their hashes are verified, not restored), and the Meshenger TCP door
and Layer-2 door are unchanged. Exercised: deployed the rollback-script
commit over `88feb20`, loopback call PASS, rolled back to `88feb20`,
call PASS again, card/binding/manifest sha256 identical throughout.

## What v1 does and doesn't do

- ✅ Shows online, answers calls, full Meshenger-compatible signaling
- ✅ Plays the greeting MP3 so you hear the bot's voice
- ✅ Real local engines installed and smoke-tested: faster-whisper
  `tiny` STT, Piper TTS (`en_US-lessac-medium`), `local_agent.py` agent.
  Defaults in `--speech` mode use them (see SERVICE.md). A live human
  phone call over the tailnet is still unverified, and a real agent
  brain would replace `local_agent.py` via `--agent-cmd`.

## Backup, restore and health

State this endpoint owns (published card, identity-binding record, manifest,
non-secret operator config) has a fail-closed archive tool:

```bash
./venv/bin/python mesh_state.py backup  --repo . --out /tmp/mesh-voice-state.tar.gz
./venv/bin/python mesh_state.py restore --archive /tmp/mesh-voice-state.tar.gz --target /tmp/restore
./venv/bin/python mesh_state.py health  --repo .    # exit 0 ok / 1 fail / 2 skip
```

The private keys under `~/.config/mesh-voice/` are excluded by name and never
read. Details, refusals and limits: `docs/operations-backup.md`.

## Keeping it running

For anything beyond a quick test, use the persistent service setup:
`SERVICE.md` + the `mesh-voice.service` unit in this repo (systemd,
restart-on-failure, journal logs, starts at boot). The
`nohup ... &` form above survives the terminal closing but not a reboot;
after a reboot either re-run step 3 or install the unit.
