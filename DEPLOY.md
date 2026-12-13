# Deploying the Meshenger voice endpoint on this host

Target: this host (cue-51e0c7edd107), bound to its tailnet address
100.68.40.50 only. grokbot-box is offline (last seen 45d ago) and is
not the deploy target. See SERVICE.md for the persistent user-service
setup and two environment blockers found 2026-12-12 (no systemd user
manager and no assignable tailnet IP inside the agent environment);
the loopback commands below were exercised successfully.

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

## 3. Start the endpoint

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

## What v1 does and doesn't do

- ✅ Shows online, answers calls, full Meshenger-compatible signaling
- ✅ Plays the greeting MP3 so you hear the bot's voice
- ✅ Real local engines installed and smoke-tested: faster-whisper
  `tiny` STT, Piper TTS (`en_US-lessac-medium`), `local_agent.py` agent.
  Defaults in `--speech` mode use them (see SERVICE.md). A live human
  phone call over the tailnet is still unverified, and a real agent
  brain would replace `local_agent.py` via `--agent-cmd`.

## Keeping it running

For anything beyond a quick test, use the persistent service setup:
`SERVICE.md` + the `mesh-voice.service` unit in this repo (systemd,
restart-on-failure, journal logs, starts at boot). The
`nohup ... &` form above survives the terminal closing but not a reboot;
after a reboot either re-run step 3 or install the unit.
