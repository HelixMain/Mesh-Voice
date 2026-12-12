# Deploying the Meshenger voice endpoint on grokbot-box

Run these in the box's terminal (Genspark). Takes ~5 minutes.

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

No TTS engine ships with the pip requirements: use system espeak-ng, a
piper wrapper via `--tts-cmd`, or leave speech off (v1 greeting only).
The `/opt/hatch/bin/tts` binary mentioned in older notes is not present
on the current host, so do not rely on it.

## 3. Start the endpoint

Replace `<KEY>` with the bot's 64-char secret key (Justin has it —
it's the secret half of the keypair in the QR the phone scanned):

```bash
nohup ./venv/bin/python mesh_voice.py \
  --bot grok-bot \
  --bind 100.109.5.90 \
  --key-hex <KEY> \
  --greeting greeting.mp3 \
  > mesh-voice.log 2>&1 &
```

Speech pipeline (optional; local echo agent + stub/tone are test-only
stand-ins, real engines are `--stt-cmd`/`--agent-cmd`/`--tts-cmd` or
`faster-whisper`/`espeak` backends — see README "Speech pipeline"):

```bash
nohup ./venv/bin/python mesh_voice.py \
  --bot grok-bot --bind 100.109.5.90 --key-hex <KEY> --greeting greeting.mp3 \
  --speech --stt-backend faster-whisper --tts-backend espeak \
  > mesh-voice.log 2>&1 &
```

Check it's listening:

```bash
tail -3 mesh-voice.log
# expect: [grok-bot] listening on 100.109.5.90:10001
```

## 4. Test from the phone

1. Open the Meshenger app — the **Grok Bot** contact should flip to **online**
   (the app pings the endpoint; a pong proves the crypto works).
2. Tap the contact → **Call**. The bot auto-answers and plays the greeting.
3. Hang up from either side.

## What v1 does and doesn't do

- ✅ Shows online, answers calls, full Meshenger-compatible signaling
- ✅ Plays the greeting MP3 so you hear the bot's voice
- ❌ Not yet on a live call: real conversation. The pipeline is built
  locally (`speech_pipeline.py`, `--speech` in `mesh_voice.py`:
  STT → agent → TTS via `on_speech_track()`), but a real STT engine, agent
  brain, and TTS voice still need to be chosen/installed on the host.

## Keeping it running

For anything beyond a quick test, use the persistent service setup:
`SERVICE.md` + the `mesh-voice.service` unit in this repo (systemd,
restart-on-failure, journal logs, starts at boot). The
`nohup ... &` form above survives the terminal closing but not a reboot;
after a reboot either re-run step 3 or install the unit.
