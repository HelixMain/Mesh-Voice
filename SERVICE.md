# Persistent service notes for mesh-voice

Status: setup notes only. Live deploy is still blocked until the bot host
is reachable on its tailnet (Tailscale tunnel approval for grokbot-box has
not surfaced). Everything here was tested on loopback only (127.0.0.1).

Goal: survive reboots and code updates without a hand-started `nohup`.

## Before installing

1. Code + venv on the host (no GitHub push needed; copy/clone locally):

   ```bash
   cd /opt/mesh-voice            # or wherever the checkout lives
   python3 -m venv venv
   ./venv/bin/python -m pip install -r requirements.txt
   # real speech-to-text only:
   ./venv/bin/python -m pip install -r requirements-speech.txt
   ```

2. Bot identity. Preferred: a key file owned by the service user, mode 0600:

   ```bash
   # run as the service user; creates ~/.config/mesh-voice/<bot>.key + qr/<bot>.png
   ./venv/bin/python gen_bot_qr.py --bot <id> --name "<Display Name>" --ip <tailnet-ip>
   chmod 600 ~/.config/mesh-voice/<bot>.key
   ```

   Alternative for hosts where the service user has no usable home:
   put only `MESH_VOICE_KEY_HEX=<64 hex chars>` in `/etc/mesh-voice.env`
   (mode 0600, root-readable) and add `--key-hex ${MESH_VOICE_KEY_HEX}` to
   `ExecStart` in the unit. Never commit that file; the key is the secret
   half of the QR identity.

3. Edit `mesh-voice.service`: `User=`, `WorkingDirectory=`, `--bot`,
   `--bind` (the host tailnet IP the QR advertises), greeting path.
   Speech-pipeline flags are shown commented in the unit.

## Install (system service)

```bash
sudo useradd --system --create-home meshvoice   # if the user does not exist
sudo cp mesh-voice.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mesh-voice
sudo systemctl status mesh-voice
journalctl -u mesh-voice -f        # logs (listening line, calls, transcripts)
ss -ltnp | grep 10001              # listening check
```

Behaviour: restarts on failure (5s backoff, 5 starts/minute cap), starts
at boot, logs go to the journal. `ProtectHome=read-only` + strict system
paths assume the checkout lives outside home directories (e.g. `/opt`);
move the checkout, or drop those two lines, if it lives under `/home`.

## User-service alternative

If the tailnet IP belongs to your login session instead of a service
user, run it as a user unit: copy the unit to `~/.config/systemd/user/`,
remove `User=`, fix paths, then:

```bash
loginctl enable-linger "$USER"     # keep it alive after logout
systemctl --user daemon-reload
systemctl --user enable --now mesh-voice
journalctl --user -u mesh-voice -f
```

## Verify after install

1. `journalctl` shows `[<bot>] listening on <tailnet-ip>:10001`.
2. From the phone: Meshenger shows the bot online (ping/pong proves the
   signaling crypto), a call auto-answers and plays the greeting.
3. Loopback-only regression check on the host (does not exercise the
   tailnet bind):

   ```bash
   ./venv/bin/python test_phone.py --bot-pubkey <bot pubkey hex> --host 127.0.0.1
   ```

## Update / rollback

```bash
git pull                            # in the checkout
./venv/bin/python -m pip install -r requirements.txt
sudo systemctl restart mesh-voice
```

Rollback is `git checkout <previous-commit>` + restart. Sessions drop on
restart; no state is stored outside the key file and QR index.

## Known limits

- One bot process per bind IP/port. Run separate units (different
  `--bot`/`--port`) for separate bots on one host.
- Real conversation needs a real STT engine and TTS engine on the host
  (see README "Honest gaps"); `--speech` with the defaults falls back to
  the local echo agent and reports unavailable backends in the journal.
