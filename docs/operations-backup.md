# Backup, verified restore and health checks (mesh-voice local state)

`mesh_state.py` backs up, verifies and restores the durable state this
endpoint writes on its host. It is built from an **allow-list**: only the
files named below can enter an archive, so secret keys cannot leak in by
construction even if they sit next to the state.

## What is archived (allow-list)

| Member | What it is |
|---|---|
| `qr/<bot>-card.json` (+ `.png`) | published Card Genesis (signed, public) |
| `qr/<bot>-binding.json` (+ `.png`) | published `helix.agent-identity-binding/1` record (signed, public) |
| `qr/<bot>-manifest.json` (+ `.png`) | published signed contact manifest |
| `operator-config.json` | generated snapshot: env var **names**, plus values of non-secret settings (`MESH_VOICE_BIND`, `MESH_VOICE_PORT`, `MESH_VOICE_BOT`, `MESH_VOICE_LAYER2`, `MESH_VOICE_SID_ID`, `MESH_VOICE_CARD_ID`, `MESH_VOICE_CARD_ACTING_HASH`, `MESH_VOICE_REQUIRE_IDENTITY`, `MESH_VOICE_REQUIRE_CARD`, `MESH_VOICE_PIPER_MODEL`, `MESH_VOICE_LOG`, `MESH_VOICE_PIDFILE`) |
| `MANIFEST.json` | archive manifest, see below |

## What is never archived (excluded by name)

- `~/.config/mesh-voice/<bot>.key` — Ed25519 Meshenger device private key
- `~/.config/mesh-voice/<bot>.nostr.key` — secp256k1 Layer-2 Nostr private key
- any `*.key`, `*.nsec`, `*.seed`, `relay-credentials*`, `credentials.json`, `secrets*`, `.env`

No environment variable carries a secret; the two key files are the only
secrets and the backup script never opens them. An excluded-name file found
inside `qr/` makes backup refuse instead of silently skipping it.

## Archive and manifest format

One `.tar.gz` containing the allow-listed members plus `MANIFEST.json`:

```json
{
  "schema": "mesh-voice.state-manifest/1",
  "version": 1,
  "created_at": 1797229200,
  "bot": "mesh-voice",
  "members": [{"path": "qr/mesh-voice-card.json", "size": 1163, "sha256": "..."}],
  "excluded": ["<bot>.key (...)", "<bot>.nostr.key (...)", "*.key, *.nsec, ..."]
}
```

`created_at` is integer UNIX seconds. Each member has its SHA-256 and size.

## Usage

```bash
# backup (fails if the output exists unless --force)
./venv/bin/python mesh_state.py backup --repo . --out /path/mesh-voice-state.tar.gz

# restore: verifies every hash/size BEFORE writing; target must be empty of
# allow-listed members unless --overwrite; unrelated files are left untouched
./venv/bin/python mesh_state.py restore \
    --archive /path/mesh-voice-state.tar.gz --target /path/to/restore-dir
./venv/bin/python mesh_state.py restore --archive ... --target ... --overwrite

# tri-state health check
./venv/bin/python mesh_state.py health --repo .
echo $?   # 0 ok, 1 fail, 2 skip
```

Health prints one `SUMMARY ok|fail|skip: ...` line. Exit codes: **0 ok**,
**1 fail**, **2 skip**. `skip` means no state is present to check (nothing
deployed) and is never reported as a pass. `ok` requires: the card verifies
(Ed25519 signature, fingerprint, identity refs), the binding record verifies
against the card and its signer, and (when present) the manifest verifies and
its `card_fingerprint` and SID/CARD triple agree with the card. `fail` names
the first failed check.

## Named refusals (fail closed, nothing written on refusal)

Backup: `empty input`, `ambiguous input` (unlisted same-bot file or symlink),
`excluded member present in source`, `output archive already exists`,
`member too large`.

Restore: `corrupt archive`, `missing manifest`, `unsupported schema/version`,
`bad manifest`, `unsafe member path`, `excluded member present`,
`unexpected member not in manifest`, `missing member`, `hash mismatch`,
`member too large`, `non-empty target` (unless `--overwrite`),
`write verification failed`.

## Previous-head state

The durable state format is unchanged from `66603fc`: the same three JSON
files under `qr/`. `fixtures/state-v0/qr/` holds a snapshot of that state and
`test_mesh_state.py` proves it still verifies at HEAD and round-trips with the
same card fingerprint (`abad4b36…270fe`). There is no migration to run; the
manifest is the only new file and restore preserves every member byte for
byte.

## Honest limits

- **Single host only.** No off-host storage, no replication, no rolling deploy.
- **No rotation** of archives and **no encryption** at rest; the state itself
  is public signed material and contains no private keys.
- `MANIFEST.json` is not itself signed; tampering with member hashes or
  contents is refused, but an attacker who can rewrite the whole archive can
  only substitute other valid public state. Card fingerprint pinning is the
  caller's anchor.
- Health checks files on disk only (no live socket probe, no network). The
  real-phone LAN proof stays blocked on physical hardware.
- Restore does not stop or reload a running service; restart it afterwards
  with `./run-service.sh stop && ./run-service.sh start`.
- Keep archives small (state is a few KB); disk on this host is tight.
