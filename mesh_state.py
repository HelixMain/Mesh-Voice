#!/usr/bin/env python3
"""Backup, verified restore and tri-state health for mesh-voice's durable state.

Scope: ONLY the state this endpoint writes or needs on the host, chosen from
an allow-list so secrets cannot leak in by construction:

  qr/<bot>-card.json / .png      published Card Genesis (signed, public)
  qr/<bot>-binding.json / .png   published identity-binding record (public)
  qr/<bot>-manifest.json / .png  published contact manifest (signed, public)
  operator-config.json           generated snapshot: non-secret env values
                                 and env var NAMES only

Excluded by name and never read, archived or restored:
  ~/.config/mesh-voice/<bot>.key         Ed25519 Meshenger device private key
  ~/.config/mesh-voice/<bot>.nostr.key   secp256k1 Layer-2 Nostr private key
  *.key, *.nsec, relay credentials, secrets* files

CLI:
  python mesh_state.py backup  --repo . --out state.tar.gz [--bot mesh-voice]
  python mesh_state.py restore --archive state.tar.gz --target DIR [--overwrite]
  python mesh_state.py health  --repo . [--bot mesh-voice] [--now EPOCH]

Health exit codes: 0 ok, 1 fail, 2 skip (skip is never a pass).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import time
from pathlib import Path

MANIFEST_MEMBER = "MANIFEST.json"
CONFIG_MEMBER = "operator-config.json"
SCHEMA = "mesh-voice.state-manifest/1"
VERSION = 1
CONFIG_SCHEMA = "mesh-voice.operator-config/1"
MAX_MEMBER_BYTES = 8 * 1024 * 1024  # refuse anything above ~8 MB

# ---- allow-list / exclude-list -------------------------------------------
def allowlist(bot: str) -> tuple[str, ...]:
    names = []
    for stem in ("card", "binding", "manifest"):
        for ext in ("json", "png"):
            names.append(f"qr/{bot}-{stem}.{ext}")
    names.append(CONFIG_MEMBER)
    return tuple(names)

EXCLUDED_PATTERNS = (
    r".*\.key$", r".*\.nsec$", r".*\.seed$",
    r"^relay-credentials.*$", r"^credentials\.json$", r"^secrets.*$",
    r"^\.env$",
)
EXCLUDED_LIST = [
    "<bot>.key (Ed25519 Meshenger device private key, in ~/.config/mesh-voice/)",
    "<bot>.nostr.key (secp256k1 Layer-2 Nostr private key, in ~/.config/mesh-voice/)",
    "*.key, *.nsec, *.seed, relay-credentials*, credentials.json, secrets*, .env",
]

# Operator settings that are NOT secrets. Names are recorded always; values
# only when set. No secret env var exists; the two key files above are the
# only secrets and they are never read.
CONFIG_ENV = {
    "MESH_VOICE_BIND": "bind address for the Meshenger door",
    "MESH_VOICE_PORT": "TCP port for the Meshenger door",
    "MESH_VOICE_BOT": "bot id",
    "MESH_VOICE_LAYER2": "1 = also answer Layer-2 relay calls",
    "MESH_VOICE_SID_ID": "SID id this endpoint stands for",
    "MESH_VOICE_CARD_ID": "CARD id",
    "MESH_VOICE_CARD_ACTING_HASH": "CARD acting_hash (public digest)",
    "MESH_VOICE_REQUIRE_IDENTITY": "1 = refuse to serve without SID/CARD binding",
    "MESH_VOICE_REQUIRE_CARD": "1 = require callers to present a Card Genesis",
    "MESH_VOICE_PIPER_MODEL": "path to the Piper voice model",
    "MESH_VOICE_LOG": "log file path",
    "MESH_VOICE_PIDFILE": "pidfile path",
}


class StateError(Exception):
    """Named, fail-closed refusal."""


def _is_excluded_name(name: str) -> bool:
    base = os.path.basename(name)
    return any(re.match(p, base) for p in EXCLUDED_PATTERNS)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_rel(path: str) -> bool:
    if not isinstance(path, str) or not path:
        return False
    if path.startswith("/") or "\\" in path:
        return False
    parts = path.split("/")
    return all(p not in ("", ".", "..") for p in parts)


def _build_config(bot: str, now: int) -> dict:
    values = {}
    for name in CONFIG_ENV:
        if name in os.environ and os.environ[name].strip() != "":
            values[name] = os.environ[name]
    return {
        "schema": CONFIG_SCHEMA,
        "created_at": now,
        "bot": bot,
        "env_names": CONFIG_ENV,
        "env": values,
        "not_captured": EXCLUDED_LIST,
        "note": ("Non-secret operator settings only. Secret key files are "
                 "excluded by name and were never read."),
    }


# ---- backup ---------------------------------------------------------------
def backup_state(repo, out_path, bot="mesh-voice", force=False, now=None) -> dict:
    repo = Path(repo)
    out_path = Path(out_path)
    now = int(now if now is not None else time.time())
    if not repo.is_dir():
        raise StateError(f"source repo not found: {repo}")
    if out_path.exists() and not force:
        raise StateError(f"output archive already exists: {out_path} (pass --force)")

    allowed = allowlist(bot)
    members: dict[str, bytes] = {}

    qr_dir = repo / "qr"
    # Source-level exclusion check: an excluded-by-name file sitting in the
    # state directory is refused, not silently skipped, so an operator sees it.
    if qr_dir.is_dir():
        for child in sorted(qr_dir.iterdir()):
            if _is_excluded_name(child.name):
                raise StateError(
                    f"excluded member present in source: qr/{child.name} "
                    f"(secrets are never archived)")

    for rel in allowed:
        if rel == CONFIG_MEMBER:
            continue
        p = repo / rel
        if not p.exists() and not p.is_symlink():
            continue
        if p.is_symlink():
            raise StateError(f"ambiguous input: {rel} is a symlink, refusing")
        if not p.is_file():
            raise StateError(f"ambiguous input: {rel} is not a regular file")
        if _is_excluded_name(rel):
            raise StateError(f"excluded member present: {rel}")
        if p.stat().st_size > MAX_MEMBER_BYTES:
            raise StateError(f"member too large: {rel} (> {MAX_MEMBER_BYTES} bytes)")
        members[rel] = p.read_bytes()

    # Ambiguous input: another file for this same bot in qr/ that is not on the
    # allow-list (e.g. a new state file the backup does not know about).
    if qr_dir.is_dir():
        allowed_set = set(allowed)
        for child in sorted(qr_dir.iterdir()):
            rel = f"qr/{child.name}"
            if rel in allowed_set or rel in members:
                continue
            if child.name.startswith(f"{bot}-"):
                raise StateError(
                    f"ambiguous input: {rel} matches bot '{bot}' but is not "
                    f"in the allow-list")

    if not members:
        raise StateError(
            f"empty input: no allow-listed state files under {repo} "
            f"(looked for qr/{bot}-{{card,binding,manifest}}.{{json,png}})")

    cfg = _build_config(bot, now)
    members[CONFIG_MEMBER] = (json.dumps(cfg, indent=2, sort_keys=True) + "\n").encode()
    for rel, data in members.items():
        if _is_excluded_name(rel):
            raise StateError(f"excluded member present: {rel}")

    manifest = {
        "schema": SCHEMA,
        "version": VERSION,
        "created_at": now,
        "bot": bot,
        "members": [
            {"path": rel, "size": len(data), "sha256": _sha256(data)}
            for rel, data in sorted(members.items())
        ],
        "excluded": EXCLUDED_LIST,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_name(out_path.name + f".tmp-{os.getpid()}")
    try:
        with tarfile.open(tmp, "w:gz") as tf:
            entries = [(MANIFEST_MEMBER, manifest_bytes)] + sorted(members.items())
            for rel, data in entries:
                ti = tarfile.TarInfo(rel)
                ti.size = len(data)
                ti.mtime = now
                ti.mode = 0o600
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = ""
                tf.addfile(ti, io.BytesIO(data))
        os.replace(tmp, out_path)
    finally:
        if tmp.exists():
            tmp.unlink()
    return manifest


# ---- restore --------------------------------------------------------------
def _validate_manifest(manifest) -> tuple[str, list[dict]]:
    if not isinstance(manifest, dict):
        raise StateError("bad manifest: MANIFEST.json is not an object")
    if manifest.get("schema") != SCHEMA or manifest.get("version") != VERSION:
        raise StateError(
            f"unsupported schema/version: {manifest.get('schema')!r} "
            f"v{manifest.get('version')!r} (supported: {SCHEMA} v{VERSION})")
    if not isinstance(manifest.get("created_at"), int):
        raise StateError("bad manifest: created_at is not integer unix seconds")
    if not isinstance(manifest.get("bot"), str) or not manifest["bot"]:
        raise StateError("bad manifest: bot missing")
    members = manifest.get("members")
    if not isinstance(members, list) or not members:
        raise StateError("bad manifest: members list empty or missing")
    seen = set()
    for m in members:
        if not isinstance(m, dict):
            raise StateError("bad manifest: member entry is not an object")
        rel, size, sha = m.get("path"), m.get("size"), m.get("sha256")
        if not _safe_rel(rel):
            raise StateError(f"unsafe member path: {rel!r}")
        if _is_excluded_name(rel):
            raise StateError(f"excluded member present: {rel}")
        if not isinstance(size, int) or size < 0:
            raise StateError(f"bad manifest: size for {rel}")
        if not isinstance(sha, str) or not re.match(r"^[0-9a-f]{64}$", sha):
            raise StateError(f"bad manifest: sha256 for {rel}")
        if size > MAX_MEMBER_BYTES:
            raise StateError(f"member too large: {rel} (> {MAX_MEMBER_BYTES} bytes)")
        if rel in seen:
            raise StateError(f"ambiguous member listed twice: {rel}")
        seen.add(rel)
    if CONFIG_MEMBER not in seen:
        raise StateError(f"missing member: {CONFIG_MEMBER}")
    return manifest["bot"], members


def restore_state(archive, target, overwrite=False) -> dict:
    archive = Path(archive)
    target = Path(target)
    if not archive.is_file():
        raise StateError(f"corrupt archive: {archive} does not exist")

    try:
        tf = tarfile.open(archive, "r:gz")
    except (tarfile.TarError, OSError) as e:
        raise StateError(f"corrupt archive: {archive} ({e})") from e

    with tf:
        try:
            raw_members = {}
            for ti in tf.getmembers():
                if not ti.isfile():
                    raise StateError(f"corrupt archive: non-file member {ti.name!r}")
                if ti.size > MAX_MEMBER_BYTES:
                    raise StateError(f"member too large: {ti.name} (> {MAX_MEMBER_BYTES} bytes)")
                if not _safe_rel(ti.name):
                    raise StateError(f"unsafe member path: {ti.name!r}")
                if ti.name in raw_members:
                    raise StateError(f"ambiguous member present twice: {ti.name}")
                f = tf.extractfile(ti)
                if f is None:
                    raise StateError(f"corrupt archive: cannot read {ti.name}")
                raw_members[ti.name] = f.read()
        except (tarfile.TarError, EOFError, OSError, ValueError) as e:
            raise StateError(f"corrupt archive: {archive} ({e})") from e

    if MANIFEST_MEMBER not in raw_members:
        raise StateError("missing manifest: MANIFEST.json")
    try:
        manifest = json.loads(raw_members[MANIFEST_MEMBER].decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise StateError(f"corrupt manifest: MANIFEST.json does not parse ({e})") from e
    bot, listed = _validate_manifest(manifest)

    listed_by_path = {m["path"]: m for m in listed}
    # Refuse unexpected members, excluded names and missing members before any
    # content is written.
    for name in raw_members:
        if name == MANIFEST_MEMBER:
            continue
        if _is_excluded_name(name):
            raise StateError(f"excluded member present: {name}")
        if name not in listed_by_path:
            raise StateError(f"unexpected member not in manifest: {name}")
    for rel, m in listed_by_path.items():
        if rel not in raw_members:
            raise StateError(f"missing member: {rel}")

    # Verify every hash and size before touching the target.
    verified: dict[str, bytes] = {}
    for rel, m in listed_by_path.items():
        data = raw_members[rel]
        if len(data) != m["size"] or _sha256(data) != m["sha256"]:
            raise StateError(
                f"hash mismatch: {rel} (manifest {m['sha256'][:16]}… "
                f"size {m['size']}, archive {_sha256(data)[:16]}… size {len(data)})")
        verified[rel] = data

    # Target must be empty of allow-listed members unless --overwrite.
    if target.exists() and not target.is_dir():
        raise StateError(f"non-empty target: {target} exists and is not a directory")
    occupied = [rel for rel in verified if (target / rel).exists()]
    if occupied and not overwrite:
        raise StateError(
            f"non-empty target: {target} already has {', '.join(sorted(occupied))} "
            f"(pass --overwrite to replace them)")
    target.mkdir(parents=True, exist_ok=True)

    # Stage, verify staged bytes, then move into place. Unrelated files in the
    # target are never listed, moved or removed.
    staged = []
    try:
        suffix = f".restore-tmp-{os.getpid()}"
        for rel, data in verified.items():
            dest = target / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            sp = dest.with_name(dest.name + suffix)
            sp.write_bytes(data)
            if sp.stat().st_size != len(data) or _sha256(sp.read_bytes()) != _sha256(data):
                raise StateError(f"write verification failed: {rel}")
            staged.append((sp, dest))
        for sp, dest in staged:
            os.replace(sp, dest)
    except OSError as e:
        for sp, _ in staged:
            if sp.exists():
                sp.unlink()
        raise StateError(f"restore write failed: {e}") from e
    except StateError:
        for sp, _ in staged:
            if sp.exists():
                sp.unlink()
        raise

    return {
        "ok": True,
        "bot": bot,
        "created_at": manifest["created_at"],
        "restored": sorted(verified),
    }


# ---- health ---------------------------------------------------------------
def health_check(repo, bot="mesh-voice", now=None) -> tuple[str, str]:
    """Return (state, summary) where state is 'ok', 'fail' or 'skip'."""
    repo = Path(repo)
    qr = repo / "qr"
    names = ("card", "binding", "manifest")
    paths = {n: qr / f"{bot}-{n}.json" for n in names}
    present = {n: p.is_file() for n, p in paths.items()}

    if not any(present.values()):
        return ("skip",
                f"SUMMARY skip: no mesh-voice state under {qr} (nothing deployed)")

    if not present["card"]:
        return ("fail",
                f"SUMMARY fail: qr/{bot}-card.json missing while other state exists")

    try:
        card = json.loads(paths["card"].read_text())
    except (OSError, ValueError) as e:
        return ("fail", f"SUMMARY fail: card unreadable ({e})")

    from card_genesis import verify_card, verify_binding_record
    verdict = verify_card(card, protocol="meshenger-compat",
                          require_identity=True, now=now)
    if not verdict.get("ok"):
        return ("fail", f"SUMMARY fail: card refused ({verdict.get('reason')})")
    fp = verdict["fingerprint"]
    sid = verdict.get("sid_id")
    acting = verdict.get("acting_hash")

    carrier = "genesis"
    if present["binding"]:
        try:
            record = json.loads(paths["binding"].read_text())
        except (OSError, ValueError) as e:
            return ("fail", f"SUMMARY fail: binding unreadable ({e})")
        bv = verify_binding_record(record, card=card, expected_door="mesh",
                                   now=now)
        if not bv.get("ok"):
            return ("fail", f"SUMMARY fail: binding refused ({bv.get('reason')})")
        carrier = f"record(sid={bv['sid_id']},acting={bv['acting_hash'][:12]}…)"
    elif present["manifest"]:
        # A manifest alone with identity but no binding record is fine only if
        # the card itself carries the signed identity fields.
        from card_genesis import verify_identity_binding
        iv = verify_identity_binding(card, None, expected_door="mesh")
        if not iv.get("ok"):
            return ("fail", f"SUMMARY fail: identity not carried ({iv.get('reason')})")

    manifest_state = "-"
    if present["manifest"]:
        try:
            manifest = json.loads(paths["manifest"].read_text())
        except (OSError, ValueError) as e:
            return ("fail", f"SUMMARY fail: manifest unreadable ({e})")
        from contact_manifest import verify_manifest, verify_endpoint_identity, ManifestError
        try:
            body = verify_manifest(manifest, now=now, require_identity=True)
            ident = verify_endpoint_identity(
                manifest, sid_id=sid, acting_hash=acting)
        except ManifestError as e:
            return ("fail", f"SUMMARY fail: manifest refused ({e})")
        if str(body.get("card_fingerprint", "")).lower() != fp:
            return ("fail",
                    "SUMMARY fail: manifest card_fingerprint does not match the card")
        if ident["sid_id"] != sid or \
                (ident["acting_hash"] and acting and
                 ident["acting_hash"] != acting):
            return ("fail", "SUMMARY fail: manifest identity disagrees with the card")
        manifest_state = "signed-ok"

    return ("ok",
            f"SUMMARY ok: card fp={fp} identity={carrier} "
            f"manifest={manifest_state}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("backup")
    b.add_argument("--repo", default=".")
    b.add_argument("--out", required=True)
    b.add_argument("--bot", default="mesh-voice")
    b.add_argument("--force", action="store_true")
    b.add_argument("--now", type=int, default=None)

    r = sub.add_parser("restore")
    r.add_argument("--archive", required=True)
    r.add_argument("--target", required=True)
    r.add_argument("--overwrite", action="store_true")

    h = sub.add_parser("health")
    h.add_argument("--repo", default=".")
    h.add_argument("--bot", default="mesh-voice")
    h.add_argument("--now", type=int, default=None)

    args = ap.parse_args(argv)
    try:
        if args.cmd == "backup":
            m = backup_state(args.repo, args.out, bot=args.bot,
                             force=args.force, now=args.now)
            print(f"backup ok: {len(m['members'])} members, "
                  f"manifest={m['schema']} v{m['version']} -> {args.out}")
            for mem in m["members"]:
                print(f"  {mem['path']} {mem['size']}B sha256={mem['sha256'][:16]}…")
            return 0
        if args.cmd == "restore":
            res = restore_state(args.archive, args.target,
                                overwrite=args.overwrite)
            print(f"restore ok: verified {len(res['restored'])} members from "
                  f"{args.archive} into {args.target}")
            for p in res["restored"]:
                print(f"  {p}")
            return 0
        if args.cmd == "health":
            state, summary = health_check(args.repo, bot=args.bot, now=args.now)
            print(summary)
            return {"ok": 0, "fail": 1, "skip": 2}[state]
    except StateError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
