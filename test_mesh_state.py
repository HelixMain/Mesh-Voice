#!/usr/bin/env python3
"""Backup / verified restore / tri-state health tests for mesh-voice state.

Run: ./venv/bin/python test_mesh_state.py
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from card_genesis import build_card, build_binding_record
from contact_manifest import build_manifest
from nostr_layer2 import pubkey_hex
import mesh_state
from mesh_state import (
    StateError, backup_state, restore_state, health_check,
    MANIFEST_MEMBER, CONFIG_MEMBER, SCHEMA, VERSION, allowlist,
)

HERE = Path(os.path.dirname(os.path.abspath(__file__)))
CHECKS = []


def check(name, cond):
    CHECKS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = mesh_state.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def make_repo(root: Path, bot="mesh-voice"):
    """Write a fresh, valid state in the exact format HEAD writes."""
    seed = bytes(range(1, 33))
    nostr = pubkey_hex(bytes([9]) * 32)
    now = int(time.time())
    acting = "ab" * 32
    sid = "sid_test-bot"
    card = build_card(seed, nostr, relays=["wss://relay.example"],
                      expiry=now + 90 * 86400, issued_at=now,
                      sid_id=sid, card_id="dna_test0001", acting_hash=acting)
    record = build_binding_record(
        card, seed, carrier_ref=card["fingerprint"][:16],
        expires_at=now + 90 * 86400)
    manifest = build_manifest(
        seed, agent_id=bot, name="Test Bot", addresses=["127.0.0.1"],
        expiry=now + 90 * 86400,
        identity={"sid_id": sid, "card_id": "dna_test0001",
                  "acting_hash": acting},
        card_fingerprint=card["fingerprint"],
        nostr_pubkey_hex=nostr, relays=["wss://relay.example"])
    qr = root / "qr"
    qr.mkdir(parents=True)
    for name, obj in (("card", card), ("binding", record), ("manifest", manifest)):
        (qr / f"{bot}-{name}.json").write_text(json.dumps(obj, indent=2))
    return card, now


def read_tar(path: Path) -> dict:
    with tarfile.open(path, "r:gz") as tf:
        return {m.name: tf.extractfile(m).read()
                for m in tf.getmembers() if m.isfile()}


def write_tar(path: Path, members: dict):
    with tarfile.open(path, "w:gz") as tf:
        for name, data in members.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))


def expect_refusal(name, fn, needle):
    try:
        fn()
    except StateError as e:
        check(name + f" [{e}]", needle in str(e))
        return
    except Exception as e:  # noqa
        check(name + f" (raised {type(e).__name__}: {e})", False)
        return
    check(name + " (no refusal raised)", False)


def main():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)

        # ---- 1. clean backup + round-trip restore -------------------------
        repo = root / "repo"
        card, now = make_repo(repo)
        archive = root / "state.tar.gz"
        old_env = os.environ.get("MESH_VOICE_BIND")
        os.environ["MESH_VOICE_BIND"] = "127.0.0.1"
        try:
            manifest = backup_state(repo, archive, now=now)
        finally:
            if old_env is None:
                os.environ.pop("MESH_VOICE_BIND", None)
            else:
                os.environ["MESH_VOICE_BIND"] = old_env
        check("backup wrote archive", archive.is_file() and archive.stat().st_size > 0)
        check("manifest schema/version",
              manifest["schema"] == SCHEMA and manifest["version"] == VERSION)
        names = sorted(m["path"] for m in manifest["members"])
        check("manifest has per-member sha256+size",
              all(len(m["sha256"]) == 64 and isinstance(m["size"], int)
                  for m in manifest["members"]))
        check("manifest lists excluded names",
              any(".key" in e for e in manifest["excluded"]))
        tar_members = read_tar(archive)
        check("archive has MANIFEST.json + allow-listed members only",
              MANIFEST_MEMBER in tar_members and
              set(tar_members) == set(names) | {MANIFEST_MEMBER})
        check("no key/nsec member in archive",
              not any(n.endswith((".key", ".nsec")) for n in tar_members))
        cfg = json.loads(tar_members[CONFIG_MEMBER])
        check("operator config records env NAMES and non-secret value",
              "MESH_VOICE_BIND" in cfg["env_names"] and
              cfg["env"].get("MESH_VOICE_BIND") == "127.0.0.1" and
              "HOME" not in cfg["env"])

        # canary: a secret sitting in the repo outside the allow-list never
        # enters the archive.
        canary = "SECRET-CANARY-0123456789"
        (repo / "private.key").write_text(canary)
        arch2 = root / "state2.tar.gz"
        backup_state(repo, arch2, now=now)
        check("unrelated secret file is not archived",
              canary.encode() not in arch2.read_bytes())

        target = root / "restored"
        target.mkdir()
        (target / "unrelated.txt").write_text("keep me")
        res = restore_state(archive, target)
        check("restore reports all members",
              res["ok"] and len(res["restored"]) == len(manifest["members"]))
        src_bytes = (repo / "qr" / "mesh-voice-card.json").read_bytes()
        check("restored card bytes identical",
              (target / "qr" / "mesh-voice-card.json").read_bytes() == src_bytes)
        check("restored config identical",
              (target / CONFIG_MEMBER).read_bytes() == tar_members[CONFIG_MEMBER])
        check("unrelated file left untouched",
              (target / "unrelated.txt").read_text() == "keep me")
        state, summary = health_check(target, now=now)
        check(f"health ok on restored state [{summary}]", state == "ok")

        # allowed control case: unrelated files only -> no --overwrite needed
        target2 = root / "restored2"
        target2.mkdir()
        (target2 / "notes.txt").write_text("x")
        res2 = restore_state(archive, target2)
        check("restore into dir with only unrelated files succeeds",
              res2["ok"] and (target2 / "notes.txt").read_text() == "x")

        # ---- 2. backup refusals -------------------------------------------
        empty = root / "empty"
        empty.mkdir()
        expect_refusal("backup refuses empty input",
                       lambda: backup_state(empty, root / "e.tar.gz"),
                       "empty input")
        expect_refusal("backup refuses existing archive",
                       lambda: backup_state(repo, archive),
                       "already exists")
        amb = root / "amb"
        make_repo(amb)
        (amb / "qr" / "mesh-voice-extra.json").write_text("{}")
        expect_refusal("backup refuses ambiguous unmapped bot file",
                       lambda: backup_state(amb, root / "a.tar.gz"),
                       "ambiguous input")
        sec = root / "sec"
        make_repo(sec)
        (sec / "qr" / "mesh-voice.key").write_bytes(b"k" * 32)
        expect_refusal("backup refuses excluded file in source",
                       lambda: backup_state(sec, root / "s.tar.gz"),
                       "excluded member present")

        # ---- 3. restore tamper / corruption refusals ----------------------
        good = read_tar(archive)
        t = root / "t"
        t.mkdir()

        bad = dict(good)
        cpath = "qr/mesh-voice-card.json"
        raw = bytearray(bad[cpath])
        raw[-3] ^= 0x01
        bad[cpath] = bytes(raw)
        write_tar(t / "tamper-member.tar.gz", bad)
        expect_refusal("restore refuses tampered member (hash mismatch)",
                       lambda: restore_state(t / "tamper-member.tar.gz", t / "o1"),
                       "hash mismatch")

        badm = dict(good)
        mj = json.loads(badm[MANIFEST_MEMBER])
        mj["members"][0]["sha256"] = "0" * 64
        badm[MANIFEST_MEMBER] = json.dumps(mj).encode()
        write_tar(t / "tamper-manifest.tar.gz", badm)
        expect_refusal("restore refuses tampered manifest hash",
                       lambda: restore_state(t / "tamper-manifest.tar.gz", t / "o2"),
                       "hash mismatch")

        bads = dict(good)
        mj = json.loads(bads[MANIFEST_MEMBER])
        mj["schema"] = "mesh-voice.state-manifest/99"
        bads[MANIFEST_MEMBER] = json.dumps(mj).encode()
        write_tar(t / "schema.tar.gz", bads)
        expect_refusal("restore refuses wrong schema",
                       lambda: restore_state(t / "schema.tar.gz", t / "o3"),
                       "unsupported schema/version")

        badv = dict(good)
        mj = json.loads(badv[MANIFEST_MEMBER])
        mj["version"] = 2
        badv[MANIFEST_MEMBER] = json.dumps(mj).encode()
        write_tar(t / "vers.tar.gz", badv)
        expect_refusal("restore refuses wrong version",
                       lambda: restore_state(t / "vers.tar.gz", t / "o4"),
                       "unsupported schema/version")

        (t / "garbage.tar.gz").write_bytes(b"not a tar at all")
        expect_refusal("restore refuses corrupt archive",
                       lambda: restore_state(t / "garbage.tar.gz", t / "o5"),
                       "corrupt archive")

        nom = dict(good)
        del nom[MANIFEST_MEMBER]
        write_tar(t / "nomanifest.tar.gz", nom)
        expect_refusal("restore refuses missing manifest",
                       lambda: restore_state(t / "nomanifest.tar.gz", t / "o6"),
                       "missing manifest")

        miss = dict(good)
        del miss["qr/mesh-voice-binding.json"]
        write_tar(t / "missing.tar.gz", miss)
        expect_refusal("restore refuses missing member",
                       lambda: restore_state(t / "missing.tar.gz", t / "o7"),
                       "missing member")

        excl = dict(good)
        keydata = b"FAKEKEY" * 4
        excl["mesh-voice.key"] = keydata
        mj = json.loads(excl[MANIFEST_MEMBER])
        mj["members"].append({
            "path": "mesh-voice.key", "size": len(keydata),
            "sha256": hashlib.sha256(keydata).hexdigest()})
        excl[MANIFEST_MEMBER] = json.dumps(mj).encode()
        write_tar(t / "excluded.tar.gz", excl)
        expect_refusal("restore refuses excluded member present",
                       lambda: restore_state(t / "excluded.tar.gz", t / "o8"),
                       "excluded member present")

        extra = dict(good)
        extra["qr/mesh-voice-rogue.json"] = b"{}"
        write_tar(t / "extra.tar.gz", extra)
        expect_refusal("restore refuses unexpected member",
                       lambda: restore_state(t / "extra.tar.gz", t / "o9"),
                       "unexpected member")

        unsafe = dict(good)
        mj = json.loads(good[MANIFEST_MEMBER])
        mj["members"][0]["path"] = "../escape.json"
        unsafe[MANIFEST_MEMBER] = json.dumps(mj).encode()
        write_tar(t / "unsafe.tar.gz", unsafe)
        expect_refusal("restore refuses unsafe path",
                       lambda: restore_state(t / "unsafe.tar.gz", t / "o10"),
                       "unsafe member path")

        # none of the refused restores wrote anything
        check("refused restores wrote no target dir",
              not any((t / n).exists() for n in
                      ("o1", "o2", "o3", "o4", "o5", "o6", "o7", "o8", "o9", "o10")))

        # ---- 4. non-empty target / overwrite ------------------------------
        expect_refusal("restore refuses non-empty target",
                       lambda: restore_state(archive, target),
                       "non-empty target")
        # change source card to prove overwrite replaces, not skips
        newer = root / "newer"
        card2, now2 = make_repo(newer, bot="mesh-voice")
        arch_new = root / "new.tar.gz"
        backup_state(newer, arch_new, now=now2)
        res3 = restore_state(arch_new, target, overwrite=True)
        check("restore --overwrite replaces allow-listed members",
              res3["ok"] and
              (target / "qr/mesh-voice-card.json").read_bytes() ==
              (newer / "qr/mesh-voice-card.json").read_bytes() and
              (target / "unrelated.txt").read_text() == "keep me")

        # ---- 5. previous-head state loads at HEAD -------------------------
        v0 = root / "v0"
        shutil.copytree(HERE / "fixtures" / "state-v0" / "qr", v0 / "qr")
        old_now = 1797229200
        st, summ = health_check(v0, now=old_now)
        check(f"previous-head (66603fc) state loads and verifies [{summ}]",
              st == "ok")
        v0arch = root / "v0.tar.gz"
        vm = backup_state(v0, v0arch, now=old_now)
        fp0 = json.loads((v0 / "qr/mesh-voice-card.json").read_text())["fingerprint"]
        v0target = root / "v0restored"
        restore_state(v0arch, v0target)
        st2, summ2 = health_check(v0target, now=old_now)
        fp1 = json.loads(
            (v0target / "qr/mesh-voice-card.json").read_text())["fingerprint"]
        check("previous-head state round-trips with identical fingerprint",
              st2 == "ok" and fp1 == fp0 and
              any(m["path"] == "qr/mesh-voice-card.json" for m in vm["members"]))

        # ---- 6. tri-state health ------------------------------------------
        nostate = root / "nostate"
        nostate.mkdir()
        code, out, _ = run_cli("health", "--repo", str(nostate))
        check(f"health skip exit 2 when no state [{out.strip()}]",
              code == 2 and out.startswith("SUMMARY skip"))
        badrepo = root / "badrepo"
        make_repo(badrepo)
        cp = badrepo / "qr" / "mesh-voice-card.json"
        cj = json.loads(cp.read_text())
        cj["signature"] = "0" * 128
        cp.write_text(json.dumps(cj))
        code, out, _ = run_cli("health", "--repo", str(badrepo))
        check(f"health fail exit 1 on bad card signature [{out.strip()}]",
              code == 1 and out.startswith("SUMMARY fail"))
        # validly signed manifest pointing at a different card -> fail
        mis = root / "mis"
        make_repo(mis)
        seed = bytes(range(1, 33))
        nostr = pubkey_hex(bytes([9]) * 32)
        now0 = int(time.time())
        wrong = build_manifest(
            seed, agent_id="mesh-voice", name="Test Bot",
            addresses=["127.0.0.1"], expiry=now0 + 90 * 86400,
            identity={"sid_id": "sid_test-bot", "card_id": "dna_test0001",
                      "acting_hash": "ab" * 32},
            card_fingerprint="f" * 64, nostr_pubkey_hex=nostr,
            relays=["wss://relay.example"])
        (mis / "qr" / "mesh-voice-manifest.json").write_text(
            json.dumps(wrong, indent=2))
        state, summary = health_check(mis)
        check(f"health fail on manifest/card fingerprint mismatch [{summary}]",
              state == "fail" and "card_fingerprint" in summary)
        code, out, _ = run_cli("health", "--repo", str(repo), "--now", str(now))
        check(f"health ok exit 0 [{out.strip()}]",
              code == 0 and out.startswith("SUMMARY ok"))

        # ---- 7. CLI round trip with real subprocess exit codes ------------
        import subprocess
        cli_archive = root / "cli.tar.gz"
        cli_target = root / "clitarget"
        r1 = subprocess.run(
            [sys.executable, str(HERE / "mesh_state.py"), "backup",
             "--repo", str(repo), "--out", str(cli_archive), "--now", str(now)],
            capture_output=True, text=True)
        r2 = subprocess.run(
            [sys.executable, str(HERE / "mesh_state.py"), "restore",
             "--archive", str(cli_archive), "--target", str(cli_target)],
            capture_output=True, text=True)
        r3 = subprocess.run(
            [sys.executable, str(HERE / "mesh_state.py"), "health",
             "--repo", str(cli_target), "--now", str(now)],
            capture_output=True, text=True)
        check("CLI backup/restore/health exit 0 and SUMMARY ok",
              r1.returncode == 0 and r2.returncode == 0 and
              r3.returncode == 0 and r3.stdout.startswith("SUMMARY ok"))

    failed = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed")
    if failed:
        print("FAILED:", failed)
        sys.exit(1)
    print("test_mesh_state PASS")


if __name__ == "__main__":
    main()
