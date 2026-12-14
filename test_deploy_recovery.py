#!/usr/bin/env python3
"""MASTER section 14: failure-recovery probes for mesh-voice.

Proves misconfiguration is named and fail-closed (no half-started
listener) and that a service killed mid-call restarts clean and
answers a fresh call. Stale-audio replay after reconnect is covered
by test_layer2.py; here the queue is in-memory, so a killed process
cannot replay what died with it.

Loopback alt ports only; never touches port 10001 or the live service.
Usage: ./venv/bin/python test_deploy_recovery.py
"""
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
CHECKS = []
PORT = 31014


def check(name, ok, detail=""):
    CHECKS.append((name, bool(ok)))
    extra = f"  ({detail})" if detail else ""
    print(f"{'PASS' if ok else 'FAIL'}  {name}{extra}", flush=True)


def clean_env():
    env = dict(os.environ)
    for k in ("MESH_VOICE_SID_ID", "MESH_VOICE_CARD_ID",
              "MESH_VOICE_CARD_ACTING_HASH", "MESH_VOICE_REQUIRE_IDENTITY",
              "MESH_VOICE_REQUIRE_CARD", "MESH_VOICE_PIPER_MODEL"):
        env.pop(k, None)
    return env


def run_refusal(name, argv, needle, cwd=HERE):
    try:
        p = subprocess.run([PY, "mesh_voice.py"] + argv, cwd=cwd,
                           env=clean_env(), capture_output=True, text=True,
                           timeout=30)
        out = p.stdout + p.stderr
        check(name + ": exits nonzero", p.returncode != 0,
              f"exit={p.returncode}")
    except subprocess.TimeoutExpired:
        out = ""
        check(name + ": exits nonzero", False, "timed out (still hanging?)")
    check(name + ": names the cause", needle in out, needle)
    check(name + ": never listened", "listening on" not in out)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port, proc, timeout=25):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.25)
    return False


def port_free(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return False
    except OSError:
        return True


def start_service():
    argv = [PY, "mesh_voice.py", "--bot", "mesh-voice", "--bind",
            "127.0.0.1", "--port", str(PORT), "--speech",
            "--stt-backend", "none", "--tts-backend", "none"]
    return subprocess.Popen(argv, cwd=HERE, env=clean_env(),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)


def bot_pubkey():
    from mesh_crypto import public_key_from_seed
    key_path = os.path.expanduser("~/.config/mesh-voice/mesh-voice.key")
    with open(key_path, "rb") as f:
        return public_key_from_seed(f.read()).hex()


def phone_call(tag):
    argv = [PY, "test_phone.py", "--bot-pubkey", bot_pubkey(),
            "--host", "127.0.0.1", "--port", str(PORT)]
    log = open(f"/tmp/mv14-phone-{tag}.log", "w")
    env = clean_env(); env["PYTHONUNBUFFERED"] = "1"
    return subprocess.Popen(argv, cwd=HERE, env=env, stdout=log,
                            stderr=subprocess.STDOUT, text=True)


def drain(proc, timeout=30):
    try:
        out, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate(timeout=10)
    return out or ""


def main():
    # 1. bad --bind: named, fail-closed, no traceback wall
    run_refusal("bad bind", ["--bot", "mesh-voice", "--bind", "192.0.2.99",
                             "--port", str(PORT)], "bind: cannot listen on")

    # 2. --require-identity with no SID/CARD: named refusal
    run_refusal("missing identity",
                ["--bot", "mesh-voice", "--bind", "127.0.0.1",
                 "--port", str(PORT), "--require-identity"],
                "identity:")

    # 3. unknown bot with no key file: named refusal
    run_refusal("missing key",
                ["--bot", "mv14-no-such-bot", "--bind", "127.0.0.1",
                 "--port", str(PORT)], "no key for bot")

    # 4. --speech with no Piper model dir: named refusal, in a scratch
    #    copy holding only the .py sources (never touches real models/)
    tmp = tempfile.mkdtemp(prefix="mv14-nomodel-")
    try:
        for name in os.listdir(HERE):
            if name.endswith(".py"):
                shutil.copy(os.path.join(HERE, name), tmp)
        run_refusal("missing piper model",
                    ["--bot", "mesh-voice", "--bind", "127.0.0.1",
                     "--port", str(PORT), "--speech",
                     "--key-hex", "00" * 32], "refusing to serve", cwd=tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # 4b. identity-less manifest regen must not clobber an
    #     identity-bound published manifest (section 14 finding)
    mpath = os.path.join(HERE, "qr", "mesh-voice-manifest.json")
    if os.path.isfile(mpath) and json.load(open(mpath)).get("identity"):
        before = hashlib.sha256(open(mpath, "rb").read()).hexdigest()
        p = subprocess.run([PY, "gen_bot_qr.py", "--bot", "mesh-voice",
                            "--name", "Mesh Voice", "--ip", "100.68.40.50",
                            "--manifest"], cwd=HERE, env=clean_env(),
                           capture_output=True, text=True, timeout=60)
        after = hashlib.sha256(open(mpath, "rb").read()).hexdigest()
        check("identity-less regen refused", p.returncode != 0
              and "refusing to overwrite" in (p.stdout + p.stderr))
        check("published manifest unchanged by refused regen",
              before == after)
    else:
        check("identity-less regen refused", True, "no identity manifest here")

    # 5. kill mid-call, restart, fresh call passes (no stale replay:
    #    queues were in-memory and died with the old process)
    svc = start_service()
    try:
        check("service starts on alt port", wait_port(PORT, svc))
        call = phone_call("first")
        # wait until the call is provably established, then kill the
        # service inside test_phone's post-connect hold window
        mid = False
        deadline = time.time() + 25
        while time.time() < deadline:
            if call.poll() is not None:
                break
            try:
                with open("/tmp/mv14-phone-first.log") as f:
                    if "PASS: full call established" in f.read():
                        mid = call.poll() is None
                        break
            except OSError:
                pass
            time.sleep(0.25)
        check("call was live when service was killed", mid)
        svc.send_signal(signal.SIGKILL)
        svc.wait(timeout=10)
        if mid:
            call.kill()
        drain(call, timeout=10)
        check("port free after SIGKILL mid-call", port_free(PORT))
    finally:
        if svc.poll() is None:
            svc.kill()
            svc.wait(timeout=10)

    svc = start_service()
    try:
        check("service restarts after kill", wait_port(PORT, svc))
        call2 = phone_call("second")
        call2.wait(timeout=40)
        with open("/tmp/mv14-phone-second.log") as f:
            out = f.read()
        check("fresh call after restart passes",
              "PASS: full call established" in out)
        check("no stale refusal on restart",
              "refusing to serve" not in out)
    finally:
        if svc.poll() is None:
            svc.terminate()
            try:
                svc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                svc.kill()
                svc.wait(timeout=10)

    failed = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed")
    if failed:
        print("FAILED:", failed)
        sys.exit(1)


if __name__ == "__main__":
    main()
