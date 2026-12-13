#!/usr/bin/env python3
"""Generate a Meshenger-compatible QR code for a bot.

The QR encodes the same contact JSON the Meshenger app itself puts in its
QR codes (see QRShowActivity / Contact.toJSON in the meshenger-android source):
    {"name": "<bot>", "public_key": "<ed25519 hex>", "addresses": ["<ip>", ...]}

A user scans it with the Meshenger app -> the bot appears as a contact ->
tapping "call" opens a TCP connection to the bot's IP on port 10001 and
runs the Meshenger signaling handshake (see mesh_voice.py).

Each bot gets its own ed25519 keypair. The secret key stays in
~/.config/mesh-voice/<bot>.key (mode 600); only the public key goes in the QR.
The voice endpoint needs the secret key to decrypt incoming signaling.

Usage:
    gen_bot_qr.py --bot grok-bot --name "Grok Bot" --ip 100.109.5.90 [--ip ...]
    gen_bot_qr.py --bot grok-bot --name "Grok Bot" --ip ... --manifest \
        [--agent-id <id>] [--nostr-pubkey <secp256k1 x-only hex>] [--relay <wss://...>]

--manifest additionally writes qr/<bot>-manifest.png + qr/<bot>-manifest.json:
the signed HELIX Contact Manifest v1 (contact_manifest.py, blueprint J07-J10).
The legacy Meshenger QR above is unchanged either way. The manifest issuer is
this bot's Meshenger Ed25519 key; an optional --nostr-pubkey is bound as a
separate secp256k1 binding, never derived from the Ed25519 seed (J08/J12).
"""

import argparse
import json
import os
import stat
import sys
import time

import qrcode
from nacl.signing import SigningKey

CONFIG_DIR = os.path.expanduser("~/.config/mesh-voice")
QR_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "qr")


def meshenger_contact(name: str, pub_hex: str, addresses) -> dict:
    """Legacy Meshenger QR payload: exactly these 3 keys, app-parsed."""
    return {"name": name, "public_key": pub_hex, "addresses": list(addresses)}


def load_or_create_keypair(bot):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    path = os.path.join(CONFIG_DIR, f"{bot}.key")
    if os.path.isfile(path):
        with open(path, "rb") as f:
            seed = f.read()
        print(f"loaded existing keypair for '{bot}'", file=sys.stderr)
    else:
        seed = os.urandom(32)
        with open(path, "wb") as f:
            f.write(seed)
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        print(f"generated new keypair for '{bot}' -> {path}", file=sys.stderr)
    sk = SigningKey(seed)
    return sk, sk.verify_key.encode().hex()


def main():
    ap = argparse.ArgumentParser(description="generate a Meshenger QR code for a bot")
    ap.add_argument("--bot", required=True, help="bot id, e.g. grok-bot")
    ap.add_argument("--name", required=True, help="display name shown in the app")
    ap.add_argument("--ip", required=True, action="append",
                    help="reachable IP address (repeatable); the Meshenger app connects to these on TCP 10001")
    ap.add_argument("--manifest", action="store_true",
                    help="also write the signed HELIX contact manifest QR + JSON")
    ap.add_argument("--agent-id", default=None, help="manifest agent_id (default: --bot)")
    ap.add_argument("--nostr-pubkey", default=None,
                    help="external Nostr secp256k1 x-only pubkey hex to bind separately (never derived)")
    ap.add_argument("--relay", action="append", default=[], help="Nostr relay URL (repeatable)")
    ap.add_argument("--expiry-days", type=int, default=90, help="manifest validity in days")
    ap.add_argument("--discovery-url", default="", help="optional https discovery URL in the manifest")
    args = ap.parse_args()

    sk, pub_hex = load_or_create_keypair(args.bot)

    contact = meshenger_contact(args.name, pub_hex, args.ip)
    payload = json.dumps(contact, separators=(",", ":"))

    os.makedirs(QR_DIR, exist_ok=True)
    out = os.path.join(QR_DIR, f"{args.bot}.png")
    img = qrcode.make(payload, box_size=12, border=4)
    img.save(out)
    print(f"QR written to {out}", file=sys.stderr)
    print(payload)

    if args.manifest:
        from contact_manifest import build_manifest, encode_qr_payload
        seed = bytes(sk)[:32]
        manifest = build_manifest(
            seed, agent_id=args.agent_id or args.bot, name=args.name,
            addresses=args.ip, expiry=int(time.time()) + args.expiry_days * 86400,
            nostr_pubkey_hex=args.nostr_pubkey, relays=args.relay,
            discovery_url=args.discovery_url)
        mjson = os.path.join(QR_DIR, f"{args.bot}-manifest.json")
        with open(mjson, "w") as f:
            json.dump(manifest, f, indent=2)
        mpng = os.path.join(QR_DIR, f"{args.bot}-manifest.png")
        qrcode.make(encode_qr_payload(manifest), box_size=10, border=4).save(mpng)
        print(f"signed manifest QR written to {mpng} + {mjson}", file=sys.stderr)


if __name__ == "__main__":
    main()
