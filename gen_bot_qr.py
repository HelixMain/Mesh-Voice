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
    ap.add_argument("--sid-id", default=os.environ.get("MESH_VOICE_SID_ID"),
                    help="SID id (sid_...) this endpoint stands for; with "
                         "--acting-hash it binds the keys to SID + CARD "
                         "(default: $MESH_VOICE_SID_ID)")
    ap.add_argument("--card-id", default=os.environ.get("MESH_VOICE_CARD_ID"),
                    help="CARD id (dna_...) of the acting card "
                         "(default: $MESH_VOICE_CARD_ID)")
    ap.add_argument("--acting-hash", default=os.environ.get("MESH_VOICE_CARD_ACTING_HASH"),
                    help="CARD acting_hash, sha256 hex over the 7 acting keys "
                         "(default: $MESH_VOICE_CARD_ACTING_HASH)")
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
        identity = None
        # Guard (section 14 finding): regenerating a manifest without the
        # SID/CARD identity silently replaces an identity-bound manifest
        # with a discovery-only one, and a --require-identity endpoint then
        # refuses to restart. Fail closed here instead of clobbering it.
        _existing = os.path.join(QR_DIR, f"{args.bot}-manifest.json")
        if not (args.sid_id or args.acting_hash or args.card_id) \
                and os.path.isfile(_existing):
            try:
                with open(_existing) as f:
                    _prev = json.load(f)
            except (OSError, ValueError):
                _prev = {}
            if _prev.get("identity"):
                sys.exit(f"refusing to overwrite identity-bound manifest "
                         f"{_existing} without --sid-id/--acting-hash; "
                         f"pass the identity args or remove the file first")
        if args.sid_id or args.acting_hash or args.card_id:
            # Half a SID/CARD reference is an error, never a silent pass.
            if not (args.sid_id and args.acting_hash):
                sys.exit("--sid-id and --acting-hash are required together "
                         "(a SID without its CARD acting_hash is not a binding)")
            identity = {"sid_id": args.sid_id,
                        "card_id": args.card_id or "",
                        "acting_hash": args.acting_hash}
        card = None
        if identity is not None:
            from card_genesis import build_card
            nostr_pub = args.nostr_pubkey
            if not nostr_pub:
                npath = os.path.join(CONFIG_DIR, f"{args.bot}.nostr.key")
                if os.path.isfile(npath):
                    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
                    from nostr_layer2 import pubkey_hex
                    with open(npath, "rb") as f:
                        nostr_pub = pubkey_hex(f.read().strip())
            if not nostr_pub:
                sys.exit("identity binding needs the Layer-2 Nostr pubkey: "
                         "pass --nostr-pubkey or create "
                         f"{os.path.join(CONFIG_DIR, args.bot + '.nostr.key')}")
            card = build_card(
                seed, nostr_pub, relays=args.relay,
                expiry=int(time.time()) + args.expiry_days * 86400,
                sid_id=identity["sid_id"], card_id=identity["card_id"],
                acting_hash=identity["acting_hash"])
        record = None
        if identity and card:
            from card_genesis import build_binding_record
            record = build_binding_record(
                card, seed, carrier_ref=card["fingerprint"][:16],
                expires_at=int(time.time()) + args.expiry_days * 86400)
        manifest = build_manifest(
            seed, agent_id=args.agent_id or args.bot, name=args.name,
            addresses=args.ip, expiry=int(time.time()) + args.expiry_days * 86400,
            identity=identity,
            card_fingerprint=(card or {}).get("fingerprint"),
            nostr_pubkey_hex=args.nostr_pubkey or
            (card["bindings"][0]["public_key"] if card else None),
            relays=args.relay,
            discovery_url=args.discovery_url)
        mjson = os.path.join(QR_DIR, f"{args.bot}-manifest.json")
        with open(mjson, "w") as f:
            json.dump(manifest, f, indent=2)
        mpng = os.path.join(QR_DIR, f"{args.bot}-manifest.png")
        qrcode.make(encode_qr_payload(manifest), box_size=10, border=4).save(mpng)
        print(f"signed manifest QR written to {mpng} + {mjson}", file=sys.stderr)
        if identity:
            print(f"identity binding: sid_id={identity['sid_id']} "
                  f"card_id={identity['card_id'] or '-'} "
                  f"acting_hash={identity['acting_hash']}", file=sys.stderr)
            # The full card (~1 KB) does not fit beside the manifest in one
            # QR (version 41 > 40), so it gets its own signed QR; the manifest
            # carries its fingerprint, and both files sit together in qr/.
            from card_genesis import QR_PREFIX as CARD_QR_PREFIX, canonical_json
            import base64 as _b64
            cjson = os.path.join(QR_DIR, f"{args.bot}-card.json")
            with open(cjson, "w") as f:
                json.dump(card, f, indent=2)
            cqr = os.path.join(QR_DIR, f"{args.bot}-card.png")
            blob = _b64.urlsafe_b64encode(
                canonical_json(card).encode("utf-8")).decode("ascii").rstrip("=")
            qrcode.make(CARD_QR_PREFIX + blob, box_size=10,
                        border=4).save(cqr)
            print(f"card genesis fp={card['fingerprint']} written to "
                  f"{cqr} + {cjson}", file=sys.stderr)
            if record is not None:
                # The record does not fit in the manifest QR (version 41), so
                # like the card it is published as its own signed QR; the
                # manifest JSON file also carries it, where size is not a
                # constraint, and its signature covers it there.
                bjson = os.path.join(QR_DIR, f"{args.bot}-binding.json")
                with open(bjson, "w") as f:
                    json.dump(record, f, indent=2)
                bpng = os.path.join(QR_DIR, f"{args.bot}-binding.png")
                _bp = _b64.urlsafe_b64encode(
                    canonical_json(record).encode("utf-8")).decode("ascii")
                qrcode.make("helix-identity-binding:v1:" + _bp.rstrip("="),
                            box_size=10, border=4).save(bpng)
                print(f"identity binding record ({record['schema']}, door="
                      f"{record['door']}, signer={record['signer_pubkey']['value'][:16]}…) "
                      f"written to {bpng} + {bjson}", file=sys.stderr)


if __name__ == "__main__":
    main()
