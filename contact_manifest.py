"""HELIX Contact Manifest v1: signed, expiring, offline-QR contact card.

Blueprint section J / section 6 (HELIX_ALL_IN_ONE_BLUEPRINT): a manifest
carries version, agent_id, display name, owner/tenant, card id + acting_hash,
expiry, issuer pubkey + signature, key bindings {curve, public_key, proof},
supported transports, and voice/video abilities. An offline QR holds the
signed minimal manifest when no server is reachable; validate signature,
expiry, origin, key curve and endpoint trust before creating a contact.
A scan never grants purchase or any other authority (discovery only).

Curve separation (J08/J12) is the point of this module:
- Meshenger identity is Ed25519 (mesh_crypto.py, bot key ~/.config/mesh-voice).
  It is also the manifest *issuer*: the manifest signature is Ed25519.
- Nostr identity is secp256k1 (32-byte x-only pubkey). A Nostr key is never
  derived from, converted from, or confused with the Ed25519 key; it can only
  be *bound* here when supplied externally, as its own binding entry.
- Bindings are protocol-checked: protocol "meshenger" requires curve
  "ed25519", protocol "nostr" requires curve "secp256k1". The same 32 bytes
  under two different curves is rejected as cross-protocol confusion.
- A binding "proof" is the issuer's Ed25519 signature over the canonical
  binding statement. For the Meshenger binding that is a self-signature;
  for an external Nostr binding it proves the issuer *claims* that key for
  this agent_id. It does NOT prove possession of the Nostr secret key
  (no Schnorr proof is faked here).

The legacy Meshenger QR in gen_bot_qr.py ({"name","public_key","addresses"})
is unchanged: the Meshenger app parses exactly that. This manifest QR is a
separate payload with an unambiguous prefix:
    helix-contact-manifest:v1:<base64url(canonical signed manifest JSON)>
"""

import base64
import ipaddress
import json
import time

from nacl.exceptions import CryptoError
from nacl.signing import SigningKey, VerifyKey

MANIFEST_VERSION = 1
QR_PREFIX = "helix-contact-manifest:v1:"
MESHENGER_PORT = 10001

CURVE_ED25519 = "ed25519"          # Meshenger
CURVE_SECP256K1 = "secp256k1"      # Nostr
_PROTOCOL_CURVE = {"meshenger": CURVE_ED25519, "nostr": CURVE_SECP256K1}
_FORBIDDEN_KEYS = {"secret_key", "private_key", "nsec", "seed", "seckey", "sk"}


class ManifestError(ValueError):
    """Raised on any manifest validation failure (fail closed)."""


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _pub_hex_ok(value) -> bytes:
    if not isinstance(value, str):
        raise ManifestError(f"public_key must be hex str, got {type(value).__name__}")
    try:
        raw = bytes.fromhex(value)
    except ValueError as e:
        raise ManifestError(f"public_key is not hex: {e}") from e
    if len(raw) != 32:
        raise ManifestError(f"public_key must be 32 bytes, got {len(raw)}")
    return raw


def _check_no_secrets(obj, path="$"):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _FORBIDDEN_KEYS:
                raise ManifestError(f"secret field {path}.{k} must never appear in a manifest")
            _check_no_secrets(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _check_no_secrets(v, f"{path}[{i}]")


def binding_proof(sk: SigningKey, agent_id: str, curve: str, public_key_hex: str, protocol: str) -> str:
    stmt = {"agent_id": agent_id, "curve": curve, "public_key": public_key_hex.lower(), "protocol": protocol}
    return sk.sign(canonical(stmt)).signature.hex()


def _verify_proof(issuer_pub: bytes, agent_id: str, b: dict) -> None:
    if b.get("curve") not in (CURVE_ED25519, CURVE_SECP256K1):
        raise ManifestError("binding curve not allowed: %r" % b.get("curve"))
    curve, protocol = b["curve"], b.get("protocol")
    if _PROTOCOL_CURVE.get(protocol) != curve:
        raise ManifestError(
            f"curve/protocol confusion: protocol={protocol!r} requires curve "
            f"{_PROTOCOL_CURVE.get(protocol)!r}, got {curve!r}")
    pub = _pub_hex_ok(b.get("public_key"))
    proof = b.get("proof")
    if not isinstance(proof, str):
        raise ManifestError("binding proof missing")
    stmt = {"agent_id": agent_id, "curve": curve, "public_key": pub.hex(), "protocol": protocol}
    try:
        VerifyKey(issuer_pub).verify(canonical(stmt), bytes.fromhex(proof))
    except (CryptoError, ValueError) as e:
        raise ManifestError("binding proof does not verify") from e


def build_manifest(seed: bytes, *, agent_id: str, name: str, addresses,
                   expiry: int, owner: str = "", tenant: str = "",
                   card_id: str = "", acting_hash: str = "",
                   nostr_pubkey_hex: str | None = None, relays=(),
                   discovery_url: str = "") -> dict:
    """Build + sign a manifest. `seed` is the existing Meshenger Ed25519 seed.

    A Nostr pubkey, when given, is taken as-is from outside (its own keypair);
    it is never derived from `seed`.
    """
    if len(seed) != 32:
        raise ManifestError("Meshenger seed must be 32 bytes")
    if not agent_id or not name:
        raise ManifestError("agent_id and name are required")
    sk = SigningKey(seed)
    issuer_pub = bytes(sk.verify_key)
    for a in addresses:
        ipaddress.ip_address(a)  # ValueError propagates on bad endpoint

    bindings = [{
        "curve": CURVE_ED25519, "protocol": "meshenger",
        "public_key": issuer_pub.hex(),
        "proof": binding_proof(sk, agent_id, CURVE_ED25519, issuer_pub.hex(), "meshenger"),
    }]
    if nostr_pubkey_hex is not None:
        npub = _pub_hex_ok(nostr_pubkey_hex)
        if npub == issuer_pub:
            raise ManifestError(
                "Nostr secp256k1 pubkey equals the Meshenger Ed25519 pubkey bytes: "
                "cross-protocol confusion, refusing to bind")
        bindings.append({
            "curve": CURVE_SECP256K1, "protocol": "nostr",
            "public_key": npub.hex(),
            "proof": binding_proof(sk, agent_id, CURVE_SECP256K1, npub.hex(), "nostr"),
        })

    body = {
        "version": MANIFEST_VERSION,
        "agent_id": agent_id,
        "name": name,
        "owner": owner,
        "tenant": tenant,
        "card_id": card_id,
        "acting_hash": acting_hash,
        "expiry": int(expiry),
        "issuer": {"curve": CURVE_ED25519, "public_key": issuer_pub.hex()},
        "key_bindings": bindings,
        "transports": {
            "meshenger": {"addresses": list(addresses), "port": MESHENGER_PORT},
            **({"nostr": {"relays": list(relays)}} if relays else {}),
        },
        "abilities": {"voice": True, "video": False},
        # Discovery only: a scan creates no authority (no purchases, no grants).
        "capabilities": ["contact_discovery"],
        **({"discovery_url": discovery_url} if discovery_url else {}),
    }
    manifest = dict(body)
    manifest["signature"] = sk.sign(canonical(body)).signature.hex()
    return manifest


def verify_manifest(manifest, now: int | None = None) -> dict:
    """Validate signature, expiry, issuer curve, bindings and endpoints.

    Returns the manifest body (without signature) on success; raises
    ManifestError otherwise. Fail closed.
    """
    if now is None:
        now = int(time.time())
    if not isinstance(manifest, dict):
        raise ManifestError("manifest must be a JSON object")
    _check_no_secrets(manifest)
    if manifest.get("version") != MANIFEST_VERSION:
        raise ManifestError(f"unsupported manifest version: {manifest.get('version')!r}")
    expiry = manifest.get("expiry")
    if not isinstance(expiry, int) or expiry <= now:
        raise ManifestError("manifest expired or expiry missing")
    issuer = manifest.get("issuer") or {}
    if issuer.get("curve") != CURVE_ED25519:
        raise ManifestError(
            f"issuer curve must be {CURVE_ED25519!r} (Meshenger), got {issuer.get('curve')!r}")
    issuer_pub = _pub_hex_ok(issuer.get("public_key"))
    sig_hex = manifest.get("signature")
    if not isinstance(sig_hex, str):
        raise ManifestError("manifest signature missing")
    body = {k: v for k, v in manifest.items() if k != "signature"}
    try:
        VerifyKey(issuer_pub).verify(canonical(body), bytes.fromhex(sig_hex))
    except (CryptoError, ValueError) as e:
        raise ManifestError("manifest signature does not verify") from e

    if not manifest.get("agent_id") or not manifest.get("name"):
        raise ManifestError("agent_id and name are required")
    if manifest.get("capabilities") not in (None, ["contact_discovery"]):
        raise ManifestError("manifest capabilities must be discovery-only")

    bindings = manifest.get("key_bindings")
    if not isinstance(bindings, list) or not bindings:
        raise ManifestError("key_bindings missing")
    seen_keys, seen_bytes = set(), {}
    for b in bindings:
        if not isinstance(b, dict):
            raise ManifestError("binding must be an object")
        _verify_proof(issuer_pub, manifest["agent_id"], b)
        pub = bytes.fromhex(b["public_key"])
        key = (b["curve"], pub.hex())
        if key in seen_keys:
            raise ManifestError(f"duplicate binding {key[0]}:{key[1][:8]}...")
        seen_keys.add(key)
        if seen_bytes.get(pub, b["curve"]) != b["curve"]:
            raise ManifestError(
                "same public-key bytes bound under two different curves: "
                "cross-protocol (Ed25519/secp256k1) confusion")
        seen_bytes[pub] = b["curve"]

    mesh = (manifest.get("transports") or {}).get("meshenger") or {}
    for a in mesh.get("addresses") or []:
        try:
            ipaddress.ip_address(a)
        except ValueError as e:
            raise ManifestError(f"bad meshenger address {a!r}") from e
    if mesh.get("port", MESHENGER_PORT) != MESHENGER_PORT:
        raise ManifestError(f"manifest meshenger port must be {MESHENGER_PORT}")
    url = manifest.get("discovery_url", "")
    if url and not url.startswith("https://"):
        raise ManifestError("discovery_url must be https")
    return body


def encode_qr_payload(manifest: dict) -> str:
    raw = base64.urlsafe_b64encode(canonical(manifest)).decode("ascii").rstrip("=")
    return QR_PREFIX + raw


def decode_qr_payload(payload, now: int | None = None) -> dict:
    """Decode an offline signed-QR payload and verify it. Fail closed."""
    if not isinstance(payload, str) or not payload.startswith(QR_PREFIX):
        raise ManifestError("not a helix-contact-manifest payload (wrong/missing prefix)")
    blob = payload[len(QR_PREFIX):]
    try:
        raw = base64.urlsafe_b64decode(blob + "=" * (-len(blob) % 4))
        manifest = json.loads(raw.decode("utf-8"))
    except Exception as e:
        raise ManifestError(f"QR payload does not decode: {e}") from e
    verify_manifest(manifest, now=now)
    return manifest


if __name__ == "__main__":
    import argparse, sys
    ap = argparse.ArgumentParser(description="verify a signed HELIX contact manifest JSON file")
    ap.add_argument("file")
    args = ap.parse_args()
    with open(args.file) as f:
        m = json.load(f)
    body = verify_manifest(m)
    print(f"OK agent_id={body['agent_id']} name={body['name']!r} "
          f"bindings={[(b['protocol'], b['curve']) for b in body['key_bindings']]}")
    sys.exit(0)
