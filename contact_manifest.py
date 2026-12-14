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
import hashlib
import ipaddress
import json
import re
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

# SID id (sid/0.2, schema/sid.schema.json:25-29): the certificate id verbatim.
SID_ID_RE = re.compile(r"^sid_[a-z0-9][a-z0-9-]{0,91}$")
# CARD acting_hash (card-protocol schema): sha256 hex over the 7 acting keys.
ACTING_HASH_RE = re.compile(r"^(sha256:)?[0-9a-f]{64}$")
CARD_ID_RE = re.compile(r"^dna_[A-Za-z0-9._-]{1,92}$")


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


def normalize_acting_hash(value) -> str:
    """CARD acting_hash as bare lowercase 64-hex (spec text writes
    `sha256:<hex>`, the schema pattern is bare hex; both are accepted)."""
    if not isinstance(value, str):
        raise ManifestError(f"acting_hash must be a str, got {type(value).__name__}")
    v = value.strip().lower()
    if v.startswith("sha256:"):
        v = v[len("sha256:"):]
    if not re.fullmatch(r"[0-9a-f]{64}", v):
        raise ManifestError("acting_hash must be a 64-hex sha256 digest")
    return v


def probe_digest(sid_id: str, card_id: str, acting_hash: str) -> str:
    """Digest that ties this endpoint's keys to its SID + CARD identity.
    It is what the Ed25519 binding proofs sign, so a manifest cannot be
    re-pointed at another character without breaking the proofs."""
    stmt = {"sid_id": sid_id, "card_id": card_id,
            "acting_hash": normalize_acting_hash(acting_hash)}
    return hashlib.sha256(canonical(stmt)).hexdigest()


def validate_identity(identity) -> dict:
    """Validate the SID/CARD reference the endpoint is bound to.
    Fail closed: a missing, malformed or half-filled reference is an
    error, never a silent pass."""
    if not isinstance(identity, dict):
        raise ManifestError("identity binding missing (need sid_id + acting_hash)")
    sid_id = identity.get("sid_id")
    if not isinstance(sid_id, str) or not SID_ID_RE.match(sid_id):
        raise ManifestError(
            f"sid_id missing or malformed (need ^sid_[a-z0-9][a-z0-9-]*$, "
            f"max 96 chars), got {sid_id!r}")
    if "acting_hash" not in identity:
        raise ManifestError("acting_hash missing: CARD reference required")
    acting_hash = normalize_acting_hash(identity.get("acting_hash"))
    card_id = identity.get("card_id") or ""
    if card_id and not CARD_ID_RE.match(card_id):
        raise ManifestError(f"card_id malformed (need ^dna_...), got {card_id!r}")
    return {"sid_id": sid_id, "card_id": card_id, "acting_hash": acting_hash}


def binding_proof(sk: SigningKey, agent_id: str, curve: str, public_key_hex: str,
                  protocol: str, subject: str | None = None) -> str:
    stmt = {"agent_id": agent_id, "curve": curve, "public_key": public_key_hex.lower(), "protocol": protocol}
    if subject is not None:
        stmt["subject"] = subject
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
    subject = b.get("subject")
    if subject is not None:
        if not isinstance(subject, str) or not re.fullmatch(r"[0-9a-f]{64}", subject):
            raise ManifestError("binding subject digest malformed")
        stmt["subject"] = subject
    try:
        VerifyKey(issuer_pub).verify(canonical(stmt), bytes.fromhex(proof))
    except (CryptoError, ValueError) as e:
        raise ManifestError("binding proof does not verify") from e


def build_manifest(seed: bytes, *, agent_id: str, name: str, addresses,
                   expiry: int, owner: str = "", tenant: str = "",
                   card_id: str = "", acting_hash: str = "",
                   identity: dict | None = None, card: dict | None = None,
                   card_fingerprint: str | None = None,
                   nostr_pubkey_hex: str | None = None, relays=(),
                   discovery_url: str = "",
                   binding_record: dict | None = None,
                   binding_card: dict | None = None) -> dict:
    """Build + sign a manifest. `seed` is the existing Meshenger Ed25519 seed.

    A Nostr pubkey, when given, is taken as-is from outside (its own keypair);
    it is never derived from `seed`.

    `identity` binds this endpoint's keys to a SID id and CARD acting_hash.
    When given it is validated (fail closed), stored under "identity", and its
    digest is signed into every binding proof. When absent the manifest is a
    discovery-only legacy card (the endpoint itself refuses to serve without
    a binding when identity is required).
    """
    if len(seed) != 32:
        raise ManifestError("Meshenger seed must be 32 bytes")
    if not agent_id or not name:
        raise ManifestError("agent_id and name are required")
    ident = validate_identity(identity) if identity is not None else None
    if ident is not None:
        card_id = ident["card_id"] or card_id
        acting_hash = ident["acting_hash"]
    elif card_id or acting_hash:
        raise ManifestError(
            "card_id/acting_hash given without identity: a CARD reference "
            "needs sid_id too (incomplete identity, refusing)")
    subject = probe_digest(ident["sid_id"], card_id, acting_hash) if ident else None
    sk = SigningKey(seed)
    issuer_pub = bytes(sk.verify_key)
    for a in addresses:
        ipaddress.ip_address(a)  # ValueError propagates on bad endpoint

    bindings = [{
        "curve": CURVE_ED25519, "protocol": "meshenger",
        "public_key": issuer_pub.hex(),
        "proof": binding_proof(sk, agent_id, CURVE_ED25519, issuer_pub.hex(),
                               "meshenger", subject),
        **({"subject": subject} if subject else {}),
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
            "proof": binding_proof(sk, agent_id, CURVE_SECP256K1, npub.hex(),
                                   "nostr", subject),
            **({"subject": subject} if subject else {}),
        })

    if card is not None:
        from card_genesis import verify_card
        verdict = verify_card(card, protocol="meshenger-compat",
                              require_identity=ident is not None,
                              expected_sid_id=(ident or {}).get("sid_id"),
                              expected_acting_hash=(ident or {}).get("acting_hash"))
        if not verdict.get("ok"):
            raise ManifestError(f"embedded card refused: {verdict.get('reason')}")
        if card.get("identity") != issuer_pub.hex():
            raise ManifestError("embedded card is not issued by this manifest issuer")
        if nostr_pubkey_hex is not None and \
                verdict.get("peer_pk") != _pub_hex_ok(nostr_pubkey_hex).hex():
            raise ManifestError("embedded card authorises a different Nostr key")
        if ident is None:
            raise ManifestError("embedded card requires an identity binding")
        if card_fingerprint and \
                card_fingerprint.lower() != card["fingerprint"].lower():
            raise ManifestError("card_fingerprint does not match the embedded card")
        card_fingerprint = card["fingerprint"]
    # Canonical identity binding (helix.agent-identity-binding/1): the triple
    # gets its own signature, because a genesis signature attests the genesis,
    # not the (sid_id, card_id, acting_hash) fact. Verified against the card
    # before it is published, so a manifest cannot ship a bad record.
    if binding_record is not None:
        from card_genesis import verify_binding_record
        # The card this record binds is cross-checked even when it is not
        # embedded in the manifest (the full card rides in its own QR).
        ref_card = card if card is not None else binding_card
        if ref_card is None:
            raise ManifestError(
                "binding_record needs the card it binds (nothing to cross-check)")
        verdict = verify_binding_record(
            binding_record, card=ref_card, expected_door="mesh",
            expected_sid_id=ident["sid_id"] if ident else None,
            expected_acting_hash=ident["acting_hash"] if ident else None)
        if not verdict.get("ok"):
            raise ManifestError(f"binding_record refused: {verdict.get('reason')}")
        if ident is None:
            raise ManifestError("binding_record requires an identity block")

    if card_fingerprint is not None:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", str(card_fingerprint)):
            raise ManifestError("card_fingerprint must be a 64-hex sha256 digest")
        card_fingerprint = str(card_fingerprint).lower()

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
        **({"identity": ident} if ident else {}),
        **({"card": card} if card is not None else {}),
        **({"card_fingerprint": card_fingerprint} if card_fingerprint else {}),
        **({"identity_binding": binding_record} if binding_record else {}),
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


def verify_manifest(manifest, now: int | None = None,
                    require_identity: bool = False) -> dict:
    """Validate signature, expiry, issuer curve, bindings, identity and
    endpoints. Returns the manifest body (without signature) on success;
    raises ManifestError otherwise. Fail closed.

    require_identity=True is what an endpoint uses for its own card: the
    SID/CARD binding must be present, well-formed, and signed into every
    binding proof.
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
    identity = manifest.get("identity")
    if require_identity and identity is None:
        raise ManifestError(
            "identity binding absent: endpoint must bind its keys to a SID id "
            "and CARD acting_hash (fail closed)")
    subject = None
    if identity is not None:
        ident = validate_identity(identity)
        card_id = manifest.get("card_id") or ""
        if card_id and ident["card_id"] and card_id != ident["card_id"]:
            raise ManifestError("card_id mismatch between manifest and identity")
        if manifest.get("acting_hash") and \
                normalize_acting_hash(manifest["acting_hash"]) != ident["acting_hash"]:
            raise ManifestError("acting_hash mismatch between manifest and identity")
        subject = probe_digest(ident["sid_id"], ident["card_id"] or card_id,
                               ident["acting_hash"])
    seen_keys, seen_bytes = set(), {}
    for b in bindings:
        if not isinstance(b, dict):
            raise ManifestError("binding must be an object")
        _verify_proof(issuer_pub, manifest["agent_id"], b)
        if subject is None and "subject" in b:
            raise ManifestError(
                "binding carries a SID/CARD subject but the manifest has no identity")
        if subject is not None and b.get("subject") != subject:
            raise ManifestError(
                "binding subject does not match this manifest's SID/CARD identity")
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
    card_fingerprint = manifest.get("card_fingerprint")
    if card_fingerprint is not None and \
            not re.fullmatch(r"[0-9a-f]{64}", str(card_fingerprint)):
        raise ManifestError("card_fingerprint must be a 64-hex sha256 digest")
    embedded_card = manifest.get("card")
    if embedded_card is not None:
        if card_fingerprint and \
                str(card_fingerprint).lower() != embedded_card.get("fingerprint", "").lower():
            raise ManifestError("card_fingerprint does not match the embedded card")
        from card_genesis import verify_card
        verdict = verify_card(
            embedded_card, now=now, protocol="meshenger-compat",
            require_identity=require_identity,
            expected_sid_id=(identity or {}).get("sid_id") if identity else None,
            expected_acting_hash=(identity or {}).get("acting_hash") if identity else None)
        if not verdict.get("ok"):
            raise ManifestError(f"embedded card refused: {verdict.get('reason')}")
        if embedded_card.get("identity") != issuer_pub.hex():
            raise ManifestError("embedded card is not issued by this manifest issuer")
    record = manifest.get("identity_binding")
    if record is not None:
        from card_genesis import verify_binding_record
        if identity is None:
            raise ManifestError("identity_binding present without an identity block")
        verdict = verify_binding_record(
            record, card=embedded_card, expected_door="mesh", now=now,
            expected_sid_id=identity.get("sid_id"),
            expected_acting_hash=identity.get("acting_hash"))
        if not verdict.get("ok"):
            raise ManifestError(f"identity_binding refused: {verdict.get('reason')}")
        if embedded_card is None and (
                record["sid_id"] != identity["sid_id"] or
                record["acting_hash"] != normalize_acting_hash(
                    identity["acting_hash"])):
            raise ManifestError(
                "identity_binding disagrees with the manifest's identity block")
        if card_fingerprint and (record.get("carrier") or {}).get("ref") and \
                not str(card_fingerprint).lower().startswith(
                    record["carrier"]["ref"].lower()):
            raise ManifestError(
                "identity_binding points at a different card than card_fingerprint")
    return body


def verify_endpoint_identity(manifest, *, sid_id: str | None = None,
                             acting_hash: str | None = None,
                             card_id: str | None = None,
                             now: int | None = None) -> dict:
    """Check a verified manifest against the SID/CARD reference the
    endpoint was started with. Any mismatch (or a missing reference)
    raises: the endpoint then refuses to serve. Returns the identity."""
    body = verify_manifest(manifest, now=now, require_identity=True)
    ident = validate_identity(body["identity"])
    # Accept either carrier: the signed canonical record, or a genesis whose
    # own signed identity fields carry the triple. A manifest that carries
    # neither still binds its keys to the triple through the signed `subject`
    # in every binding proof, which verify_manifest already checked.
    record = body.get("identity_binding")
    if record is not None or body.get("card") is not None:
        from card_genesis import verify_identity_binding
        verdict = verify_identity_binding(
            body.get("card"), record, expected_door="mesh", now=now,
            expected_sid_id=ident["sid_id"],
            expected_acting_hash=ident["acting_hash"])
        if not verdict.get("ok"):
            raise ManifestError(
                f"identity binding refused ({verdict.get('reason')})")
    if sid_id is not None and ident["sid_id"] != sid_id:
        raise ManifestError(
            f"sid_id mismatch: endpoint is {sid_id!r}, manifest says {ident['sid_id']!r}")
    if acting_hash is not None and \
            ident["acting_hash"] != normalize_acting_hash(acting_hash):
        raise ManifestError(
            f"acting_hash mismatch: endpoint CARD {normalize_acting_hash(acting_hash)}, "
            f"manifest binds {ident['acting_hash']}")
    if card_id is not None and ident["card_id"] and ident["card_id"] != card_id:
        raise ManifestError(
            f"card_id mismatch: endpoint {card_id!r}, manifest {ident['card_id']!r}")
    return ident


def encode_qr_payload(manifest: dict) -> str:
    raw = base64.urlsafe_b64encode(canonical(manifest)).decode("ascii").rstrip("=")
    return QR_PREFIX + raw


def decode_qr_payload(payload, now: int | None = None,
                      require_identity: bool = False) -> dict:
    """Decode an offline signed-QR payload and verify it. Fail closed."""
    if not isinstance(payload, str) or not payload.startswith(QR_PREFIX):
        raise ManifestError("not a helix-contact-manifest payload (wrong/missing prefix)")
    blob = payload[len(QR_PREFIX):]
    try:
        raw = base64.urlsafe_b64decode(blob + "=" * (-len(blob) % 4))
        manifest = json.loads(raw.decode("utf-8"))
    except Exception as e:
        raise ManifestError(f"QR payload does not decode: {e}") from e
    verify_manifest(manifest, now=now, require_identity=require_identity)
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
