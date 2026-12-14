"""Card Genesis v1 for the Meshenger door (mesh-voice side).

The shared mesh adapter (Agent-Mesh, docs/mesh-adapter.md, commit 49e541a)
authenticates a peer at handshake, before any media object exists, with a
signed card:

    {v, curve, identity, protocol, abilities, relays, issued_at, expiry,
     bindings[], fingerprint, signature}

- fingerprint = SHA-256 over canonical JSON of the body (every field except
  fingerprint and signature): sorted keys, compact, arrays in order.
- signature = issuer signature over the fingerprint digest. On the
  Meshenger door the issuer is Ed25519 (the Meshenger/Mesh-Voice device key),
  so the signature is Ed25519.
- The Ed25519 issuer binds the secp256k1 Nostr signalling key with its own
  proof: Ed25519 signature over SHA-256 of the canonical binding statement
  {agent_id, curve, public_key, protocol}. The Nostr key is supplied from
  outside and is never derived from the Ed25519 seed.

This module is a byte-exact peer of Agent-Mesh's src/services/mesh/card.ts:
same canonicalisation, same statement, same digest, so either side can
recompute the other's fingerprint.

mesh-voice extension (signed, fail closed): the SID id and CARD acting_hash
of the character this endpoint stands for ride inside each binding object as
extra signed fields (sid_id, card_id, acting_hash). They are part of the
card body, therefore covered by the fingerprint, and a card without them (or
with a stale/mismatched reference) is refused when identity is required.
Those fields are additive: Agent-Mesh's verifier ignores unknown binding
fields but still hashes them, so the fingerprints agree.

Which key is which, decided with OMO (2026-12-14), so nobody reopens it: the
Card Genesis `identity` and the identity-binding record's `pubkey` are the same
Ed25519 Meshenger device key, the one a caller dials to reach this door and the
one the QR carries; the secp256k1 Nostr key is the Layer-2 *signalling* key,
bound inside `bindings[]` and never the record's pubkey or signer. Channel
identity and door identity are deliberately separate keys.

Refusals (all before media): missing card, tampered body, wrong sender,
expired/future-dated, wrong door, wrong curve, cross-curve key reuse, and a
binding that lacks or contradicts the SID/CARD reference.
"""

import base64
import calendar
import hashlib
import json
import re
import time

from nacl.exceptions import CryptoError
from nacl.signing import SigningKey, VerifyKey

CARD_VERSION = 1
QR_PREFIX = "helix-card-genesis:v1:"
PROTOCOL = "meshenger-compat"
CURVE_ED25519 = "ed25519"
CURVE_SECP256K1 = "secp256k1"
_DOOR_CURVE = {"meshenger-compat": CURVE_ED25519,
               "agent-mesh-native": CURVE_SECP256K1}
MAX_CLOCK_SKEW_S = 300
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SID_ID_RE = re.compile(r"^sid_[a-z0-9][a-z0-9-]{0,91}$")

ABILITY_KEYS = ("audio", "videoSend", "videoReceive", "chat",
                "trickleIce", "storeAndForward")

# What this endpoint can actually do on this door. videoSend is false (no
# camera/avatar track), trickleIce is false (aiortc gathers into the SDP),
# and chat is true since Layer-2 chat is answered spoken + textual.
MESHENGER_ABILITIES = {
    "audio": True,
    "videoSend": False,
    "videoReceive": True,
    "chat": True,
    "trickleIce": False,
    "storeAndForward": False,
}


class CardError(ValueError):
    """Raised when a card cannot be built or a reference is malformed."""


def canonical_json(value) -> str:
    """Deterministic JSON: sorted keys, compact, no undefined.

    Mirrors Agent-Mesh's canonicalJson exactly (keys sorted, compact
    separators, arrays in order)."""
    if value is None or not isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    items = [(k, v) for k, v in value.items() if v is not None]
    items.sort(key=lambda kv: kv[0])
    return "{" + ",".join(
        json.dumps(k, ensure_ascii=False) + ":" + canonical_json(v)
        for k, v in items) + "}"


def digest_of(value) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def to_hex(raw: bytes) -> str:
    return raw.hex()


def from_hex(text: str) -> bytes:
    clean = str(text).strip().lower()
    if len(clean) % 2:
        raise CardError("hex string has odd length")
    try:
        return bytes.fromhex(clean)
    except ValueError as e:
        raise CardError(f"not hex: {e}") from e


def binding_statement(identity: str, curve: str, public_key: str,
                      protocol: str) -> str:
    """The canonical statement an issuer signs to bind another key.
    Byte-identical to Agent-Mesh's bindingStatement()."""
    return canonical_json({
        "agent_id": identity.lower(),
        "curve": curve,
        "public_key": public_key.lower(),
        "protocol": protocol,
    })


def binding_proof(sk: SigningKey, identity: str, curve: str,
                  public_key: str, protocol: str) -> str:
    digest = from_hex(digest_of(binding_statement(identity, curve,
                                                  public_key, protocol)))
    return sk.sign(digest).signature.hex()


def normalize_acting_hash(value) -> str:
    v = str(value or "").strip().lower()
    if v.startswith("sha256:"):
        v = v[len("sha256:"):]
    if not HEX64.match(v):
        raise CardError("acting_hash must be a 64-hex sha256 digest")
    return v


def validate_identity(sid_id, acting_hash, card_id="") -> dict:
    if not isinstance(sid_id, str) or not SID_ID_RE.match(sid_id):
        raise CardError(f"sid_id missing or malformed, got {sid_id!r}")
    card_id = card_id or ""
    if card_id and not re.match(r"^dna_[A-Za-z0-9._-]{1,92}$", card_id):
        raise CardError(f"card_id malformed, got {card_id!r}")
    return {"sid_id": sid_id, "card_id": card_id,
            "acting_hash": normalize_acting_hash(acting_hash)}


# ------------------------------------------------ canonical identity binding
# helix.agent-identity-binding/1 (OMO agent-os/contracts/agent-identity-binding
# .json, landed 9cf5108). The genesis signature attests the genesis, not the
# (sid_id, card_id, acting_hash) triple, so the triple also gets its own signed
# record. Field set, canonical byte rule and refusal order follow the contract
# exactly; the contract's own mesh fixture verifies against this code.
BINDING_SCHEMA = "helix.agent-identity-binding/1"
BINDING_DOORS = ("browser", "mesh", "telephone")
BINDING_REQUIRED = ("schema", "sid_id", "card_id", "acting_hash", "pubkey",
                    "door", "issued_at", "signer_pubkey", "signature")
# card_hash pins the exact card bytes (bare hex); expires_at and carrier are
# optional. Timestamps are integer unix seconds after OMO's amendment
# (agent-phone f54d536): one spelling of an instant inside a signed body.
BINDING_OPTIONAL = ("card_hash", "expires_at", "carrier")
BINDING_CARRIER_KINDS = ("nostr-kind0", "card-genesis", "registry-file")
BINDING_ALGS = ("ed25519", "secp256k1-xonly")
BINDING_ENCODINGS = ("hex", "bech32")
CARD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")


def key_object(alg: str, encoding: str, value: str) -> dict:
    """Every key in a record has the same shape: never a bare hex string."""
    return {"alg": alg, "encoding": encoding, "value": value}


def key_value(key, field: str = "pubkey") -> str:
    """Read a key object strictly. A bare string is not a key object and is
    refused, because a reader must never special-case one key field."""
    if not isinstance(key, dict) or set(key) != {"alg", "encoding", "value"}:
        raise CardError(f"binding {field} must be an {{alg, encoding, value}} object")
    return str(key["value"]).lower()


def pinned_hex(pin) -> str:
    """Accept a pin as bare hex or as a key object; anything else is an error."""
    if isinstance(pin, dict):
        if pin.get("alg") != "ed25519" or pin.get("encoding") != "hex":
            raise CardError("pinned signer must be an ed25519/hex key")
        return key_value(pin, "signer_pubkey")
    if not isinstance(pin, str) or not HEX64.match(pin.strip().lower()):
        raise CardError("pinned signer must be 64-hex ed25519")
    return pin.strip().lower()


def binding_body(record) -> str:
    """The signed bytes: the record minus signature and carrier, sorted at
    every level, compact, UTF-8, no ASCII escaping."""
    if not isinstance(record, dict):
        raise CardError("binding record must be an object")
    body = {k: v for k, v in record.items() if k not in ("signature", "carrier")}
    return canonical_json(body)


def binding_digest(record) -> str:
    return hashlib.sha256(binding_body(record).encode("utf-8")).hexdigest()


def build_binding_record(card: dict, seed: bytes, *, door: str = "mesh",
                         issued_at=None, expires_at=None, signer_seed=None,
                         carrier_ref: str | None = None,
                         include_card_hash: bool = True) -> dict:
    """Sign the canonical (sid_id, card_id, acting_hash) triple for this card.

    `seed` is the Ed25519 issuer seed of the genesis: it is also the Door-1
    runtime key, and it is what `signer_pubkey` states. `signer_seed` lets a
    provisioned company identity key sign instead, in which case the genesis
    issuer stays the runtime key and the two differ, as the contract expects.
    """
    signer_sk = SigningKey(signer_seed if signer_seed is not None else seed)
    signer_pk = bytes(signer_sk.verify_key).hex()
    if len(seed) != 32:
        raise CardError("Meshenger seed must be 32 bytes")
    issuer_pk = bytes(SigningKey(seed).verify_key).hex()
    if card.get("identity") != issuer_pk:
        raise CardError("card is not issued by this seed")
    if door not in BINDING_DOORS:
        raise CardError(f"unknown door {door!r}")
    sid_id, card_id, acting = _card_triple(card)
    now = int(time.time())
    record = {
        "schema": BINDING_SCHEMA,
        "sid_id": sid_id,
        "card_id": card_id,
        "acting_hash": acting,
        "pubkey": {"alg": "ed25519", "encoding": "hex", "value": issuer_pk},
        "door": door,
        "issued_at": int(issued_at if issued_at is not None else now),
        "signer_pubkey": key_object("ed25519", "hex", signer_pk),
    }
    if include_card_hash:
        fingerprint = card.get("fingerprint")
        if not isinstance(fingerprint, str) or not HEX64.match(fingerprint.lower()):
            raise CardError("card has no fingerprint to pin as card_hash")
        record["card_hash"] = fingerprint.lower()
    if expires_at is not None:
        record["expires_at"] = int(expires_at)
    if carrier_ref:
        record["carrier"] = {"kind": "card-genesis", "ref": str(carrier_ref)}
    record["signature"] = signer_sk.sign(
        binding_body(record).encode("utf-8")).signature.hex()
    return record


def _card_triple(card) -> tuple:
    """sid_id, card_id, canonical acting_hash from a verified genesis."""
    bindings = card.get("bindings") or []
    if not bindings or not isinstance(bindings[0], dict):
        raise CardError("card carries no binding to read the identity from")
    sid_id = bindings[0].get("sid_id")
    if not isinstance(sid_id, str) or not SID_ID_RE.match(sid_id):
        raise CardError("card binding lacks a valid SID id")
    card_id = bindings[0].get("card_id") or ""
    if not card_id or not CARD_ID_RE.match(card_id):
        raise CardError("card binding lacks a valid card_id")
    acting = normalize_acting_hash(bindings[0].get("acting_hash"))
    return sid_id, card_id, acting


def _binding_shape_error(record) -> str | None:
    if not isinstance(record, dict):
        return "binding record missing"
    extra = set(record) - set(BINDING_REQUIRED) - set(BINDING_OPTIONAL)
    if extra:
        return f"binding record carries unknown fields {sorted(extra)}"
    missing = [k for k in BINDING_REQUIRED if k not in record]
    if missing:
        return f"binding record lacks {missing}"
    if record["schema"] != BINDING_SCHEMA:
        return f"unknown binding schema {record['schema']!r}"
    if not isinstance(record["sid_id"], str) or             not SID_ID_RE.match(record["sid_id"]):
        return "binding sid_id malformed (need sid_... underscore form)"
    if not isinstance(record["card_id"], str) or             not CARD_ID_RE.match(record["card_id"]):
        return "binding card_id malformed"
    if not isinstance(record["acting_hash"], str) or             not HEX64.match(record["acting_hash"]):
        return "binding acting_hash must be bare lowercase 64-hex (no sha256:)"
    if "card_hash" in record and (
            not isinstance(record["card_hash"], str) or
            not HEX64.match(record["card_hash"])):
        return "binding card_hash must be bare lowercase 64-hex (no sha256:)"
    pk = record["pubkey"]
    if not isinstance(pk, dict) or set(pk) != {"alg", "encoding", "value"}:
        return "binding pubkey must be {alg, encoding, value}"
    if pk.get("alg") not in BINDING_ALGS:
        return f"binding pubkey alg not allowed: {pk.get('alg')!r}"
    if pk.get("encoding") not in BINDING_ENCODINGS:
        return f"binding pubkey encoding not allowed: {pk.get('encoding')!r}"
    if not isinstance(pk.get("value"), str) or not 16 <= len(pk["value"]) <= 128:
        return "binding pubkey value malformed"
    if record["door"] not in BINDING_DOORS:
        return f"binding door not allowed: {record['door']!r}"
    for field in ("issued_at", "expires_at"):
        if field in record:
            value = record[field]
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                return (f"binding {field} must be integer unix seconds, "
                        f"not {type(value).__name__}")
    signer = record["signer_pubkey"]
    if not isinstance(signer, dict) or set(signer) != {"alg", "encoding", "value"}:
        return "binding signer_pubkey must be an {alg, encoding, value} object"
    if signer.get("alg") != "ed25519" or signer.get("encoding") != "hex":
        return "binding signer_pubkey must be ed25519/hex"
    if not isinstance(signer.get("value"), str) or not HEX64.match(signer["value"].lower()):
        return "binding signer_pubkey.value must be 64-hex"
    sig = record["signature"]
    if not isinstance(sig, str) or not re.fullmatch(r"[0-9a-f]{128}", sig):
        return "binding signature must be 128 hex"
    carrier = record.get("carrier")
    if carrier is not None:
        if not isinstance(carrier, dict) or set(carrier) - {"kind", "ref"} or \
                carrier.get("kind") not in BINDING_CARRIER_KINDS:
            return "binding carrier must be {kind, ref} with a known kind"
        if not isinstance(carrier.get("ref", ""), str) or \
                len(carrier.get("ref", "")) > 256:
            return "binding carrier ref malformed"
    return None


def verify_binding_record(record, *, card=None, expected_door: str = "mesh",
                          pinned_signer=None, expected_sid_id=None,
                          expected_acting_hash=None, now=None) -> dict:
    """Verify a helix.agent-identity-binding/1 record, fail closed.

    Refusal order is the contract's: schema, shape and extra fields, signature
    against the pinned signer (never the signer named in the record itself),
    acting_hash recomputed from the card, door, expiry/issued skew, and finally
    agreement with the card's own triple.
    """
    shape = _binding_shape_error(record)
    if shape:
        return {"ok": False, "reason": shape}
    now = int(now if now is not None else time.time())

    signer = key_value(record["signer_pubkey"], "signer_pubkey")
    if pinned_signer is not None:
        # A provisioned identity key (the contract's company key) is pinned by
        # the reader from provisioning; the record may not name its own trust
        # anchor, so the pin decides and nothing else is accepted.
        try:
            pin = pinned_hex(pinned_signer)
        except CardError as e:
            return {"ok": False, "reason": str(e)}
        if pin != signer:
            return {"ok": False,
                    "reason": "binding signer_pubkey is not the pinned identity key"}
    elif card is not None and str(card.get("identity", "")).lower() != signer:
        return {"ok": False,
                "reason": "binding was not signed by the card's issuer key"}
    try:
        VerifyKey(from_hex(signer)).verify(
            binding_body(record).encode("utf-8"), from_hex(record["signature"]))
    except (CryptoError, ValueError, CardError):
        return {"ok": False, "reason": "binding signature does not verify"}

    if record["door"] != expected_door:
        return {"ok": False,
                "reason": f"binding is for the {record['door']} door, not {expected_door}"}
    issued = record["issued_at"]
    if issued > now + MAX_CLOCK_SKEW_S:
        return {"ok": False, "reason": "binding issued in the future"}
    if "expires_at" in record:
        if record["expires_at"] <= now:
            return {"ok": False, "reason": "binding expired"}
        if record["expires_at"] < issued:
            return {"ok": False, "reason": "binding expires before it was issued"}

    # The triple is cross-checked against the card, never trusted from the
    # record alone: a record can be old, a card cannot lie about its bytes.
    if card is not None:
        try:
            sid_id, card_id, acting = _card_triple(card)
        except CardError as e:
            return {"ok": False, "reason": str(e)}
        if record["sid_id"] != sid_id:
            return {"ok": False, "reason": "binding SID does not match the card"}
        if record["card_id"] != card_id:
            return {"ok": False, "reason": "binding card_id does not match the card"}
        if record["acting_hash"] != acting:
            return {"ok": False,
                    "reason": "binding acting_hash does not match the card"}
        pk = record["pubkey"]
        if pk["alg"] == "ed25519" and pk["encoding"] == "hex" and \
                pk["value"].lower() != str(card.get("identity", "")).lower():
            return {"ok": False,
                    "reason": "binding pubkey is not the card's runtime identity key"}
        if "card_hash" in record and \
                record["card_hash"] != str(card.get("fingerprint", "")).lower():
            return {"ok": False,
                    "reason": "binding card_hash does not match the card's bytes"}
    if expected_sid_id and record["sid_id"] != expected_sid_id:
        return {"ok": False, "reason": "binding SID is not this endpoint's"}
    if expected_acting_hash and record["acting_hash"] != \
            normalize_acting_hash(expected_acting_hash):
        return {"ok": False, "reason": "binding CARD acting_hash is stale/mismatched"}
    return {"ok": True, "source": "record", "sid_id": record["sid_id"],
            "card_id": record["card_id"], "acting_hash": record["acting_hash"],
            "signer_pubkey": signer, "door": record["door"],
            "card_hash": record.get("card_hash")}


def verify_identity_binding(card, record=None, *, pinned_signer=None,
                            expected_door: str = "mesh", expected_sid_id=None,
                            expected_acting_hash=None, now=None) -> dict:
    """Accept either carrier: the signed canonical record, or the genesis's own
    signed identity fields. Both are checked against the card's triple, and a
    record must agree with the genesis it travels with."""
    if record is not None:
        return verify_binding_record(
            record, card=card, expected_door=expected_door,
            pinned_signer=pinned_signer, expected_sid_id=expected_sid_id,
            expected_acting_hash=expected_acting_hash, now=now)
    if not isinstance(card, dict):
        return {"ok": False,
                "reason": "no identity carrier: neither a signed record nor a card"}
    try:
        sid_id, card_id, acting = _card_triple(card)
    except CardError as e:
        return {"ok": False, "reason": f"genesis carries no identity: {e}"}
    if expected_sid_id and sid_id != expected_sid_id:
        return {"ok": False, "reason": "genesis SID is not this endpoint's"}
    if expected_acting_hash and acting != normalize_acting_hash(
            expected_acting_hash):
        return {"ok": False,
                "reason": "genesis CARD acting_hash is stale/mismatched"}
    return {"ok": True, "source": "genesis", "sid_id": sid_id,
            "card_id": card_id, "acting_hash": acting,
            "signer_pubkey": str(card.get("identity", "")).lower(), "door": None}


def build_card(seed: bytes, nostr_pubkey_hex: str, *, relays=(),
               abilities=None, expiry: int | None = None,
               issued_at: int | None = None, sid_id=None,
               card_id="", acting_hash=None, protocol=PROTOCOL) -> dict:
    """Ed25519-issue this endpoint's card and bind its secp256k1 key.

    `seed` is the existing Meshenger Ed25519 seed; `nostr_pubkey_hex` comes
    from the separately generated secp256k1 key. Curves are never derived
    from each other.
    """
    if len(seed) != 32:
        raise CardError("Meshenger seed must be 32 bytes")
    if protocol not in _DOOR_CURVE:
        raise CardError(f"unknown protocol {protocol!r}")
    sk = SigningKey(seed)
    identity = bytes(sk.verify_key).hex()
    npub = str(nostr_pubkey_hex or "").strip().lower()
    if not HEX64.match(npub):
        raise CardError("nostr public key must be 64 hex chars")
    if npub == identity:
        raise CardError("cross-curve confusion: same bytes for Ed25519 and secp256k1")
    abilities = dict(abilities or MESHENGER_ABILITIES)
    if set(abilities) != set(ABILITY_KEYS) or \
            not all(isinstance(abilities[k], bool) for k in ABILITY_KEYS):
        raise CardError(f"abilities must be exactly {ABILITY_KEYS} as booleans")
    now = int(time.time())
    body = {
        "v": CARD_VERSION,
        "curve": CURVE_ED25519,
        "identity": identity,
        "protocol": protocol,
        "abilities": abilities,
        "relays": [str(r) for r in relays],
        "issued_at": int(issued_at if issued_at is not None else now),
        "expiry": int(expiry if expiry is not None else now + 90 * 86400),
    }
    binding = {
        "curve": CURVE_SECP256K1,
        "protocol": protocol,
        "public_key": npub,
        "proof": binding_proof(sk, identity, CURVE_SECP256K1, npub, protocol),
    }
    if sid_id is not None or acting_hash is not None:
        ident = validate_identity(sid_id, acting_hash, card_id)
        binding.update(ident)
    body["bindings"] = [binding]
    fingerprint = digest_of(body)
    signature = sk.sign(from_hex(fingerprint)).signature.hex()
    return {**body, "fingerprint": fingerprint, "signature": signature}


def _shape_error(card) -> str | None:
    if not isinstance(card, dict):
        return "card missing"
    if card.get("v") != CARD_VERSION:
        return "unsupported card version"
    if card.get("curve") not in (CURVE_ED25519, CURVE_SECP256K1):
        return "unknown card curve"
    if not isinstance(card.get("identity"), str) or \
            not HEX64.match(card["identity"].lower()):
        return "bad card identity"
    proto = card.get("protocol")
    if proto not in _DOOR_CURVE:
        return "unknown card protocol"
    if card["curve"] != _DOOR_CURVE[proto]:
        return "card curve does not match its door"
    ab = card.get("abilities")
    if not isinstance(ab, dict) or set(ab) != set(ABILITY_KEYS) or \
            not all(isinstance(ab[k], bool) for k in ABILITY_KEYS):
        return "bad card abilities"
    relays = card.get("relays")
    if not isinstance(relays, list) or \
            not all(isinstance(r, str) for r in relays):
        return "bad card relays"
    if not isinstance(card.get("issued_at"), int) or \
            not isinstance(card.get("expiry"), int):
        return "bad card timestamps"
    if not isinstance(card.get("fingerprint"), str) or \
            not HEX64.match(card["fingerprint"].lower()):
        return "bad card fingerprint"
    if not isinstance(card.get("signature"), str) or \
            not re.match(r"^[0-9a-fA-F]+$", card["signature"]):
        return "bad card signature"
    if not isinstance(card.get("bindings"), list):
        return "bad card bindings"
    return None


def verify_card(card, *, sender_pk=None, protocol=PROTOCOL,
                expected_fingerprint=None, now=None, require_identity=False,
                expected_sid_id=None, expected_acting_hash=None,
                self_public_keys=()) -> dict:
    """Fail-closed Card Genesis check. Returns a verdict dict:

        {"ok": True, "peer_pk", "fingerprint", "sid_id", "acting_hash"}
        {"ok": False, "reason": ...}

    Never raises on a bad card; it refuses.

    require_identity: every binding must carry a SID id + CARD acting_hash
    (fail closed). expected_sid_id/expected_acting_hash apply to a card that
    presents *this endpoint itself*: a card whose identity or bound signing
    key is in self_public_keys must not claim another SID/CARD. A different
    caller's card keeps its own SID; the endpoint does not dictate it.
    """
    shape = _shape_error(card)
    if shape:
        return {"ok": False, "reason": shape}
    now = int(now if now is not None else time.time())
    if protocol and card["protocol"] != protocol:
        return {"ok": False,
                "reason": f"card is for {card['protocol']}, not {protocol}"}
    if card["issued_at"] > now + MAX_CLOCK_SKEW_S:
        return {"ok": False, "reason": "card issued in the future"}
    if card["expiry"] <= now:
        return {"ok": False, "reason": "card expired"}

    body = {k: v for k, v in card.items()
            if k not in ("fingerprint", "signature")}
    recomputed = digest_of(body)
    if recomputed != card["fingerprint"].lower():
        return {"ok": False, "reason": "card fingerprint does not match its body"}
    if expected_fingerprint and \
            expected_fingerprint.lower() != recomputed:
        return {"ok": False, "reason": "card fingerprint does not match the pinned contact"}

    identity = card["identity"].lower()
    try:
        VerifyKey(from_hex(identity)).verify(from_hex(recomputed),
                                             from_hex(card["signature"]))
    except (CryptoError, ValueError, CardError):
        return {"ok": False, "reason": "card signature does not verify"}

    authorised = identity if card["curve"] == CURVE_SECP256K1 else None
    self_keys = {str(k).lower() for k in (self_public_keys or ())}
    bindings = card["bindings"]
    if not bindings:
        return {"ok": False, "reason": "card carries no key binding"}
    for b in bindings:
        if not isinstance(b, dict):
            return {"ok": False, "reason": "bad card binding"}
        if b.get("curve") != CURVE_SECP256K1 or \
                b.get("protocol") != card["protocol"]:
            return {"ok": False, "reason": "card binding curve/protocol mismatch"}
        pk = b.get("public_key")
        if not isinstance(pk, str) or not HEX64.match(pk.lower()):
            return {"ok": False, "reason": "bad binding public key"}
        if pk.lower() == identity:
            return {"ok": False,
                    "reason": "cross-curve confusion: binding reuses the issuer key"}
        proof = b.get("proof")
        if not isinstance(proof, str):
            return {"ok": False, "reason": "binding proof missing"}
        try:
            digest = from_hex(digest_of(binding_statement(
                identity, b["curve"], pk, b["protocol"])))
            VerifyKey(from_hex(identity)).verify(digest, from_hex(proof))
        except (CryptoError, ValueError, CardError):
            return {"ok": False, "reason": "binding proof does not verify"}
        if authorised is None:
            authorised = pk.lower()

        # mesh-voice extension: the SID/CARD reference is signed into the
        # binding. When identity is required it must be present (fail closed).
        if require_identity:
            sid_id = b.get("sid_id")
            if not isinstance(sid_id, str) or not SID_ID_RE.match(sid_id):
                return {"ok": False,
                        "reason": "binding lacks a SID id (identity not bound)"}
            try:
                normalize_acting_hash(b.get("acting_hash"))
            except CardError:
                return {"ok": False,
                        "reason": "binding lacks a CARD acting_hash"}

    if not authorised:
        return {"ok": False, "reason": "card does not authorise a signalling key"}
    if sender_pk and sender_pk.lower() != authorised:
        return {"ok": False, "reason": "card does not authorise this sender"}

    sid_id = bindings[0].get("sid_id") if isinstance(bindings[0], dict) else None
    acting = bindings[0].get("acting_hash") if isinstance(bindings[0], dict) else None

    # A card claiming this endpoint's own key must agree with the SID/CARD
    # this endpoint was started with; a stale or foreign reference refuses.
    is_self = identity in self_keys or (authorised or "") in self_keys
    if is_self and (expected_sid_id or expected_acting_hash):
        if not isinstance(sid_id, str) or not SID_ID_RE.match(sid_id):
            return {"ok": False, "reason": "self card lacks a SID id"}
        try:
            acting_n = normalize_acting_hash(acting)
        except CardError:
            return {"ok": False, "reason": "self card lacks a CARD acting_hash"}
        if expected_sid_id and sid_id != expected_sid_id:
            return {"ok": False,
                    "reason": f"self card SID {sid_id} is not this endpoint's"}
        if expected_acting_hash and acting_n != normalize_acting_hash(
                expected_acting_hash):
            return {"ok": False,
                    "reason": "self card CARD acting_hash is stale/mismatched"}
    return {"ok": True, "peer_pk": authorised, "fingerprint": recomputed,
            "sid_id": sid_id, "acting_hash": acting}


def encode_qr_payload(card: dict) -> str:
    """Offline card QR: unambiguous prefix + canonical card, base64url."""
    raw = base64.urlsafe_b64encode(
        canonical_json(card).encode("utf-8")).decode("ascii").rstrip("=")
    return QR_PREFIX + raw


def decode_qr_payload(payload, **verify_kwargs) -> dict:
    """Decode a scanned card QR and verify it (fail closed)."""
    if not isinstance(payload, str) or not payload.startswith(QR_PREFIX):
        raise CardError("not a helix-card-genesis payload (wrong/missing prefix)")
    blob = payload[len(QR_PREFIX):]
    try:
        card = json.loads(base64.urlsafe_b64decode(
            blob + "=" * (-len(blob) % 4)).decode("utf-8"))
    except Exception as e:
        raise CardError(f"card QR does not decode: {e}") from e
    verdict = verify_card(card, **verify_kwargs)
    if not verdict.get("ok"):
        raise CardError(f"card refused: {verdict.get('reason')}")
    return card


def card_label(card: dict) -> str:
    return (f"{card.get('protocol')}/{card.get('curve')}/"
            f"{str(card.get('identity'))[:12]}… fp={str(card.get('fingerprint'))[:16]}…")
