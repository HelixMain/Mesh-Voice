#!/usr/bin/env python3
"""Offline tests for the signed HELIX contact manifest (blueprint J07-J10, J12).

Covers: signature/expiry verification, Ed25519 (Meshenger) vs secp256k1
(Nostr) curve separation, cross-protocol confusion rejection, QR payload
round-trip, and that the legacy Meshenger QR contact is unchanged.
Run: ./venv/bin/python test_contact_manifest.py
"""
import copy
import time

from contact_manifest import (
    CURVE_ED25519, CURVE_SECP256K1, ManifestError, build_manifest,
    decode_qr_payload, encode_qr_payload, verify_manifest,
)
from gen_bot_qr import meshenger_contact
from nacl.signing import SigningKey

NOW = 1_700_000_000
SEED = bytes(range(32))
OTHER_SEED = bytes([9] * 32)
# A stand-in external Nostr x-only pubkey (32 bytes, its own keypair's pubkey;
# here just fixed bytes distinct from the Ed25519 pubkey).
NOSTR_PUB = "ab" * 32

passed = failed = 0


def check(label, fn, expect_ok=True):
    global passed, failed
    try:
        fn()
        ok = True
    except Exception as e:  # noqa: BLE001 - test harness
        ok, err = False, e
    else:
        err = None
    if ok == expect_ok:
        passed += 1
        print(f"ok - {label}")
    else:
        failed += 1
        print(f"FAIL - {label}: expected_ok={expect_ok} err={err!r}")


def raises(fn):
    try:
        fn()
    except ManifestError:
        return
    raise AssertionError("did not raise ManifestError")


def build(**kw):
    kw.setdefault("agent_id", "mesh-voice-test")
    kw.setdefault("name", "Mesh Voice")
    kw.setdefault("addresses", ["127.0.0.1"])
    kw.setdefault("expiry", NOW + 3600)
    return build_manifest(SEED, **kw)


def resign(m, seed=SEED):
    """Re-sign a (tampered) manifest with `seed` so only the targeted check fails."""
    from contact_manifest import canonical
    body = {k: v for k, v in m.items() if k != "signature"}
    m["signature"] = SigningKey(seed).sign(canonical(body)).signature.hex()
    return m


m = build()

check("valid Meshenger-only manifest verifies", lambda: verify_manifest(m, now=NOW))
check("issuer is Ed25519 and equals the Meshenger pubkey",
      lambda: (_ for _ in ()).throw(AssertionError(m["issuer"])) if not (
          m["issuer"]["curve"] == CURVE_ED25519
          and m["issuer"]["public_key"] == bytes(SigningKey(SEED).verify_key).hex()) else None)
check("tampered name fails (re-signed body would say so; raw tamper must fail)",
      lambda: raises(lambda: verify_manifest({**m, "name": "Evil"}, now=NOW)))
check("signature by a different key fails",
      lambda: raises(lambda: verify_manifest(resign(copy.deepcopy(m), OTHER_SEED), now=NOW)))
check("expired manifest fails", lambda: raises(lambda: verify_manifest(m, now=NOW + 7200)))

# Curve separation / J12 cross-protocol confusion.
mn = build(nostr_pubkey_hex=NOSTR_PUB, relays=["wss://relay.example"])
check("manifest with separate Nostr secp256k1 binding verifies",
      lambda: verify_manifest(mn, now=NOW))
check("Nostr binding is secp256k1, Meshenger binding is ed25519, keys differ",
      lambda: (_ for _ in ()).throw(AssertionError(mn["key_bindings"])) if not (
          {(b["protocol"], b["curve"]) for b in mn["key_bindings"]}
          == {("meshenger", CURVE_ED25519), ("nostr", CURVE_SECP256K1)}
          and mn["key_bindings"][0]["public_key"] != mn["key_bindings"][1]["public_key"]
          and mn["key_bindings"][1]["public_key"] == NOSTR_PUB) else None)
check("Nostr key is never derived: building rejects nostr==ed25519 bytes",
      lambda: raises(lambda: build(nostr_pubkey_hex=bytes(SigningKey(SEED).verify_key).hex())))


def confused_curve():
    bad = copy.deepcopy(mn)
    bad["key_bindings"][1]["curve"] = CURVE_ED25519  # nostr protocol, ed25519 curve
    resign(bad)
    raises(lambda: verify_manifest(bad, now=NOW))


def confused_protocol():
    bad = copy.deepcopy(mn)
    bad["key_bindings"] = [bad["key_bindings"][1]]  # only secp256k1 binding, relabelled below
    bad["key_bindings"][0]["protocol"] = "meshenger"
    resign(bad)
    raises(lambda: verify_manifest(bad, now=NOW))


def same_bytes_two_curves():
    bad = copy.deepcopy(m)
    pub = bad["issuer"]["public_key"]
    from contact_manifest import binding_proof
    bad["key_bindings"].append({
        "curve": CURVE_SECP256K1, "protocol": "nostr", "public_key": pub,
        "proof": binding_proof(SigningKey(SEED), bad["agent_id"], CURVE_SECP256K1, pub, "nostr")})
    resign(bad)
    raises(lambda: verify_manifest(bad, now=NOW))


check("nostr binding labelled ed25519 curve rejected", confused_curve)
check("secp256k1 binding labelled meshenger protocol rejected", confused_protocol)
check("same pubkey bytes under both curves rejected", same_bytes_two_curves)


def proof_tamper():
    bad = copy.deepcopy(mn)
    bad["key_bindings"][1]["public_key"] = "cd" * 32
    resign(bad)  # outer signature valid; binding proof must still fail
    raises(lambda: verify_manifest(bad, now=NOW))


check("tampered Nostr binding pubkey fails binding proof", proof_tamper)
check("secret/nsec field anywhere rejected",
      lambda: raises(lambda: verify_manifest({**m, "nsec": "x"}, now=NOW)))
check("non-https discovery_url rejected",
      lambda: raises(lambda: verify_manifest(resign({**build(), "discovery_url": "http://x"}), now=NOW)))
check("capabilities beyond discovery rejected",
      lambda: raises(lambda: verify_manifest(resign({**build(), "capabilities": ["purchase"]}), now=NOW)))

# ---- Identity binding: endpoint keys tied to a SID id + CARD acting_hash
# (WAVE 1, section 7B item 1). One acceptance, three refusals.
from contact_manifest import (probe_digest, validate_identity,
                              verify_endpoint_identity)

SID_ID = "sid_mesh-voice-bot"
CARD_ID = "dna_meshvoice0001"
ACTING = "1f" * 32
IDENT = {"sid_id": SID_ID, "card_id": CARD_ID, "acting_hash": "sha256:" + ACTING}

mi = build(identity=IDENT, nostr_pubkey_hex=NOSTR_PUB,
           relays=["wss://relay.primal.net"])


def accept_identity():
    body = verify_manifest(mi, now=NOW, require_identity=True)
    assert body["identity"] == {"sid_id": SID_ID, "card_id": CARD_ID,
                                "acting_hash": ACTING}, body["identity"]
    # every binding proof signs the SID/CARD subject, so the keys cannot be
    # re-pointed at another character without breaking the proofs
    wants = probe_digest(SID_ID, CARD_ID, ACTING)
    assert all(b.get("subject") == wants for b in body["key_bindings"])
    assert verify_endpoint_identity(mi, now=NOW, sid_id=SID_ID, card_id=CARD_ID,
                                    acting_hash="sha256:" + ACTING)["acting_hash"] == ACTING
    # and the binding survives the offline QR round trip
    qr = decode_qr_payload(encode_qr_payload(mi), now=NOW, require_identity=True)
    assert qr["identity"]["sid_id"] == SID_ID


check("identity binding accepted: SID + CARD acting_hash signed into QR/manifest",
      accept_identity)

# Refusal 1: an endpoint manifest with no SID/CARD reference fails closed.
check("refusal 1: endpoint manifest without SID/CARD reference rejected",
      lambda: raises(lambda: verify_manifest(m, now=NOW, require_identity=True)))
check("refusal 1b: half an identity (sid only, no acting_hash) rejected at build",
      lambda: raises(lambda: build(identity={"sid_id": SID_ID})))

# Refusal 2: a mismatched reference (wrong SID or wrong acting_hash) is refused.
check("refusal 2a: sid_id mismatch refused",
      lambda: raises(lambda: verify_endpoint_identity(mi, now=NOW, sid_id="sid_someone-else")))
check("refusal 2b: acting_hash mismatch refused (stale CARD)",
      lambda: raises(lambda: verify_endpoint_identity(mi, now=NOW, acting_hash="2e" * 32)))


# Refusal 3: re-pointing a signed manifest at another SID/CARD breaks it.
def repointed():
    bad = copy.deepcopy(mi)
    bad["identity"]["acting_hash"] = "2e" * 32   # outer signature now stale
    raises(lambda: verify_manifest(bad, now=NOW, require_identity=True))
    # even a full re-sign cannot silently move the subject: the binding proofs
    # were built for the old SID/CARD and then fail
    bad2 = copy.deepcopy(mi)
    bad2["identity"]["acting_hash"] = "2e" * 32
    resign(bad2)
    raises(lambda: verify_manifest(bad2, now=NOW, require_identity=True))


check("refusal 3: re-pointed SID/CARD identity rejected (signature + proofs)",
      repointed)
check("refusal 3b: malformed sid_id / acting_hash rejected at build",
      lambda: raises(lambda: validate_identity({"sid_id": "bot", "acting_hash": ACTING}))
      or raises(lambda: validate_identity({"sid_id": SID_ID, "acting_hash": "zz"})))

# Offline QR payload.
payload = encode_qr_payload(mn)
check("QR payload round-trips and verifies",
      lambda: decode_qr_payload(payload, now=NOW)["agent_id"] == "mesh-voice-test" or (_ for _ in ()).throw(AssertionError()))
check("legacy Meshenger JSON is not accepted as a manifest QR",
      lambda: raises(lambda: decode_qr_payload('{"name":"x","public_key":"00","addresses":[]}', now=NOW)))
check("corrupted QR payload rejected",
      lambda: raises(lambda: decode_qr_payload(payload[:-4] + "AAAA", now=NOW)))

# Legacy Meshenger QR unchanged (the app parses exactly these 3 keys).
check("legacy Meshenger contact QR unchanged (name/public_key/addresses only)",
      lambda: meshenger_contact("Mesh Voice", "ab" * 32, ["127.0.0.1"])
      == {"name": "Mesh Voice", "public_key": "ab" * 32, "addresses": ["127.0.0.1"]}
      or (_ for _ in ()).throw(AssertionError(meshenger_contact("Mesh Voice", "ab" * 32, ["127.0.0.1"]))))

print(f"PASS {passed} checks" if failed == 0 else f"FAIL {passed}/{passed + failed}")
raise SystemExit(1 if failed else 0)
