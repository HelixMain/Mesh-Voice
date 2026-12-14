#!/usr/bin/env python3
"""Canonical identity binding, helix.agent-identity-binding/1 (OMO 9cf5108).

The genesis signature attests the genesis, not the (sid_id, card_id,
acting_hash) triple, so the triple also gets its own signed record. This suite
proves three things:

  * byte parity: OMO's own reference fixtures (infra/fixtures/identity-bindings,
    mesh/telephone/browser) verify against our canonicaliser, and a signature
    we produce carries across a carrier move;
  * fail-closed refusal: tampered field, sha256:-prefixed acting hash, extra
    field, wrong door, wrong pinned signer, expired, future-dated, and a triple
    that disagrees with the card it travels with;
  * both carriers are accepted and cross-checked: the signed record and the
    genesis's own identity fields, with the answer signal carrying both card
    and record.

Run: ./venv/bin/python test_identity_binding.py
"""
import asyncio
import copy
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from card_genesis import (
    BINDING_SCHEMA,
    MESHENGER_ABILITIES,
    build_binding_record,
    build_card,
    binding_body,
    verify_binding_record,
    verify_identity_binding,
)

CHECKS = []
SKIPS = []
# OMO's reference fixtures are an optional cross-repo parity check, not a
# dependency: a clean checkout of this repo alone must still run its suite.
# Point MESH_VOICE_OMO_FIXTURES at the directory (or keep the sibling
# layout) to exercise the nine parity checks.
OMO = os.environ.get("MESH_VOICE_OMO_FIXTURES") or os.path.join(
    os.path.dirname(HERE), "OMO", "infra", "fixtures", "identity-bindings")

SEED = hashlib.sha256(b"mesh-voice binding test issuer").digest()
NOSTR = hashlib.sha256(b"mesh-voice binding test nostr").digest().hex()
SID = "sid_mesh-voice-bot"
CARD_ID = "dna_meshvoice0001"
ACTING = "a1" * 32


def check(name, ok):
    CHECKS.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'}  {name}", flush=True)


def make_card(sid=SID, card_id=CARD_ID, acting=ACTING, seed=SEED):
    return build_card(seed, NOSTR, relays=["wss://relay.example"],
                      abilities=MESHENGER_ABILITIES, sid_id=sid,
                      card_id=card_id, acting_hash=acting,
                      expiry=int(time.time()) + 86400)


def test_omo_fixture_parity():
    """OMO's own fixtures verify here: same canonical bytes, same signature."""
    if not os.path.isdir(OMO):
        SKIPS.append("OMO fixture parity")
        print(f"SKIP  OMO fixture parity: {OMO} not found "
              f"(set MESH_VOICE_OMO_FIXTURES to run the 9 cross-repo checks)",
              flush=True)
        return
    now = 1797763200        # 2026-12-20, after the fixtures' issued_at
    for door in ("mesh", "telephone", "browser"):
        with open(os.path.join(OMO, f"{door}.json")) as f:
            rec = json.load(f)
        check(f"OMO {door} fixture verifies with our canonicaliser",
              verify_binding_record(rec, expected_door=door, now=now,
                                    pinned_signer=rec["signer_pubkey"])["ok"])
        moved = dict(rec, carrier={"kind": "card-genesis", "ref": "moved"})
        check(f"OMO {door} fixture survives a carrier move",
              verify_binding_record(moved, expected_door=door, now=now,
                                    pinned_signer=rec["signer_pubkey"])["ok"])
        tampered = dict(rec, sid_id="sid_other-agent")
        check(f"OMO {door} fixture refuses a tampered field",
              not verify_binding_record(tampered, expected_door=door, now=now,
                                        pinned_signer=rec["signer_pubkey"])["ok"])


def test_record_shape_and_signature():
    card = make_card()
    rec = build_binding_record(card, SEED, carrier_ref=card["fingerprint"][:16])
    full = build_binding_record(card, SEED,
                               carrier_ref=card["fingerprint"][:16],
                               expires_at=int(time.time()) + 86400)
    check("record carries the amended field set",
          set(full) == {"schema", "sid_id", "card_id", "card_hash",
                        "acting_hash", "pubkey", "door", "issued_at",
                        "expires_at", "signer_pubkey", "signature", "carrier"})
    check("timestamps are integer unix seconds, not RFC 3339 strings",
          isinstance(full["issued_at"], int)
          and isinstance(full["expires_at"], int)
          and not isinstance(full["issued_at"], bool))
    check("record schema/door/acting follow the contract",
          rec["schema"] == BINDING_SCHEMA and rec["door"] == "mesh"
          and rec["acting_hash"] == ACTING and rec["sid_id"] == SID)
    check("record declares the key algorithm, not just a key string",
          rec["pubkey"] == {"alg": "ed25519", "encoding": "hex",
                            "value": card["identity"]})
    check("signer_pubkey is a key object, same shape as pubkey",
          rec["signer_pubkey"] == {"alg": "ed25519", "encoding": "hex",
                                   "value": card["identity"]})
    check("card_hash pins the card's exact bytes",
          rec["card_hash"] == card["fingerprint"])
    verdict = verify_binding_record(rec, card=card, pinned_signer=card["identity"])
    check("record verifies against its card and pinned signer", verdict["ok"])
    check("signed body excludes signature and carrier",
          "signature" not in json.loads(binding_body(rec))
          and "carrier" not in json.loads(binding_body(rec)))

    # Carrier move: the signature is over the body, not the publication point.
    moved = dict(rec, carrier={"kind": "registry-file", "ref": "/tmp/x.json"})
    check("a carrier move does not need a re-sign",
          verify_binding_record(moved, card=card)["ok"])

    # A provisioned identity key can sign while the genesis issuer stays the
    # runtime key: the two roles are distinct, as the contract expects.
    company = hashlib.sha256(b"company identity key").digest()
    split = build_binding_record(card, SEED, signer_seed=company)
    check("a provisioned signer key is separate from the runtime key",
          split["signer_pubkey"]["value"] != card["identity"]
          and split["pubkey"]["value"] == card["identity"]
          and verify_binding_record(split, card=card,
                                    pinned_signer=split["signer_pubkey"])["ok"])
    check("a pin may be given as bare hex or as a key object",
          verify_binding_record(split, card=card,
                                pinned_signer=split["signer_pubkey"]["value"])["ok"])


def test_refusals():
    card = make_card()
    rec = build_binding_record(card, SEED)

    for field, value in (("acting_hash", "b2" * 32), ("sid_id", "sid_other"),
                         ("card_id", "dna_other"), ("door", "telephone")):
        bad = dict(rec, **{field: value})
        check(f"tampered {field} refused",
              not verify_binding_record(bad, card=card)["ok"])

    bad_card_hash = dict(rec, card_hash="e5" * 32)
    check("card_hash that does not match the card refused",
          not verify_binding_record(bad_card_hash, card=card)["ok"])

    str_time = dict(rec, issued_at="2026-12-14T00:00:00Z")
    check("an RFC 3339 issued_at is refused (integer only)",
          not verify_binding_record(str_time, card=card)["ok"])

    bare_signer = dict(rec, signer_pubkey=rec["signer_pubkey"]["value"])
    check("a bare-hex signer_pubkey is refused (key object only)",
          not verify_binding_record(bare_signer, card=card)["ok"])

    prefixed = dict(rec, acting_hash="sha256:" + ACTING)
    check("sha256:-prefixed acting_hash refused (bare hex only)",
          not verify_binding_record(prefixed, card=card)["ok"])

    extra = dict(rec, notes="hello")
    check("unknown field refused (additionalProperties:false)",
          not verify_binding_record(extra, card=card)["ok"])

    check("wrong door refused for the mesh reader",
          not verify_binding_record(rec, card=card, expected_door="browser")["ok"])

    other_pin = hashlib.sha256(b"someone else").hexdigest()
    check("record signed by an unpinned key refused",
          not verify_binding_record(rec, card=card,
                                    pinned_signer=other_pin)["ok"])

    old = build_binding_record(card, SEED, issued_at=int(time.time()) - 90000,
                               expires_at=int(time.time()) - 10)
    check("expired record refused",
          not verify_binding_record(old, card=card)["ok"])

    future = build_binding_record(card, SEED,
                                 issued_at=int(time.time()) + 3600)
    check("future-dated record refused",
          not verify_binding_record(future, card=card)["ok"])

    # A record that is valid on its own but names another card must not pass
    # next to this card: the triple is cross-checked, never trusted.
    other_card = make_card(sid="sid_other-agent", card_id="dna_other-voice",
                           acting="c3" * 32)
    foreign = build_binding_record(other_card, SEED)
    check("record for a different card refused against this card",
          not verify_binding_record(foreign, card=card)["ok"])

    cheap = dict(rec, acting_hash="sha256:" + ACTING)
    check("normaliser still rejects a prefixed hash in the card path",
          not verify_identity_binding(card, cheap)["ok"])


def test_either_carrier():
    card = make_card()
    rec = build_binding_record(card, SEED)
    genesis = verify_identity_binding(card, expected_door="mesh")
    record = verify_identity_binding(card, rec, expected_door="mesh")
    check("genesis-only carrier accepted (source=genesis)",
          genesis["ok"] and genesis["source"] == "genesis"
          and genesis["acting_hash"] == ACTING)
    check("signed record carrier accepted (source=record)",
          record["ok"] and record["source"] == "record"
          and record["sid_id"] == SID and record["door"] == "mesh")
    stripped = {k: v for k, v in card.items() if k != "bindings"}
    check("a card without the signed triple is refused (fail closed)",
          not verify_identity_binding(stripped)["ok"])
    check("no carrier at all is refused",
          not verify_identity_binding(None)["ok"])


async def test_answer_carries_both():
    from nostr_layer2 import Layer2CallEndpoint

    card = make_card()
    rec = build_binding_record(card, SEED)
    sent = []

    async def send_event(ev):
        sent.append(ev)

    from nostr_layer2 import conversation_key, nip44_decrypt, pubkey_hex

    peer_sk = hashlib.sha256(b"binding test peer sk").digest()
    endpoint = Layer2CallEndpoint("binding-bot", hashlib.sha256(
        b"binding test nostr sk").digest(), send_event,
        card=card, binding=rec)
    await endpoint._send_signal(pubkey_hex(peer_sk),
                                {"type": "answer", "call_id": "c1"},
                                with_card=True)
    payload = json.loads(nip44_decrypt(
        sent[0]["content"], conversation_key(peer_sk, endpoint.pubkey)))
    check("answer carries card and binding side by side",
          payload["card"] == card and payload["binding"] == rec)
    check("binding on the answer verifies against the card it rode with",
          verify_binding_record(payload["binding"], card=payload["card"],
                                expected_door="mesh")["ok"])


def test_manifest_embedding():
    from contact_manifest import (ManifestError, build_manifest,
                                  verify_endpoint_identity)

    card = make_card()
    rec = build_binding_record(card, SEED)
    manifest = build_manifest(
        SEED, agent_id="mesh-voice", name="Mesh Voice",
        addresses=["127.0.0.1"], expiry=int(time.time()) + 86400,
        identity={"sid_id": SID, "card_id": CARD_ID, "acting_hash": ACTING},
        card=card, binding_record=rec)
    check("manifest embeds the signed record",
          manifest["identity_binding"] == rec)
    check("manifest with an embedded record verifies end to end",
          verify_endpoint_identity(manifest, sid_id=SID,
                                   acting_hash=ACTING)["sid_id"] == SID)
    bad = copy.deepcopy(manifest)
    bad["identity_binding"] = dict(rec, acting_hash="d4" * 32)
    try:
        verify_endpoint_identity(bad, sid_id=SID, acting_hash=ACTING)
        check("manifest with a tampered record refused", False)
    except ManifestError:
        check("manifest with a tampered record refused", True)


async def main():
    test_omo_fixture_parity()
    test_record_shape_and_signature()
    test_refusals()
    test_either_carrier()
    await test_answer_carries_both()
    test_manifest_embedding()
    failed = [n for n, ok in CHECKS if not ok]
    skipped = f", {len(SKIPS)} skipped ({', '.join(SKIPS)})" if SKIPS else ""
    print(f"\n{len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed{skipped}")
    if failed:
        print("FAILED:", failed)
        sys.exit(1)
    print("test_identity_binding PASS")


if __name__ == "__main__":
    asyncio.run(main())
