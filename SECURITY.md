# Security sweep — mesh-voice (WAVE 2, §13)

Scope: this repo only. Date: 2026-12-14. Everything below was run here; no
claim without the command that produced it.

## 1. Secret scan of tracked files

```
git ls-files                                   # 25 tracked files
git grep -nE '\b[0-9a-fA-F]{64,}\b' -- .       # 0 outside tests/docs
git grep -nIE 'BEGIN .*PRIVATE KEY|nsec1|private_key|secret_key|api[_-]?key|password|token'
                                               # 0 outside tests/docs
git ls-files | grep -E '\.key$|\.pid$|\.log$|^qr/|^venv/|^models/'   # none
git log --all --diff-filter=A --name-only | grep -E '\.key$|secret|\.env$|\.pem$'  # none ever
```

Result: **no secret is tracked, now or in history.** The Ed25519 seed lives in
`~/.config/mesh-voice/<bot>.key` (0600, outside the repo), the secp256k1 key in
`<bot>.nostr.key` beside it, generated QR PNG/JSON, logs, the pidfile, `venv/`
and models are all in `.gitignore`. Test fixtures use fixed public vectors
(`"ab"*32`, the published NIP-44 vector), never a real key.

## 2. Dependency and vulnerability check

```
./venv/bin/pip install pip-audit
./venv/bin/pip-audit -r requirements.txt          # No known vulnerabilities found
./venv/bin/pip-audit -r requirements-speech.txt   # No known vulnerabilities found
```

Running versions audited (same set the tests use): aiortc 1.17.2, av 19.1.0,
PyNaCl 1.6.2, qrcode 8.2, Pillow 13.0.0, numpy 2.5.5, websockets 17.4,
faster-whisper 1.2.1, piper-tts 1.9.1, ctranslate2 4.9.3, onnxruntime 1.32.0,
tokenizers 0.23.3.

Change made: `requirements.txt` was unpinned (`aiortc`, `PyNaCl`, …), so a
fresh install could pull an unaudited version — it is now pinned to the exact
audited versions, with `requirements-speech.txt` unchanged on top.

## 3. Authorization table — every path that can cause a reply or a teardown

"Sealed" = Meshenger Door 1 (`mesh_crypto.py`), "relay" = Layer 2 (kind-1059
NIP-44). Line numbers are for commit `HEAD` of this sweep.

| Path | Entry (file:line) | What is checked before anything happens | On failure |
|---|---|---|---|
| **Door-1 signal receive** | `mesh_voice.py:122` `on_connect` | Frame ≤ 1 MB (`mesh_crypto.py:81`); sealed box opened with our key; **signature over the payload verified against the embedded sender Ed25519 key** (`mesh_crypto.py:56`); JSON parsed; unknown actions ignored | connection closed, nothing sent |
| **Door-1 call accept** | `mesh_voice.py:148` `handle_call` | sender key authenticated by the seal; offer present and a str; SDP ≤ 256 KB; ≤ 8 live calls; answer created only after those pass | `{"action":"dismissed"}`, no pc |
| **Door-1 greeting / audio** | `mesh_voice.py:191` `on_track`, `mesh_voice.py:277` `on_speech_track` | media is DTLS/SRTP-authenticated by WebRTC; utterances bounded (`UtteranceCollector`, max 15 s) | track consumed, no reply |
| **Door-1 datachannel** | `mesh_voice.py:200` `on_datachannel` | message must be JSON with `state_change == "hangup"`; everything else logged only | ignored |
| **Layer-2 signal receive** | `nostr_layer2.py:544` `handle_event` | kind 1059 with our `#p` tag (relay REQ filter); event id + Schnorr signature (`verify_event`); `created_at` freshness ≤ 180 s, future skew ≤ 60 s; event-id dedup (TTL 600 s); gift-wrap + seal signatures verified before decryption; payload must have `type` and `call_id` | logged and dropped |
| **Layer-2 Card gate** | `nostr_layer2.py:807` `_check_card` → `card_genesis.py:237` `verify_card` | shape, door/protocol curve pairing, `issued_at`/`expiry` (±300 s skew), fingerprint = hash of the body, Ed25519 signature over the fingerprint, each binding's secp256k1 proof, binding curve ≠ issuer curve, sender pk = the authorised bound key, SID/CARD present when identity is required, self-card SID/CARD equals ours | refused **before** a pc exists: no session, no answer, no media |
| **Layer-2 call accept** | `nostr_layer2.py:824` `_on_offer` | card gate above (when enabled); `call_id`+peer bound to one session; a `call_id` cannot switch peer; previously answered `(call,sender,sdp)` ignored; ≤ 4 live sessions; per-session pc, outbound track and `remote_set` re-checked before ICE | logged, no answer |
| **Layer-2 ICE** | `nostr_layer2.py:708` `_on_ice` | candidate only applied to the session whose `(call_id, peer)` matches and whose remote description is set; buffer capped at 200 and scoped per call | ignored / buffered then dropped |
| **DTMF / chat reply** | `mesh_voice.py:498` `handle_chat_text` | only the call's own SCTP channel reaches it (WebRTC-authenticated); text capped at 2000 chars; one agent/TTS run per call at a time; reply target resolved by channel, never broadcast | truncated, or dropped with a log |
| **Layer-2 chat signal** | `nostr_layer2.py:577` `handle_signal` | declared unsupported on this endpoint (chat is the data channel); text is not executed, only logged | logged, no action |
| **Hangup** | `nostr_layer2.py:577` `handle_signal`, `:931` `close_channel` | hangup only ends the session matching `(call_id, sender_pk)`; datachannel hangup only ends the session owning that channel; peer sessions untouched | no-op |
| **Manifest verify (offline QR)** | `contact_manifest.py:273` `verify_manifest`, `:414` `decode_qr_payload` | prefix; base64url decode; no secret fields anywhere (`:79`); version; expiry; Ed25519 issuer signature over the canonical body; every binding proof; curve/protocol pairing; same bytes under two curves; addresses are IPs; non-https discovery URL; discovery-only capabilities; identity block well formed; embedded card cross-checked | raises `ManifestError` (fail closed) |
| **Endpoint identity at startup** | `mesh_voice.py:413` refusal + `:424` `verify_endpoint_identity` (`contact_manifest.py:386`) | SID format, acting_hash format, published manifest SID/CARD equals the configured one | process exits, nothing served |

## 4. Fixes made in this sweep (all in scope, all tested)

1. `mesh_crypto.py:29,81` — frame length cap lowered **16 MB → 1 MB**. Door 1 is
   open to any Meshenger user with the QR; a 16 MB length prefix let one peer
   make the process allocate 16 MB per frame. 1 MB is ~50x a large SDP.
2. `mesh_voice.py:148` `handle_call` — **max 8 concurrent Door-1 calls** and
   **max 256 KB offer SDP**; over the limit the caller gets `dismissed`
   (same shape the app already handles) and nothing is allocated.
3. `mesh_voice.py:511` `handle_chat_text` — **2000-char chat cap** and **one
   in-flight agent/TTS run per call**. Before, each incoming chat line spawned
   an independent task, so a peer could queue unbounded STT/TTS/agent work.
4. `nostr_layer2.py:577` — a `chat` **signal** is now explicitly logged as
   unsupported instead of being silently dropped (declared limit, not a
   surprise).
5. `requirements.txt` — pinned to the audited versions (see §2).
6. `nostr_layer2.py` `_make_answer` — ICE gathering is now bounded
   (`GATHER_TIMEOUT_S = 10`): a malformed remote SDP could leave gathering
   running forever and hang the offer path, which also meant the caller's
   connection slot never cleared. Found while writing the NIP-17 fixture test.

Regression run after the fixes: `test_pipeline` 12/12, `test_layer2` 51/51,
`test_card_genesis` 25/25, `test_contact_manifest` 26/26,
`test_external_caller` 14/14, `test_nip17_wrap` 13/13 (WAVE 2),
`test_identity_binding` 44/44 (amended canonical record, includes OMO fixtures), `test_phone.py` PASS, real-engine smoke PASS.

## 5. Accepted risks and declared limits (honest, not hidden)

- **Door 1 has no caller allowlist.** Any Meshenger user who has the QR (and
  reaches the IP) may call and be auto-answered. That is the Meshenger model
  (identity is the QR key, the app has no contact ACL on the wire); the
  resource limits above are the mitigation. A per-contact allowlist would be a
  new feature, not a fix, and would break "scan and call".
- **The speech pipeline is the trust boundary for text.** Chat text and STT
  transcripts reach `--agent-cmd` on **stdin with no shell** (`shlex.split`,
  `subprocess.run` without `shell=True`, `speech_pipeline.py:41,186`), so a
  caller cannot inject a command; the local agent's reply is echoed, not
  executed. A future agent that tries to *act* on text needs its own gate.
- **No rate limit per relay sender** beyond dedup TTLs: a peer that keeps
  sending fresh, valid offers is bounded by 4 live sessions and the 30 s
  connect reaper, but the log can grow. Log rotation is a deployment concern
  (see DEPLOY.md), not solved here.
- **Card gate off by default** (`MESH_VOICE_REQUIRE_CARD`), because the caller
  side is not required to present one yet; turning it on makes every call
  card-only. Declared, not silently assumed.
- **Out of scope this sweep:** OS-level hardening (systemd sandboxing, user
  separation), TLS in front of the endpoints (Nostr relays are TLS; Door 1 is
  raw TCP with its own sealed crypto, as Meshenger defines it), and secrets in
  the local environment of a future LLM agent.
