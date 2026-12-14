# Universal plug-and-play audit — mesh-voice (tranche 1, report only)

Source: `Shared/Transfers/f7c801d0…/pasted-text.txt` §3, §5 (read in
full 2026-12-13) and `business/AGENT-CHECKLIST.md` "Universal
plug-and-play audit". Rule: lock interfaces and ownership, not
vendors. Mesh-Voice is the Meshenger-compatible native endpoint
adapter; Agent-Mesh/MKD-20 is a different transport. Under the mesh
port both are adapters, neither is the standard, and every adapter
declares capabilities explicitly — no silent loss.

Scope of this tranche: audit only, no behaviour change. The running
service (pid 3460270 at audit time) was not touched.

## Classification summary

| Component | Verdict | Why |
|---|---|---|
| `mesh_crypto.py` (Meshenger framing + Ed25519 seal/sign) | reuse | Proven byte-compatible with the app; already isolated behind encrypt/decrypt/read_frame calls |
| Door 1 in `mesh_voice.py` (`VoiceEndpoint.on_connect/handle_call`) | adapt | Working auto-answer endpoint, but monolithic: signalling, media, greeting and speech are wired directly, no port interface |
| `nostr_layer2.py` crypto (secp256k1/BIP-340, NIP-44, events, MKD-20) | reuse | Pure, transport-free; cross-verified both directions against Agent-Mesh's shipped nostr-tools (`test_layer2.py`, commit `f9a1e2b`) |
| `Layer2CallEndpoint` (`nostr_layer2.py:385`) | adapt | Already transport-agnostic (events in, `send_event` callback out) — closest existing shape to a mesh-port adapter; needs outbound dial + declared ops to complete it |
| Relay loop in `mesh_voice.py:436` (`relay_loop`, AUTH, announce) | adapt | Works, but lives in `main()` closures with hard-coded relay defaults; extract into the Layer-2 adapter next tranche |
| `speech_pipeline.py` backends (STT/TTS/agent factories) | reuse + adapt | Real pluggable factories exist; adapt to *declare* selected backend + capabilities instead of silent auto-fallback |
| `contact_manifest.py` (signed, curve-separated) | reuse + adapt | Already a signed capability/discovery declaration; extend per-door abilities instead of replacing it |
| Provider registry / credential vault (`vault://…`) | missing (not ours) | Per source §5 this lives in HelixMain's integration registry; mesh-voice should only *emit* its adapter manifest and consume config, never host the registry |
| Glob: outbound dial, routing, guaranteed store-and-forward, video publish, STUN/TURN config, Door-1 chat routing | missing | Declared as unsupported below; none is silently implied |

## Mesh port, per door

Mesh port ops (source §5): discover, connect, route, relay,
store-and-forward, disconnect. Status key: **yes** implemented,
**partial**, **no** unsupported (declared, not hidden).

### Door 1 — Meshenger TCP (`mesh_voice.py:91-205`, Ed25519)

| Op | Status | Evidence / notes |
|---|---|---|
| discover | partial | Out-of-band only: QR contact JSON + signed manifest (`gen_bot_qr.py`, `contact_manifest.py`). No in-protocol discovery; the bot is found by scanning/knowing its IP:10001 |
| connect | partial (inbound only) | TCP accept, sealed `ping`/`call`, auto-answer WebRTC (`on_connect:102`, `handle_call:128`). The bot never dials out |
| route | no | Direct IP only; `addresses` is a flat list (`contact_manifest.py:154`), no next-hop/routing table |
| relay | no | Signalling and media are direct to the caller's IP; TURN-less WebRTC (`RTCPeerConnection()` at `mesh_voice.py:134`, no `iceServers`) |
| store-and-forward | no | No local store/queue: a missed `call` is a closed socket; nothing is delivered later |
| disconnect | yes | `dismissed`, data-channel `state_change:hangup`, TCP close (`mesh_voice.py:163-176, 200-205`); no reason codes beyond that |

### Door 2 — Layer 2 / Agent-Mesh way (`nostr_layer2.py`, `--layer2` in `mesh_voice.py:364-484`, secp256k1)

| Op | Status | Evidence / notes |
|---|---|---|
| discover | partial | Publishes MKD-20 kind-22242 every 60 s and can *validate* announcements (`build_announcement:303`, `validate_announcement:313`), relay-only (no IPs). Runtime does not subscribe to others' announcements — it is discoverable, it does not browse |
| connect | partial (inbound only) | Relay WS connect + REQ `kinds:[1059], #p:<own>`, NIP-42 AUTH, auto-answer (`relay_loop:436`, `_on_offer:495`). No outbound `dial()`; `hangup()` exists (`:562`) |
| route | no | `send_event` broadcasts the same signed event to every connected relay (`mesh_voice.py:369-375`); no per-contact relay selection (Agent-Mesh's `sendToRelays` extra-relay path is not mirrored), no dedupe — a peer on two shared relays may get duplicates |
| relay | partial | Signalling is relay-mediated (public relays, below); media stays peer-to-peer WebRTC. This door must not claim media relaying |
| store-and-forward | partial (opportunistic) | Relays may hand over a kind-1059 event after reconnect (REQ `since = now-300`, `:448`), but mesh-voice itself queues nothing: `send_event` with no socket silently drops, no ack/retry/expiry. Not guaranteed SAF |
| disconnect | yes | `hangup` signal closes the call (`_on_offer/_close_pc`), relay loop reconnects with backoff (2 s → 30 s) |

Neither door is the standard; the two identities stay separate by
design (Ed25519 seed vs secp256k1 file, reuse refused in
`load_or_create_nostr_key:340`), and both doors can run in one
process with identity/context unchanged (`f9a1e2b`).

## Speech port

Speech port ops (source §5): STT, TTS, streaming, voice selection.
Implementation: `speech_pipeline.py` (`SpeechPipeline.process_pcm16:351`
= STT → agent → TTS per utterance; `UtteranceCollector:364` cuts
16 kHz mono utterances on silence; replies queued on the persistent
`QueuedAudioTrack:443`).

| Op | Status | Evidence / notes |
|---|---|---|
| STT | yes (batch) | `make_stt:150`: faster-whisper `tiny` default-auto, `CommandSTT` (file-arg command), `StubSTT` (tests), `UnavailableSTT`. Per-utterance file transcription (`transcribe(wav)`), not partial/streaming results. Model selectable (`--whisper-model`); no language/voice parameters exposed |
| TTS | yes (batch) | `make_tts:305`: Piper default-auto (`PiperTTS:285`, binary + `.onnx` model), `EspeakTTS`, `CommandTTS` (stdin→WAV), `ToneTTS` (test-only), `UnavailableTTS`. Synthesises a whole reply to a WAV file, then frames are queued |
| streaming | partial | Playback streams (queued 20 ms frames), and inbound audio is collected live — but STT and TTS themselves are turn-batch, and the agent is batch stdin/stdout (`CommandAgent.reply:180`, 300 s timeout). No token/partial streaming in any stage |
| voice selection | partial | TTS voice = the chosen Piper `.onnx` file (`--piper-model` / `$MESH_VOICE_PIPER_MODEL`, `find_piper_model`). There is no voice list/catalogue, no per-call voice switch, no SSML/prosody. STT has no voice concept |

Adjacent (model port, not speech): the agent stage (`make_agent:192`)
is a batch text-in/text-out command (`local_agent.py` default, no
hosted LLM). It has no generate-stream, tool-call or
capability-inspection surface — declare it as
`model: {mode: "batch_command"}` if a manifest covers it, or leave
it out of the speech port entirely.

**Silent-loss risk to fix next tranche:** `make_stt`/`make_tts`
`auto` fall back silently (try-import → `Unavailable*`).
Startup does print the chosen backend class names
(`mesh_voice.py` speech-pipeline line), which is the evidence a
manifest must carry — the declaration must name the *actually
selected* backend, never the hoped-for one.

## Lock-ins (explicit, with file refs)

1. **aiortc answer-in-SDP, no trickle-out** — `mesh_voice.py:189-193`
   and `nostr_layer2.py:480-488` (`_make_answer`) wait for
   `iceGatheringState == "complete"` before sending the answer
   because aiortc emits no `icecandidate` event. Incoming trickle
   is handled (`browser_candidate_to_aiortc`, buffered pre-offer);
   our own candidates only ever ride inside the SDP. Any future
   aiortc upgrade that adds trickle changes this declaration.
   Follow-up 2026-12-13 (live-relay wedge): relay replay of stale
   kind-1059 offers on subscribe seized `busy` (a never-connected
   pc) and every real offer was ignored. Fixed in
   `nostr_layer2.py`: 180 s wrapper-age freshness (= REQ `since`),
   event-id + answered-offer (call, peer, sdp) dedup answered
   once, call-scoped pre-offer ICE, and a reaper clearing
   never-connected (30 s) / long-disconnected (15 s) calls;
   `test_layer2.py` PASS 27/27.
   Follow-up 2026-12-13: the external-caller proof found a second
   aiortc lock-in in the same area — hand-built `AudioFrame`s with
   `pts=None` crash the Opus encoder (`packets[0].pts -
   first_packet_pts`) and kill the RTP sender, so no queued reply
   audio ever reached a caller. Fixed by stamping sequential
   pts/time_base in `QueuedAudioTrack.recv` (`speech_pipeline.py`);
   regression proof is `test_external_caller.py` PASS 12/12.

2. **No STUN/TURN configurability** — plain `RTCPeerConnection()`
   at `mesh_voice.py:134` and `nostr_layer2.py:510`; no `iceServers`
   parameter exists on any CLI/env path. Fine on loopback/LAN,
   a hard connect limit across NATs.
3. **Inbound video drained/discarded** — Layer 2: `_drain:551`
   consumes and drops every video frame (no camera/avatar track);
   Door 1: video tracks are only logged (`mesh_voice.py:159-161`).
   Honestly pre-declared in the manifest: `"video": false`
   (`contact_manifest.py:157`). Outbound video does not exist.
4. **Chat logged, not routed — FIXED for Layer 2 (2026-12-13)** —
   Layer-2 `chat` text now routes through `process_text` (agent ->
   TTS): the reply is queued as spoken audio on the same call and
   sent back as text on the channel, proven by
   `test_external_caller.py` (chat text reply + spoken chat reply).
   Without `--speech` it stays log-only, and Door 1's data channel
   (`mesh_voice.py:163-172`) remains log/hangup-only. Chat content
   still does not enter any long-term memory/context store.
5. **Relay defaults hard-coded** — `mesh_voice.py:377`:
   `wss://relay.primal.net` + `wss://nos.lol` (the Agent-Mesh
   defaults), overridable per-run with repeatable `--relay` but
   with no registry, priority, fallback policy or per-tenant
   config. Announcement `relays` list mirrors the same setting
   (`nostr_layer2.py:307` filter only).
6. **Protocol constants hard-coded** — Meshenger port `10001`
   (`mesh_voice.py:74`, `contact_manifest.py:42`), MKD-20
   kind/tag (`nostr_layer2.py:299-300`), signal kind 1059
   (`:254,262`). Correct for interop, but they are adapter facts to
   declare, not port facts.
7. **Single active Layer-2 call** — one `pc` slot; a second peer's
   offer while busy is ignored (`nostr_layer2.py:495` area), with
   no busy signal back. Door 1 keeps a `calls` list but is likewise
   one bot identity per process.
8. **Config/credentials are local files and flags, not a vault** —
   keys at `~/.config/mesh-voice/<bot>.key` / `.nostr.key` (0600),
   plus `--key-hex` / `--nostr-key-hex` argv secrets
   (`mesh_voice.py:340-375` area) and env (`MESH_VOICE_BIND`,
   `MESH_VOICE_PIPER_MODEL`). The source target is
   `vault://tenant/…` via HelixMain's registry; until then these
   paths must be named in the manifest as references, never values.
9. **Manifest capabilities are coarse and static** —
   `contact_manifest.py:156-159` declares only
   `abilities {voice:true, video:false}` and
   `capabilities: ["contact_discovery"]` for *both* doors. It
   cannot yet say "Door 2 has no store-and-forward" — that is the
   gap the proposed adapter manifest (§ below) closes. The
   discovery-only restriction itself is correct and stays.
10. **Subprocess backends** — STT/TTS/agent commands run as local
    processes with a 300 s timeout (`speech_pipeline.py:105,185,227`).
    Portable, but provider switching means a restart, and command
    strings are operator config, not registry entries.

## Proposed adapter manifest (next tranche draft, not implemented)

Shape only — no code changes in tranche 1. One signed JSON document
per bot process, reusing `contact_manifest.py`'s canonicalisation,
Ed25519 issuer signature and fail-closed verifier rather than
inventing a second signing scheme. It *extends* the contact
manifest (which stays discovery-only); it does not replace it.
Secrets never appear: keys and relays are references/URLs the
registry already knows, credentials stay in the vault.

```json
{
  "adapter_manifest": "v1",
  "adapter_id": "mesh-voice",
  "issuer": {"curve": "ed25519", "public_key": "<hex>"},
  "doors": [
    {
      "id": "meshenger-tcp",
      "transport": "meshenger-tcp/10001",
      "identity": {"curve": "ed25519", "public_key_ref": "key:<bot>.key"},
      "ops": {
        "discover": "out_of_band_qr_manifest",
        "connect": "inbound_only",
        "route": "unsupported",
        "relay": "unsupported",
        "store_and_forward": "unsupported",
        "disconnect": "supported"
      },
      "media": {"audio": true, "video_publish": false,
                "video_receive": "discarded", "data_channel": "log_only",
                "ice": {"trickle_in": false, "trickle_out": false,
                        "stun": false, "turn": false}}
    },
    {
      "id": "layer2-mkd20-kind1059",
      "transport": "nostr-relay/kind-1059+mkd20",
      "identity": {"curve": "secp256k1", "public_key": "<x-only hex>",
                   "key_ref": "key:<bot>.nostr.key"},
      "ops": {
        "discover": "announce_only",
        "connect": "inbound_only",
        "route": "unsupported",
        "relay": "signalling_only",
        "store_and_forward": "opportunistic_relay_retention",
        "disconnect": "supported"
      },
      "media": {"audio": true, "video_publish": false,
                "video_receive": "discarded", "data_channel": "log_only",
                "ice": {"trickle_in": true, "trickle_out": false,
                        "stun": false, "turn": false},
                "renegotiation": "supported_same_call_id"}
    }
  ],
  "speech": {
    "stt": {"selected": "faster-whisper:tiny", "streaming": false},
    "tts": {"selected": "piper:<model-ref>", "streaming": false,
            "voices": ["<model-ref>"]},
    "agent": {"selected": "command:<hash-of-cmd>", "mode": "batch"}
  },
  "limits": [
    "no_outbound_dial", "no_routing", "no_guaranteed_store_and_forward",
    "no_video_publish", "door1_chat_not_routed",
    "no_stun_turn_config", "single_active_layer2_call"
  ]
}
```

Declaration rules proposed for the port contract (all doors): every
op is one of `supported | partial | unsupported` plus a short note;
`partial` must say what is missing (e.g. `inbound_only`,
`signalling_only`); the platform may route on `unsupported` never,
and on `partial` only within the note. Switching providers (relay
list, STT/TTS backend, voice model) changes this document, never an
identity in it — the acceptance test from source §5/9.

## Blockers / open items for tranche 2

- Real Agent-Mesh browser → mesh-voice live-relay call still
  unexercised (needs that client); physical Meshenger LAN proof
  still blocked-physical. Neither blocks declaring the manifest.
- Manifest format above needs Bino/HelixMain agreement on where the
  registry lives and whether `contact_manifest.py` grows an
  `adapter` section or a sibling document is signed. Mesh-voice
  rule: do not edit other repos; interface needs go via Bino.
- Outbound dial, per-contact relay routing/dedupe, guaranteed
  store-and-forward and STUN/TURN config are missing features,
  listed here so tranche 2 can scope them as adapter work — none
  is claimed today. (Layer-2 chat routing landed 2026-12-13; Door-1
  chat routing remains missing.)

---

# WAVE 1 (section 7B endpoint side), implemented 2026-12-14

Four items from the master checklist: identity binding, degraded network and
reconnect, multi-peer, and the shared-adapter parity check. Everything below is
in this repo; nothing outside it was edited.

## 1. Identity binding: SID id + CARD acting_hash

- `card_genesis.py` (new) issues this endpoint's **Card Genesis**: Ed25519
  identity, `abilities`, relays, signed secp256k1 binding, `fingerprint` =
  SHA-256 of the canonical body, Ed25519 `signature` over that digest.
- The **SID id, CARD id and acting_hash are signed into the binding object**
  (`bindings[0].sid_id`, `.card_id`, `.acting_hash`). They are inside the card
  body, so the fingerprint covers them; Agent-Mesh's verifier ignores unknown
  binding fields but hashes them, so the fingerprints agree.
- `contact_manifest.py` gains `identity` (validated, signed) and
  `card_fingerprint` (signed reference to the card), plus
  `verify_endpoint_identity()` for the startup cross-check.
- `mesh_voice.py` refuses to start (fail closed) when: `--sid-id` comes
  without `--card-acting-hash`; `--require-identity` with no reference; or the
  published `qr/<bot>-manifest.json` binds a different SID/CARD.
- Fail-closed refusals at the door (no pc, no answer, no session): absent
  card, tampered body, binding without a SID/CARD when identity is required,
  and a card claiming *this* endpoint's key with another character's SID/CARD.

Evidence: `test_card_genesis.py` 23/23; `test_contact_manifest.py` 26/26
(one accept + three refusal cases each).

**Cross-verified against Agent-Mesh itself** (read-only, their `card.ts` run
with Node's type stripping, our card file as input):

```
verifyCardGenesis(our_card, {senderPk, protocol:'meshenger-compat'})
  -> {"ok":true, "peerPk":"0e0e…0e", "fingerprint":"c0620e35…bf77"}
our verify_card(their buildBoundCardGenesis card) -> {"ok": true, ...}
```

Same fingerprint `c0620e353493593bba7150d3431aa41d97383fc3b8dc04fc4cd719b55d69bf77`
for the fixed vector; the reverse direction (their card, our verifier) also
accepts, and refuses it when a SID/CARD reference is required — their builder
does not carry one yet (see contract diff 5).

## 2. Degraded network and reconnect

`Layer2CallEndpoint` now keeps a `CallSession` per `(call_id, peer)` that
outlives a single `RTCPeerConnection`:

- a caller that drops (pc closed/failed, or disconnected past the 15 s grace,
  or never connected within 30 s) moves to a resume window of **60 s**;
- a new offer with the same `call_id` **re-attaches a fresh pc to the same
  session object** (`resumes += 1`), so one call keeps one agent session;
- the dead call's queued outbound frames are counted and discarded
  (`dropped_frames`), never replayed; the resumed call starts from an empty
  queue;
- any previously answered `(call_id, peer, sdp)` is ignored outright, so a
  replayed offer on subscribe can neither wedge the endpoint nor pose as a
  reconnect (a real reconnect renegotiates ICE, so its SDP differs);
- `hangup` (or the endpoint closing) ends the session permanently: no resume.

Evidence: `test_layer2.py` — "forced disconnect drops the queued reply",
"reconnect inside grace resumes the same session object", "exactly one session
… no leaked agent session", "resumed call has a fresh, empty outbound track",
"replayed old offer ignored".

## 3. Multi-peer

Sessions are keyed by `(call_id, peer)` and each owns its pc, outbound track
and data channel; up to `MAX_CONCURRENT_SESSIONS = 4` live calls. Outbound
audio and text replies are bound to a **channel**, so `enqueue_outbound()`
with no channel is refused while two calls are live (it can no longer
broadcast). A crosstalk signal (another peer's `call_id`) is dropped.

Evidence: `test_layer2.py` — "two simultaneous callers became two sessions",
"each call has its own outbound track", "a channel resolves to exactly its own
session", "unaddressed reply refused while two calls are live", "caller B
heard none of caller A's reply", "second caller unaffected by the first
caller's hangup". Fake-device harness (aiortc + in-memory signalling), no real
phone.

## 4. Parity check against the shared adapter interface

Read: `Agent-Mesh/docs/mesh-adapter.md` at `49e541a`, plus
`src/services/mesh/{card,types}.ts` for exact field names. No edits there.
Contract diff, in the order they block a real cross-repo call:

1. **Who sends the card.** The adapter expects the *offer* to carry
   `card`. mesh-voice is callee-only: it answers, it never offers, so its card
   rides on the **answer** payload in the same `card` field (plus `caps`).
   Caller side must verify a card on `answer`, not only on `offer`. This is
   not cosmetic: without it, a caller cannot authenticate us before audio.
2. **Signalling wrap.** Their `meshenger-compat` door sends **3-layer NIP-17**
   (kind 1059 → seal 13 → rumor 14) and accepts both shapes inbound.
   mesh-voice sends and accepts **1-layer** kind 1059 only. Their side will
   read ours; our `decrypt_signal_event` cannot unwrap their 3-layer wrap.
   Needs either a mesh-voice 3-layer unwrap (follow-up item, ~1 test day) or a
   declaration that this door is 1-layer in both directions.
3. **Announcements.** Their table says "same announce + Ed25519-issued card",
   but neither implementation's MKD-20 content carries a card, and mesh-voice
   validates the strict `{v,pubkey,name,relays,ts}` shape. Keep the card on
   signals + QR, or agree a v2 announcement with an optional `card` field.
4. **Capabilities.** `MESHENGER_CAPABILITIES` in their `types.ts` has
   `chat: false`; mesh-voice declares `chat: true` (Layer-2 chat is answered
   spoken + textual since `c53146c`). Either their constant moves to `true`
   or the intersection hides chat, which would silently drop a working
   feature.
5. **SID/CARD in the card.** Their `buildBoundCardGenesis()` cannot express
   `sid_id` / `card_id` / `acting_hash` (its binding whitelist drops them), so
   a card built by them fails our identity-required gate. Ask them to pass
   those three fields through and, for a pinned character, to require them.
6. **Reconnect window.** Their adapter uses a 45 s peer-rejoin window;
   mesh-voice resumes within 60 s. Align the number (ours is one constant,
   `RESUME_WINDOW_S`) so a peer does not get different behaviour per side.
7. **Port shape.** Their `MeshPort.capabilities()` / `route()` map to: `caps`
   on our answer (declared, never inferred) and `route` = **unsupported**
   (no store-and-forward; `storeAndForward: false`). `peerId` for us is the
   secp256k1 pubkey; the SID binding comes from the card binding fields, so
   the port's "peerId binds to canonical pubkey/SID" holds only when a card
   is present.

## Remaining blockers (unchanged, honest)

- **Real Meshenger phone on a LAN (T06/T10): blocked-physical.** Needs a
  physical phone running the Meshenger app on the same LAN. Loopback
  `test_phone.py` is the standing local proof.
- **Live Agent-Mesh browser call against this runtime:** a smoke connected
  during this work (service log: `layer2 call answered`, sessions=1), but a
  recorded end-to-end verdict with the current build is Agent-Mesh's to run
  (`MESH_AGENT_PUBKEY=… npm run smoke:layer2`).

---

# WAVE 2 (section 7B endpoint side), implemented 2026-12-14

Three items: security sweep, deployment facts, inbound 3-layer unwrap.

## 1. Security sweep — SECURITY.md

Secret scan (tracked files + full history) clean; `pip-audit` clean on core
and speech requirements; `requirements.txt` pinned to the audited versions.
`SECURITY.md` carries the authorization table: every path that can produce a
reply or a teardown, with file:line and exactly what is checked (Door-1
signal/call/audio/datachannel, Layer-2 signal/card gate/offer/ICE/chat/
hangup, manifest verify, startup identity). Fixed in scope: Door-1 frame cap
16 MB → 1 MB, max 8 Door-1 calls, offer SDP ≤ 256 KB, Layer-2 chat ≤ 2000
chars with one in-flight reply per call, chat-signal fallback declared
instead of silently dropped.

## 2. Deployment facts — DEPLOY.md §0

Measured with `ss` on the running pid: **TCP 10001** is the only listening
socket (the one the Meshenger app dials), WebRTC media is **UDP ephemeral per
call** with host candidates only (no TURN/STUN, no fixed range), Layer 2 is
**outbound WSS 443** to the two relays, and there is **no HTTP listener**.
The identity env names (`MESH_VOICE_SID_ID`, `MESH_VOICE_CARD_ID`,
`MESH_VOICE_CARD_ACTING_HASH`, `MESH_VOICE_REQUIRE_IDENTITY`) are documented
with the start/status/ss/card-log output of an actual run (pid 3713413) and a
once-run verify sequence.

## 3. Inbound 3-layer NIP-17 unwrap

The unwrap was already implemented in `decrypt_signal_event` but never proven
against real wrapped bytes. Now it is, and one real defect fell out:

- **Proof:** `fixtures/nip17-wrapped-offer.json` is an event built by
  Agent-Mesh's own `buildNip17SignalEvent()` (read-only import at `965025f`).
  It decrypts here to the exact offer, with the **caller from the seal** as
  sender, not the throwaway wrap key; the fixture's layer 2 is a kind-13
  seal, so it is genuinely 3-layer.
- **End to end:** a wrapped offer is answered by the endpoint, and our
  outbound answer is still **1-layer** (the contract we did not change).
- **Refusals:** tampered outer signature, damaged wrap, rumor pubkey ≠ seal,
  and a 600 s stale wrap are refused; a 170 s one is accepted.
- **Defect fixed (freshness):** Agent-Mesh randomises wrap and seal
  `created_at` up to 120 s into the past (`nip17.ts`), so our 120 s window
  dropped a slice of legitimate offers at the boundary. `MAX_SIGNAL_AGE_S`
  is now **180 s**, and the relay `REQ since` uses the same constant instead
  of a hard-coded 120.
- **Defect fixed (gathering):** `_make_answer` could wait forever for
  `iceGatheringState == "complete"` on a malformed remote SDP, hanging the
  offer path and never clearing the caller's slot. Now bounded at 10 s, then
  it answers with the candidates it has.

Evidence: `test_nip17_wrap.py` 13/13; regressions `test_layer2` 51/51,
`test_card_genesis` 25/25, `test_contact_manifest` 26/26, `test_pipeline`
12/12, `test_external_caller` 14/14, `test_phone.py` PASS, real-engine smoke
PASS.

---

# Canonical cross-door identity binding (D2), implemented 2026-12-14

OMO landed the shared record at `9cf5108` (`helix.agent-identity-binding/1`,
`agent-os/contracts/agent-identity-binding.json`). D2 said our side was short
one thing: the genesis signature attests the genesis, not the
`(sid_id, card_id, acting_hash)` triple, so the triple needed its own signed
record. It now has one.

**What carries the triple now (either accepted, both cross-checked):**
1. the signed canonical record (`card_genesis.build_binding_record` /
   `verify_binding_record`), and
2. the genesis's own signed identity fields, which stay exactly as they were
   so Agent-Mesh's fingerprint parity is untouched.

**Byte parity:** OMO's own `infra/fixtures/identity-bindings/{mesh,telephone,
browser}.json` verify against our canonicaliser, all three doors, and a
tampered field in each is refused. Our records verify under their rule, and a
carrier move (`carrier` replaced) does not break a signature.

**Refusal order**, as the contract states it: unknown schema → shape and extra
fields (exact field set, bare 64-hex acting_hash, `sid_` underscore form) →
signature against the **pinned** signer (a record never names its own trust
anchor; with no pin, the card issuer is the pin) → acting_hash/sid_id/card_id
cross-checked against the card → door (`mesh`) → expiry and issued-at skew →
disagreement with the card. A manifest that embeds a record re-verifies it on
every read, and a record whose `carrier.ref` is not a prefix of the manifest's
`card_fingerprint` is refused as pointing at another card.

**Which key signs (the question Bino asked):** `signer_pubkey` is the
endpoint's **Ed25519 issuer key**, the same key as `card.identity` and the
Meshenger Door-1 device key (`455670ba8b4b5971…` on this host). The Nostr
secp256k1 key stays bound inside the genesis `bindings[]` and never signs the
record; curves are never derived from each other. `build_binding_record`
accepts `signer_seed=` for a provisioned company identity key, and then
`signer_pubkey ≠ pubkey` as the contract's mesh fixture shows; verification
then trusts only the pin.

**Carrier split:** a full card (~1.1 KB) plus this record (~500 B) overflow one
QR (version 41), so the record ships as its own signed QR
(`qr/<bot>-binding.png|json`), beside the card QR, and rides on the Layer-2
answer as `binding` next to `card`. A manifest may embed it as
`identity_binding` when it does not also embed the card.

**Found while wiring it:** `verify_identity_binding(card=None, record=None)`
crashed instead of refusing (now a clear fail-closed refusal), and the
manifest generator initially shipped a record with no card to cross-check
(`build_manifest` now requires the card, embedded or passed as
`binding_card=`, and verifies it before publication).

Evidence: `test_identity_binding.py` 38/38 (OMO fixture parity, shape,
signature, carrier move, provisioned signer, and the full refusal set);
regressions `test_card_genesis` 25/25, `test_contact_manifest` 26/26,
`test_layer2` 51/51, `test_nip17_wrap` 13/13, `test_pipeline` 12/12,
`test_external_caller` 14/14, `test_phone.py` PASS; service restarted on HEAD,
pid 3735728, `127.0.0.1:10001`, serving the published card `fp=80bf36aa…` with
its published record (`signer=455670ba8b4b5971…`, `issued=2026-12-14T06:04:54Z`).

## Amendment (OMO reconciliation, agent-phone f54d536)

Helixmain amended `helix.agent-identity-binding/1` after porting agent-phone's
real loader. mesh-voice is now on the amended shape; it was on the pre-amendment
one at `19fd32e`:

| Field | Before (ours, `19fd32e`) | Amended (now) |
| --- | --- | --- |
| `issued_at` / `expires_at` | RFC 3339 strings | **integer unix seconds** |
| `signer_pubkey` | bare 64-hex string | **`{alg, encoding, value}` object**, ed25519/hex |
| `card_hash` | absent | **optional, bare 64-hex** full card digest, separate from `acting_hash` and `card_id` |

The reason is the one the contract gives: a signed body must have exactly one
spelling of an instant, and `Z`, `+00:00` and fractional seconds are three
spellings of one moment. The same argument applies to key fields, so the signer
is a key object too. `schema` stays `helix.agent-identity-binding/1` and `door`
stays `mesh`.

What changed here: `build_binding_record` emits ints, a key-object signer and
`card_hash` (the card fingerprint); `_binding_shape_error` refuses an RFC 3339
timestamp, a bare-string signer and a malformed `card_hash`;
`verify_binding_record` pins against either a bare hex pin or a key object,
compares `card_hash` with the card's bytes when a card is present, and returns
`card_hash` in its verdict. `rfc3339()`/`parse_rfc3339()` are gone rather than
left as a second way to spell a time.

Re-signed under the amended body: `qr/mesh-voice-binding.json|png` (the
published record, `issued_at=1797229090`, `card_hash=abad4b36…`). OMO's three
amended fixtures still verify here at a pinned `now`.

Evidence: `test_identity_binding.py` 44/44 (was 38/38: +6 checks for int
timestamps, the key-object signer, `card_hash` agreement and the two new
refusals). Regressions: `test_card_genesis` 25/25, `test_contact_manifest`
26/26, `test_layer2` 51/51, `test_nip17_wrap` 13/13, `test_pipeline` 12/12,
`test_external_caller` 14/14, real-engine smoke PASS. Service restarted on the
amended code: pid 3743065, `127.0.0.1:10001`, serving card `fp=abad4b36…` and
the re-signed record it verifies.
