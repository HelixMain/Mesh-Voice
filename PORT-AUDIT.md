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
   `nostr_layer2.py`: 120 s wrapper-age freshness (= REQ `since`),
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
