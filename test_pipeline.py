#!/usr/bin/env python3
"""Offline smoke test for speech_pipeline.py (no network, no AI models).

Covers: utterance collection from synthetic av frames, WAV round trip,
stub STT -> echo agent -> tone TTS end to end, command agent + command
TTS backends, and 16 kHz -> 48 kHz reply frame conversion for aiortc.
Real STT/TTS engines are pluggable; swap the stubs for them to test
with real speech. Run: ./venv/bin/python test_pipeline.py
"""
import asyncio
import math
import os
import sys
import tempfile

import numpy as np
from av import AudioFrame

from speech_pipeline import (
    OUT_SR, CommandAgent, CommandTTS, EchoAgent, QueuedAudioTrack,
    SpeechPipeline, StubSTT, ToneTTS, UtteranceCollector,
    out_frames_from_wav, read_wav, write_wav,
)

passed = 0


def check(name, cond):
    global passed
    assert cond, f"FAIL: {name}"
    passed += 1
    print(f"ok {passed} - {name}")


def frame48(samples):
    f = AudioFrame(format="s16", layout="mono", samples=len(samples))
    f.sample_rate = OUT_SR
    f.planes[0].update(np.asarray(samples, dtype=np.int16).tobytes())
    return f


def main():
    # 1. utterance collector: 0.6s tone, then 1.0s silence -> one utterance
    col = UtteranceCollector()
    t = np.arange(960) / OUT_SR
    tone = (0.5 * np.sin(2 * math.pi * 440 * t) * 32767).astype(np.int16)
    utterances = []
    for _ in range(30):   # 30 x 20ms loud
        utterances += col.feed(frame48(tone))
    for _ in range(60):   # 60 x 20ms silence (> 800ms threshold)
        utterances += col.feed(frame48(np.zeros(960, dtype=np.int16)))
    check("collector emits exactly one utterance on silence", len(utterances) == 1)
    # 0.6s speech + 0.8s silence-to-trigger, plus resampler priming
    check("utterance is ~1.4s of 16k mono s16",
          20000 <= len(utterances[0]) // 2 <= 26000)

    # 2. WAV round trip
    with tempfile.TemporaryDirectory() as d:
        wav = os.path.join(d, "in.wav")
        write_wav(wav, utterances[0])
        pcm, sr, ch = read_wav(wav)
        check("wav round trip preserves pcm/sr/channels",
              pcm == utterances[0] and sr == 16000 and ch == 1)

        # 3. stub STT -> echo agent -> tone TTS end to end
        pipe = SpeechPipeline(stt=StubSTT("hello mesh voice"),
                              agent=EchoAgent(), tts=ToneTTS())
        result = pipe.process_wav(wav)
        check("pipeline transcript from STT", result["transcript"] == "hello mesh voice")
        check("pipeline reply from agent", result["reply"] == "You said: hello mesh voice")
        check("pipeline produced spoken reply wav",
              result["spoken"] and os.path.isfile(result["tts_wav"]))
        _, sr2, _ = read_wav(result["tts_wav"])
        check("reply wav is 16k mono", sr2 == 16000)

        # 4. reply wav -> 48k aiortc frames (20ms each)
        frames = out_frames_from_wav(result["tts_wav"])
        check("reply converts to multiple 48k 20ms frames",
              len(frames) >= 10 and all(f.samples == 960 for f in frames))

    # 5. command agent backend (real subprocess, text in/out)
    agent = CommandAgent([sys.executable, "-c",
                          "import sys; print('reply:' + sys.stdin.read().strip())"])
    check("command agent round trip", agent.reply("ping") == "reply:ping")

    # 6. command TTS backend (WAV on stdout)
    tts_cmd = [sys.executable, "-c",
               "import sys, wave; data=sys.stdin.read(); w=wave.open(sys.stdout.buffer,'wb');"
               "w.setnchannels(1);w.setsampwidth(2);w.setframerate(16000);"
               "w.writeframes(bytes(bytearray(len(data)*100)));w.close()"]
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "tts.wav")
        CommandTTS(tts_cmd).synthesize("spoken words", out)
        pcm, sr, _ = read_wav(out)
        check("command TTS writes a valid wav", sr == 16000 and len(pcm) > 0)

    # 7. queued outgoing track: silence when empty, queued frame when fed
    async def track_test():
        track = QueuedAudioTrack()
        silent = await track.recv()
        check("queued track emits silence when empty",
              silent.samples == 960 and bytes(silent.planes[0])[:10] == b"\x00" * 10)
        f = AudioFrame(format="s16", layout="mono", samples=960)
        f.sample_rate = OUT_SR
        f.planes[0].update(b"\x01\x00" * 960)
        track.queue.put_nowait(f)
        got = await track.recv()
        check("queued track returns fed frame", bytes(got.planes[0])[:2] == b"\x01\x00")
    asyncio.run(track_test())

    print(f"PASS: {passed} checks")


if __name__ == "__main__":
    main()
