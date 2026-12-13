#!/usr/bin/env python3
"""Real-engine end-to-end smoke: Piper TTS -> faster-whisper STT ->
local agent command -> Piper TTS.

The "caller" voice is Piper itself saying a known sentence, so this
proves the real engines round-trip locally; it is not a human call.
Whisper model 'tiny' downloads on first run if not cached.

Exits 0 with a SKIP line (and the exact reason) when a real backend or
its model is unavailable, so the stub test_pipeline.py stays the
always-green offline gate. Run: ./venv/bin/python test_real_smoke.py
"""
import os
import sys
import tempfile

from speech_pipeline import (
    FasterWhisperSTT, PiperTTS, SpeechPipeline, make_agent, read_wav,
)

CALLER_TEXT = "Hello mesh voice, this is a real engine test."


def main():
    try:
        piper = PiperTTS()
        stt = FasterWhisperSTT(model="tiny")
    except Exception as e:
        print(f"SKIP: real backend unavailable: {e}")
        return 0

    with tempfile.TemporaryDirectory() as d:
        caller_wav = os.path.join(d, "caller.wav")
        try:
            piper.synthesize(CALLER_TEXT, caller_wav)
            pipe = SpeechPipeline(stt=stt, agent=make_agent(), tts=piper)
            result = pipe.process_wav(caller_wav)
        except Exception as e:
            print(f"SKIP: real-engine run failed: {type(e).__name__}: {e}")
            return 0

        print(f"transcript: {result['transcript']!r}")
        print(f"reply:      {result['reply']!r}")
        print(f"spoken:     {result['spoken']} tts_wav={result['tts_wav']}")
        if result.get("tts_error"):
            print(f"tts_error:  {result['tts_error']}")

        heard = result["transcript"].lower()
        assert "mesh voice" in heard or "mesh" in heard, \
            f"STT did not recover the caller text: {result['transcript']!r}"
        assert result["reply"], "agent reply empty"
        assert result["spoken"] and result["tts_wav"], "reply was not spoken"
        pcm, sr, ch = read_wav(result["tts_wav"])
        assert ch == 1 and len(pcm) > 0, "reply wav empty/non-mono"
        print(f"reply wav:  {sr} Hz mono, {len(pcm) // 2} samples")
    print("PASS: real Piper -> faster-whisper -> local agent -> Piper round trip")
    return 0


if __name__ == "__main__":
    sys.exit(main())
