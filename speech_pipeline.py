#!/usr/bin/env python3
"""Local speech pipeline for mesh-voice: audio -> STT -> agent reply -> TTS.

Backends are pluggable and lazy, so the v1 greeting endpoint keeps working
with none of them installed:

  STT    faster-whisper (optional extra, see requirements-speech.txt),
         a command (WAV path appended, transcript on stdout), or a stub.
  Agent  a command (text in on stdin, reply out on stdout), or a local
         echo responder when no agent command is configured.
  TTS    Piper (local neural voice; binary from the venv, voice model
         under models/piper/ or $MESH_VOICE_PIPER_MODEL) by default when
         available, then a command (text in on stdin, WAV bytes out on
         stdout), then espeak-ng/espeak if found on PATH, or a tone
         generator used only for local smoke tests (it is not speech).

Utterances are expected as 16 kHz mono s16 WAV (write_wav/read_wav helpers
below). Run a demo with:  speech_pipeline.py --demo-text "hello" --tts tone
"""

import asyncio
import io
import json
import math
import os
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import wave
from fractions import Fraction

TARGET_SR = 16000
OUT_SR = 48000
FRAME_MS = 20


def _cmd_list(cmd):
    if isinstance(cmd, (list, tuple)):
        return [str(c) for c in cmd]
    return shlex.split(cmd)


def write_wav(path, pcm16: bytes, sr=TARGET_SR):
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(sr)
        w.writeframes(pcm16)


def read_wav(path):
    """Return (pcm16_bytes, sample_rate, channels) from a plain WAV file."""
    with wave.open(str(path), "rb") as w:
        params = w.getparams()
        pcm = w.readframes(params.nframes)
    if params.sampwidth != 2:
        raise ValueError(f"expected 16-bit WAV, got sampwidth={params.sampwidth} "
                         "(convert first, e.g. ffmpeg -i in -ar 16000 -ac 1 out.wav)")
    if params.nchannels != 1:
        raise ValueError(f"expected mono WAV, got {params.nchannels} channels "
                         "(convert first, e.g. ffmpeg -i in -ar 16000 -ac 1 out.wav)")
    return pcm, params.framerate, params.nchannels


def pcm16_resample(pcm: bytes, src_sr: int, dst_sr: int) -> bytes:
    """Linear resample mono s16 PCM. Good enough for TTS replies."""
    if src_sr == dst_sr or not pcm:
        return pcm
    import numpy as np
    x = np.frombuffer(pcm, dtype=np.int16).astype(np.float64)
    n_out = int(round(len(x) * dst_sr / src_sr))
    if n_out <= 0:
        return b""
    y = np.interp(np.linspace(0, len(x) - 1, n_out), np.arange(len(x)), x)
    return np.clip(np.rint(y), -32768, 32767).astype(np.int16).tobytes()


# ---------- STT backends ----------

class UnavailableSTT:
    def transcribe(self, wav_path):
        raise RuntimeError(
            "no STT backend available: install faster-whisper "
            "(requirements-speech.txt) or pass --stt-cmd")


class StubSTT:
    """Deterministic transcript for tests/demos. Not real speech recognition."""
    def __init__(self, text="hello mesh voice"):
        self.text = text
    def transcribe(self, wav_path):
        return self.text


class CommandSTT:
    """Run a command; WAV path is substituted for {file} or appended."""
    def __init__(self, cmd):
        self.cmd = cmd
    def transcribe(self, wav_path):
        argv = _cmd_list(self.cmd)
        argv = [a.replace("{file}", str(wav_path)) for a in argv]
        if not any("{file}" in a for a in _cmd_list(self.cmd)):
            argv.append(str(wav_path))
        out = subprocess.run(argv, capture_output=True, text=True, timeout=300)
        if out.returncode != 0:
            raise RuntimeError(f"STT command failed ({out.returncode}): {out.stderr[:500]}")
        return out.stdout.strip()


class FasterWhisperSTT:
    def __init__(self, model="tiny", device="cpu", compute_type="int8"):
        self.model_name, self.device, self.compute_type = model, device, compute_type
        self._model = None
    def _load(self):
        if self._model is None:
            from faster_whisper import WhisperModel
            self._model = WhisperModel(self.model_name, device=self.device,
                                       compute_type=self.compute_type)
        return self._model
    @staticmethod
    def _decode_16k(wav_path):
        """Decode any audio file to a float32 16 kHz mono numpy array.

        Done here (instead of faster-whisper's file path) because
       iteps newer av versions reject the metadata_errors kwarg that
        faster-whisper 1.2.1 passes to av.open().
        """
        import av
        import numpy as np
        from av.audio.resampler import AudioResampler
        resampler = AudioResampler(format="flt", layout="mono", rate=TARGET_SR)
        chunks = []
        with av.open(str(wav_path)) as container:
            for frame in container.decode(audio=0):
                for f in resampler.resample(frame):
                    chunks.append(f.to_ndarray().reshape(-1).copy())
            for f in resampler.resample(None):
                chunks.append(f.to_ndarray().reshape(-1).copy())
        if not chunks:
            return np.zeros(0, dtype=np.float32)
        return np.concatenate(chunks).astype(np.float32)

    def transcribe(self, wav_path):
        audio = self._decode_16k(wav_path)
        segments, _info = self._load().transcribe(audio, beam_size=1)
        return " ".join(s.text.strip() for s in segments).strip()


def make_stt(name="auto", cmd=None, model="tiny"):
    name = (name or "auto").lower()
    if name == "stub":
        return StubSTT()
    if name == "command":
        if not cmd: raise ValueError("--stt-cmd is required for --stt-backend command")
        return CommandSTT(cmd)
    if name == "faster-whisper":
        return FasterWhisperSTT(model=model)
    if name == "none":
        return UnavailableSTT()
    # auto: explicit command wins, else faster-whisper if importable
    if cmd:
        return CommandSTT(cmd)
    try:
        import faster_whisper  # noqa: F401
        return FasterWhisperSTT(model=model)
    except ImportError:
        return UnavailableSTT()


# ---------- agent backends ----------

class EchoAgent:
    """Local deterministic responder used when no agent command is set."""
    def reply(self, text):
        text = (text or "").strip()
        return f"You said: {text}" if text else "I did not catch that. Please say again."


class CommandAgent:
    """Text in on stdin, reply text out on stdout."""
    def __init__(self, cmd, timeout=300):
        self.cmd, self.timeout = cmd, timeout
    def reply(self, text):
        out = subprocess.run(_cmd_list(self.cmd), input=text, capture_output=True,
                             text=True, timeout=self.timeout)
        if out.returncode != 0:
            raise RuntimeError(f"agent command failed ({out.returncode}): {out.stderr[:500]}")
        return out.stdout.strip()


def make_agent(cmd=None):
    """Default agent: the documented local command (local_agent.py).
    EchoAgent remains available to tests via its own class."""
    if cmd:
        return CommandAgent(cmd)
    local = os.path.join(os.path.dirname(os.path.abspath(__file__)), "local_agent.py")
    if os.path.isfile(local):
        return CommandAgent([sys.executable, local])
    return EchoAgent()


# ---------- TTS backends ----------

class UnavailableTTS:
    def synthesize(self, text, out_wav):
        raise RuntimeError(
            "no TTS backend available: install espeak-ng, pass --tts-cmd "
            "(text on stdin, WAV on stdout), or use --tts tone for smoke tests only")


class ToneTTS:
    """Audible test tone whose length follows the reply. Smoke tests only."""
    def synthesize(self, text, out_wav):
        import numpy as np
        dur = min(3.0, max(0.4, 0.15 * max(1, len((text or "").split()))))
        t = np.arange(int(TARGET_SR * dur)) / TARGET_SR
        tone = (0.3 * np.sin(2 * math.pi * 440 * t) * 32767).astype(np.int16)
        write_wav(out_wav, tone.tobytes())


class CommandTTS:
    """Text on stdin, WAV bytes on stdout (e.g. a piper wrapper)."""
    def __init__(self, cmd, timeout=300):
        self.cmd, self.timeout = cmd, timeout
    def synthesize(self, text, out_wav):
        out = subprocess.run(_cmd_list(self.cmd), input=text.encode(),
                             capture_output=True, timeout=self.timeout)
        if out.returncode != 0:
            raise RuntimeError(f"TTS command failed ({out.returncode}): "
                               f"{out.stderr.decode(errors='replace')[:500]}")
        with open(out_wav, "wb") as f:
            f.write(out.stdout)
        read_wav(out_wav)  # validate it really is a mono 16-bit WAV


class EspeakTTS:
    def __init__(self, binary=None):
        self.binary = binary or shutil.which("espeak-ng") or shutil.which("espeak")
        if not self.binary:
            raise RuntimeError("espeak-ng/espeak not found on PATH")
    def synthesize(self, text, out_wav):
        out = subprocess.run([self.binary, "--stdin", "-w", str(out_wav)],
                             input=text, capture_output=True, text=True, timeout=300)
        if out.returncode != 0:
            raise RuntimeError(f"{self.binary} failed ({out.returncode}): {out.stderr[:500]}")


def find_piper_binary(explicit=None):
    if explicit:
        return explicit
    found = shutil.which("piper")
    if found:
        return found
    venv_bin = os.path.join(os.path.dirname(sys.executable), "piper")
    return venv_bin if os.path.isfile(venv_bin) else None


def find_piper_model(explicit=None):
    candidates = []
    if explicit:
        candidates.append(explicit)
    env_model = os.environ.get("MESH_VOICE_PIPER_MODEL")
    if env_model:
        candidates.append(env_model)
    here = os.path.dirname(os.path.abspath(__file__))
    candidates += sorted(
        os.path.join(here, "models", "piper", f)
        for f in os.listdir(os.path.join(here, "models", "piper"))
        if f.endswith(".onnx")) if os.path.isdir(os.path.join(here, "models", "piper")) else []
    share = os.path.expanduser("~/.local/share/piper")
    if os.path.isdir(share):
        candidates += sorted(os.path.join(share, f) for f in os.listdir(share)
                             if f.endswith(".onnx"))
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    raise RuntimeError(
        "no Piper voice model found: download one into models/piper/ (see "
        "SERVICE.md), e.g. en_US-lessac-medium.onnx from "
        "https://huggingface.co/rhasspy/piper-voices, or set "
        "MESH_VOICE_PIPER_MODEL")


class PiperTTS:
    """Local neural TTS via the piper binary (text stdin -> WAV file)."""
    def __init__(self, binary=None, model=None):
        self.binary = find_piper_binary(binary)
        if not self.binary:
            raise RuntimeError("piper binary not found (pip install piper-tts "
                               "into the project venv)")
        self.model = find_piper_model(model)

    def synthesize(self, text, out_wav):
        out = subprocess.run([self.binary, "--model", self.model,
                              "--output-file", str(out_wav)],
                             input=(text or "").encode(), capture_output=True,
                             timeout=300)
        if out.returncode != 0:
            raise RuntimeError(f"piper failed ({out.returncode}): "
                               f"{out.stderr.decode(errors='replace')[:500]}")
        read_wav(out_wav)  # validate mono 16-bit WAV


def make_tts(name="auto", cmd=None, piper_model=None, piper_bin=None):
    name = (name or "auto").lower()
    if name == "tone":
        return ToneTTS()
    if name == "command":
        if not cmd: raise ValueError("--tts-cmd is required for --tts-backend command")
        return CommandTTS(cmd)
    if name == "none":
        return UnavailableTTS()
    if name == "espeak":
        return EspeakTTS()
    if name == "piper":
        return PiperTTS(binary=piper_bin, model=piper_model)
    if cmd:
        return CommandTTS(cmd)
    try:
        return PiperTTS(binary=piper_bin, model=piper_model)
    except Exception:
        pass
    try:
        return EspeakTTS()
    except RuntimeError:
        return UnavailableTTS()


class SpeechPipeline:
    """audio WAV -> STT -> agent -> TTS. Each stage is a small backend above."""
    def __init__(self, stt=None, agent=None, tts=None):
        self.stt = stt or UnavailableSTT()
        self.agent = agent or EchoAgent()
        self.tts = tts or UnavailableTTS()

    def process_text(self, text):
        """Chat entry point: text in -> agent reply -> TTS WAV.

        Same result shape as process_wav (transcript = the chat text),
        skipping STT. Used for Layer-2 data-channel chat so a chat
        message gets a spoken reply through the same pipeline.
        """
        reply = self.agent.reply(text)
        result = {"transcript": text, "reply": reply,
                  "tts_wav": None, "spoken": False}
        try:
            fd, tts_path = tempfile.mkstemp(prefix="mesh-voice-tts-", suffix=".wav")
            os.close(fd)
            self.tts.synthesize(reply, tts_path)
            result["tts_wav"], result["spoken"] = tts_path, True
        except Exception as e:
            result["tts_error"] = str(e)
        return result

    def process_wav(self, wav_path):
        return self.process_text(self.stt.transcribe(wav_path))

    def process_pcm16(self, pcm16: bytes):
        fd, wav_path = tempfile.mkstemp(prefix="mesh-voice-in-", suffix=".wav")
        os.close(fd)
        try:
            write_wav(wav_path, pcm16)
            return self.process_wav(wav_path)
        finally:
            try: os.unlink(wav_path)
            except OSError: pass


# ---------- live audio collection (aiortc inbound track) ----------

class UtteranceCollector:
    """Feed inbound frames; get finished utterances (16 kHz mono s16 PCM).

    An utterance ends after `silence_ms` of quiet once speech was seen,
    or at `max_ms`. feed() returns a list that is usually empty.
    """
    def __init__(self, silence_ms=800, min_speech_ms=300, max_ms=15000,
                 rms_threshold=0.02):
        from av.audio.resampler import AudioResampler
        self.resampler = AudioResampler(format="s16", layout="mono", rate=TARGET_SR)
        self.buf = bytearray(); self.speech_ms = 0; self.silence_run_ms = 0
        self.total_ms = 0
        self.silence_ms, self.min_speech_ms = silence_ms, min_speech_ms
        self.max_ms, self.rms_threshold = max_ms, rms_threshold

    def _finish(self):
        pcm, self.buf = bytes(self.buf), bytearray()
        self.speech_ms = self.silence_run_ms = self.total_ms = 0
        return pcm if pcm else None

    def feed(self, frame):
        """frame: an av AudioFrame. Returns [] or [pcm16 utterance]."""
        import numpy as np
        out = []
        for f in self.resampler.resample(frame):
            pcm = bytes(f.planes[0])
            # s16 planar mono: plane holds len = samples*2 bytes
            n = f.samples
            pcm = pcm[: n * 2]
            if not pcm:
                continue
            self.buf.extend(pcm)
            ms = len(pcm) * 1000 // (TARGET_SR * 2)
            self.total_ms += ms
            x = np.frombuffer(pcm, dtype=np.int16).astype(np.float64) / 32768.0
            rms = float((x * x).mean() ** 0.5) if len(x) else 0.0
            if rms >= self.rms_threshold:
                self.speech_ms += ms; self.silence_run_ms = 0
            elif self.speech_ms:
                self.silence_run_ms += ms
            if self.speech_ms >= self.min_speech_ms and \
                    self.silence_run_ms >= self.silence_ms:
                done = self._finish();
                if done: out.append(done)
            elif self.total_ms >= self.max_ms and self.speech_ms:
                done = self._finish()
                if done: out.append(done)
        return out

    def flush(self):
        done = self._finish() if self.speech_ms >= self.min_speech_ms else None
        self._finish()
        return [done] if done else []


def out_frames_from_wav(path):
    """Reply WAV -> aiortc AudioFrames (48 kHz mono s16, 20 ms each)."""
    from av import AudioFrame
    pcm, sr, _ch = read_wav(path)
    pcm48 = pcm16_resample(pcm, sr, OUT_SR)
    samples_per_frame = OUT_SR * FRAME_MS // 1000
    frames = []
    for i in range(0, len(pcm48), samples_per_frame * 2):
        chunk = pcm48[i:i + samples_per_frame * 2]
        if len(chunk) < samples_per_frame * 2:
            chunk = chunk + b"\x00" * (samples_per_frame * 2 - len(chunk))
        frame = AudioFrame(format="s16", layout="mono", samples=samples_per_frame)
        frame.sample_rate = OUT_SR
        frame.planes[0].update(chunk)
        frames.append(frame)
    return frames


try:
    from aiortc.contrib.media import MediaStreamTrack as _MediaStreamTrack
except Exception:  # aiortc missing: pipeline helpers still usable, track is not
    _MediaStreamTrack = object


class QueuedAudioTrack(_MediaStreamTrack):
    """Outgoing aiortc track fed from a queue; silence when nothing queued.

    Every frame is stamped with a sequential pts/time_base here: frames
    built by hand (out_frames_from_wav, the greeting pump, silence)
    otherwise carry pts=None, which crashes aiortc's Opus encoder
    (packets[0].pts - first_packet_pts) and silently kills the RTP
    sender -- found by test_external_caller.py, where the caller
    received zero outbound frames despite spoken replies being queued.
    """
    kind = "audio"

    def __init__(self):
        super().__init__()
        self.queue = asyncio.Queue()
        self._next_pts = 0

    async def recv(self):
        from av import AudioFrame
        try:
            frame = await asyncio.wait_for(self.queue.get(), timeout=FRAME_MS / 1000)
        except asyncio.TimeoutError:
            samples = OUT_SR * FRAME_MS // 1000
            frame = AudioFrame(format="s16", layout="mono", samples=samples)
            frame.sample_rate = OUT_SR
            frame.planes[0].update(b"\x00" * samples * 2)
        frame.pts = self._next_pts
        frame.time_base = Fraction(1, OUT_SR)
        self._next_pts += frame.samples
        return frame



def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="mesh-voice speech pipeline (STT -> agent -> TTS)")
    ap.add_argument("wav", nargs="?", help="input WAV (16 kHz mono s16) to transcribe")
    ap.add_argument("--demo-text", default=None,
                    help="skip STT and use this text as the transcript (demo/smoke)")
    ap.add_argument("--stt-backend", default="auto",
                    help="auto|faster-whisper|command|stub|none")
    ap.add_argument("--stt-cmd", default=None)
    ap.add_argument("--whisper-model", default="tiny")
    ap.add_argument("--agent-cmd", default=None,
                    help="command: transcript on stdin, reply on stdout "
                     "(default: local_agent.py)")
    ap.add_argument("--tts-backend", default="auto",
                    help="auto|piper|espeak|command|tone|none (auto: piper, then espeak)")
    ap.add_argument("--tts-cmd", default=None,
                    help="command: reply text on stdin, WAV bytes on stdout")
    ap.add_argument("--piper-model", default=None,
                    help="Piper voice .onnx (default: $MESH_VOICE_PIPER_MODEL or models/piper/*.onnx)")
    ap.add_argument("--piper-bin", default=None, help="piper binary (default: venv/PATH)")
    ap.add_argument("--out", default=None, help="write reply WAV here")
    args = ap.parse_args(argv)

    pipe = SpeechPipeline(
        stt=make_stt(args.stt_backend, args.stt_cmd, args.whisper_model),
        agent=make_agent(args.agent_cmd),
        tts=make_tts(args.tts_backend, args.tts_cmd, args.piper_model, args.piper_bin))
    if args.demo_text is not None:
        result = {"transcript": args.demo_text, "reply": pipe.agent.reply(args.demo_text),
                  "tts_wav": None, "spoken": False}
        try:
            out_path = args.out or tempfile.mktemp(prefix="mesh-voice-tts-", suffix=".wav")
            pipe.tts.synthesize(result["reply"], out_path)
            result["tts_wav"], result["spoken"] = out_path, True
        except Exception as e:
            result["tts_error"] = str(e)
    elif args.wav:
        result = pipe.process_wav(args.wav)
        if args.out and result["spoken"]:
            shutil.copyfile(result["tts_wav"], args.out)
            result["tts_wav"] = args.out
    else:
        ap.error("give a WAV file or --demo-text")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
