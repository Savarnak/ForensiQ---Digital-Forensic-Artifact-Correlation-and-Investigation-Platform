"""
Creates a deterministic, non-sensitive synthetic WAV demo artifact for end-to-end ForensiQ
Audio Forensics API & UI verification (upload, SHA-256 verification, preprocessing, timeline).

NOTE: Contains synthesized tones/impulses only — NOT real human speech.
"""
from __future__ import annotations

import argparse
import wave
from pathlib import Path

import numpy as np


def generate_demo_forensic_wav(output_path: Path, sample_rate: int = 16000, seed: int = 42) -> Path:
    rng = np.random.default_rng(seed)
    duration_sec = 8.0
    n = int(duration_sec * sample_rate)
    t = np.arange(n, dtype=np.float32) / sample_rate

    # Low ambient background floor
    audio = rng.normal(0.0, 0.008, size=n).astype(np.float32)

    # Turn 1: low-pitched modulated tone burst (0.5s - 2.2s)
    s1, e1 = int(0.5 * sample_rate), int(2.2 * sample_rate)
    audio[s1:e1] += 0.30 * np.sin(2.0 * np.pi * 210.0 * t[s1:e1]) * np.hanning(e1 - s1)

    # Acoustic impulse spike at 3.0s (simulates transient peak for preprocessing check)
    imp = int(3.0 * sample_rate)
    imp_len = int(0.15 * sample_rate)
    decay = np.exp(-np.linspace(0.0, 8.0, imp_len)).astype(np.float32)
    audio[imp:imp + imp_len] += 0.85 * rng.normal(0.0, 1.0, size=imp_len).astype(np.float32) * decay

    # Turn 2: higher-pitched modulated tone burst (4.0s - 6.0s)
    s2, e2 = int(4.0 * sample_rate), int(6.0 * sample_rate)
    audio[s2:e2] += 0.28 * np.sin(2.0 * np.pi * 380.0 * t[s2:e2]) * np.hanning(e2 - s2)

    # Alarm-like sweep (6.5s - 7.6s)
    s3, e3 = int(6.5 * sample_rate), int(7.6 * sample_rate)
    sweep_t = t[s3:e3] - 6.5
    freq = 750.0 + 350.0 * np.sin(2.0 * np.pi * 3.0 * sweep_t)
    audio[s3:e3] += 0.25 * np.sin(2.0 * np.pi * freq * sweep_t) * np.hanning(e3 - s3)

    pcm = (np.clip(audio, -1.0, 1.0) * 32767.0).astype(np.int16)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(output_path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(pcm.tobytes())
    return output_path


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--output", default="data/synthetic/demo_audio_evidence.wav")
    args = p.parse_args()
    out = generate_demo_forensic_wav(Path(args.output))
    print(f"Generated synthetic demo audio: {out}")
