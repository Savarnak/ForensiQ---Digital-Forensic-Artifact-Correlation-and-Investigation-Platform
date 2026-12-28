"""
ForensiQ Speaker Diarization Dataset & RTTM Preparation Script.

Supports:
1. Parsing standard NIST RTTM annotation files (e.g., AMI Meeting Corpus, VoxConverse)
   into ForensiQ JSONL manifests with anonymous speaker labels (`Speaker 1`, `Speaker 2`, ...).
2. Generating speaker-disjoint multi-speaker synthetic test mixtures from a directory of
   single-speaker WAV files (for controlled DER evaluation on Google Colab or local CPU).
"""
from __future__ import annotations

import argparse
import json
import random
import wave
from pathlib import Path
from typing import Dict, List

import numpy as np


def parse_rttm(rttm_path: Path) -> List[dict]:
    """Parses SPEAKER lines from an RTTM file and maps speaker IDs to anonymous labels."""
    segments: List[dict] = []
    anon_map: Dict[str, str] = {}
    with open(rttm_path, "r", encoding="utf-8") as f:
        for line in f:
            parts = line.strip().split()
            if len(parts) < 8 or parts[0].upper() != "SPEAKER":
                continue
            start = float(parts[3])
            dur = float(parts[4])
            raw_spk = parts[7]
            if raw_spk not in anon_map:
                anon_map[raw_spk] = f"Speaker {len(anon_map) + 1}"
            segments.append({
                "speaker": anon_map[raw_spk],
                "start_sec": round(start, 3),
                "end_sec": round(start + dur, 3),
            })
    segments.sort(key=lambda s: (s["start_sec"], s["end_sec"]))
    return segments


def convert_rttm_dir(audio_dir: Path, rttm_dir: Path, output_manifest: Path) -> int:
    records: List[dict] = []
    for rttm in sorted(rttm_dir.glob("*.rttm")):
        stem = rttm.stem
        wav_candidates = [audio_dir / f"{stem}.wav", audio_dir / f"{stem}.Mix-Headset.wav"]
        wav_path = next((p for p in wav_candidates if p.exists()), None)
        if not wav_path:
            continue
        segs = parse_rttm(rttm)
        records.append({
            "id": stem,
            "audio_path": str(wav_path.resolve()),
            "rttm_path": str(rttm.resolve()),
            "num_speakers": len({s["speaker"] for s in segs}),
            "segments": segs,
        })
    output_manifest.parent.mkdir(parents=True, exist_ok=True)
    with open(output_manifest, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    return len(records)


def _write_wav_pcm16(path: Path, samples: np.ndarray, sample_rate: int = 16000) -> None:
    clipped = np.clip(samples, -1.0, 1.0)
    pcm = (clipped * 32767.0).astype(np.int16)
    path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(pcm.tobytes())


def generate_synthetic_diarization_mixture(
    output_dir: Path,
    sample_rate: int = 16000,
    seed: int = 42,
) -> dict:
    """
    Creates a lightweight synthetic 2-speaker multi-turn WAV with ground-truth segments
    (for pipeline smoke tests ONLY — NOT for real DER claims).
    """
    rng = np.random.default_rng(seed)
    random.seed(seed)

    total_sec = 10.0
    n_samples = int(total_sec * sample_rate)
    t = np.arange(n_samples, dtype=np.float32) / sample_rate
    mix = rng.normal(0.0, 0.005, size=n_samples).astype(np.float32)

    gt_segments = [
        {"speaker": "Speaker 1", "start_sec": 0.5, "end_sec": 3.0, "freq": 190.0},
        {"speaker": "Speaker 2", "start_sec": 3.6, "end_sec": 6.2, "freq": 340.0},
        {"speaker": "Speaker 1", "start_sec": 6.8, "end_sec": 9.2, "freq": 190.0},
    ]
    for seg in gt_segments:
        s = int(seg["start_sec"] * sample_rate)
        e = int(seg["end_sec"] * sample_rate)
        seg_t = t[s:e]
        env = np.hanning(e - s).astype(np.float32)
        sig = 0.35 * np.sin(2.0 * np.pi * seg["freq"] * seg_t) * (0.6 + 0.4 * np.sin(2.0 * np.pi * 4.0 * seg_t))
        mix[s:e] += (sig * env).astype(np.float32)

    wav_path = output_dir / "synthetic_2spk_smoke.wav"
    _write_wav_pcm16(wav_path, mix, sample_rate)

    rec = {
        "id": "synthetic_2spk_smoke",
        "audio_path": str(wav_path.resolve()),
        "synthetic_smoke_only": True,
        "num_speakers": 2,
        "segments": [
            {"speaker": s["speaker"], "start_sec": s["start_sec"], "end_sec": s["end_sec"]}
            for s in gt_segments
        ],
    }
    manifest_path = output_dir / "synthetic_smoke.jsonl"
    with open(manifest_path, "w", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    return rec


def main() -> None:
    p = argparse.ArgumentParser(description="Prepare diarization RTTM manifests or synthetic smoke sample.")
    p.add_argument("--audio-dir", type=str, default=None)
    p.add_argument("--rttm-dir", type=str, default=None)
    p.add_argument("--output-dir", type=str, default="ml/data/diarization")
    p.add_argument("--create-smoke-sample", action="store_true")
    args = p.parse_args()

    out_dir = Path(args.output_dir)
    if args.create_smoke_sample:
        rec = generate_synthetic_diarization_mixture(out_dir)
        print(f"[prepare_diarization] Created synthetic smoke sample: {rec['audio_path']}")
    elif args.audio_dir and args.rttm_dir:
        n = convert_rttm_dir(Path(args.audio_dir), Path(args.rttm_dir), out_dir / "test.jsonl")
        print(f"[prepare_diarization] Converted {n} RTTM recordings into {out_dir / 'test.jsonl'}")
    else:
        raise SystemExit("Pass --audio-dir and --rttm-dir, or --create-smoke-sample.")


if __name__ == "__main__":
    main()
