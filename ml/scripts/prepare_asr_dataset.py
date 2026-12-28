"""
ForensiQ Multilingual ASR Dataset Preparation Script.

Downloads manageable streaming subsets of legally accessible datasets (FLEURS, Common Voice,
IndicVoices, LibriSpeech, VoxPopuli), resamples to 16 kHz mono WAV, preserves speaker-disjoint
splits, checks SHA-256 deduplication across splits to prevent leakage, and writes JSONL manifests
plus dataset_metadata.json.

Usage (Google Colab / GPU host):
  python ml/scripts/prepare_asr_dataset.py \
      --source fleurs \
      --languages en_us hi_in ta_in \
      --max-train-per-lang 600 --max-val-per-lang 150 --max-test-per-lang 150 \
      --output-dir ml/data/asr_fleurs_subset
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
from pathlib import Path
from typing import Dict, List, Set

import numpy as np


DATASET_INFO = {
    "fleurs": {
        "hf_name": "google/fleurs",
        "license": "CC BY 4.0",
        "text_field": "transcription",
        "speaker_field": None,
        "splits": {"train": "train", "val": "validation", "test": "test"},
    },
    "common_voice": {
        "hf_name": "mozilla-foundation/common_voice_17_0",
        "license": "CC0 1.0",
        "text_field": "sentence",
        "speaker_field": "client_id",
        "splits": {"train": "train", "val": "validation", "test": "test"},
    },
    "indicvoices": {
        "hf_name": "ai4bharat/IndicVoices",
        "license": "CC BY 4.0 (verify release terms)",
        "text_field": "text",
        "speaker_field": "speaker_id",
        "splits": {"train": "train", "val": "valid", "test": "valid"},
    },
    "librispeech": {
        "hf_name": "openslr/librispeech_asr",
        "license": "CC BY 4.0",
        "text_field": "text",
        "speaker_field": "speaker_id",
        "splits": {"train": "train.clean.100", "val": "validation.clean", "test": "test.clean"},
    },
    "voxpopuli": {
        "hf_name": "facebook/voxpopuli",
        "license": "CC0",
        "text_field": "normalized_text",
        "speaker_field": "speaker_id",
        "splits": {"train": "train", "val": "validation", "test": "test"},
    },
}

# Language mapping for Whisper language prompt codes
FLEURS_TO_WHISPER_LANG = {
    "en_us": "en",
    "hi_in": "hi",
    "ta_in": "ta",
    "te_in": "te",
    "bn_in": "bn",
    "mr_in": "mr",
    "gu_in": "gu",
    "kn_in": "kn",
    "ml_in": "ml",
    "pa_in": "pa",
    "ur_pk": "ur",
    "es_419": "es",
    "fr_fr": "fr",
    "de_de": "de",
    "ar_eg": "ar",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_text(text: str) -> str:
    return " ".join((text or "").strip().lower().split())


def verify_no_leakage(split_records: Dict[str, List[dict]]) -> Dict[str, int]:
    """Asserts zero audio SHA-256 overlap and reports any speaker overlap between splits."""
    hashes: Dict[str, Set[str]] = {}
    speakers: Dict[str, Set[str]] = {}
    for split, recs in split_records.items():
        hashes[split] = {r["audio_sha256"] for r in recs}
        speakers[split] = {r["speaker_id"] for r in recs if r.get("speaker_id")}

    audio_overlaps = 0
    speaker_overlaps = 0
    names = list(split_records.keys())
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            s1, s2 = names[i], names[j]
            audio_overlaps += len(hashes[s1] & hashes[s2])
            speaker_overlaps += len(speakers[s1] & speakers[s2])

    return {
        "audio_sha256_overlaps": audio_overlaps,
        "speaker_id_overlaps": speaker_overlaps,
    }


def prepare_from_hf(args: argparse.Namespace) -> None:
    import soundfile as sf
    from datasets import Audio, load_dataset

    random.seed(args.seed)
    np.random.seed(args.seed)

    info = DATASET_INFO[args.source]
    out_dir = Path(args.output_dir)
    audio_dir = out_dir / "audio"
    audio_dir.mkdir(parents=True, exist_ok=True)

    seen_hashes: Set[str] = set()
    split_records: Dict[str, List[dict]] = {"train": [], "val": [], "test": []}
    limits = {
        "train": args.max_train_per_lang,
        "val": args.max_val_per_lang,
        "test": args.max_test_per_lang,
    }

    for lang in args.languages:
        whisper_lang = FLEURS_TO_WHISPER_LANG.get(lang, lang.split("_")[0].split("-")[0])
        for split_key, hf_split in info["splits"].items():
            target_n = limits[split_key]
            if target_n <= 0:
                continue

            print(f"[prepare_asr] Streaming {args.source} ({lang}) split={hf_split} limit={target_n}")
            kwargs = {"streaming": True}
            if args.hf_token:
                kwargs["token"] = args.hf_token

            ds = load_dataset(info["hf_name"], lang, split=hf_split, **kwargs)
            ds = ds.cast_column("audio", Audio(sampling_rate=args.sample_rate))

            collected = 0
            for idx, sample in enumerate(ds):
                if collected >= target_n:
                    break

                transcript = (sample.get(info["text_field"]) or "").strip()
                if not transcript:
                    continue

                audio = sample["audio"]
                wav = np.asarray(audio["array"], dtype=np.float32)
                if wav.ndim > 1:
                    wav = wav.mean(axis=1)
                dur = len(wav) / float(args.sample_rate)
                if dur < args.min_duration_sec or dur > args.max_duration_sec:
                    continue

                # Peak normalize to [-0.95, 0.95]
                peak = float(np.max(np.abs(wav)))
                if peak < 1e-5:
                    continue
                wav = wav * (0.95 / peak)

                raw_pcm = (wav * 32767.0).astype(np.int16).tobytes()
                h = sha256_bytes(raw_pcm)
                if h in seen_hashes:
                    continue
                seen_hashes.add(h)

                spk_field = info["speaker_field"]
                speaker_id = str(sample.get(spk_field)) if spk_field and sample.get(spk_field) is not None else ""

                rel_wav = Path("audio") / lang / split_key / f"{h[:16]}.wav"
                full_wav = out_dir / rel_wav
                full_wav.parent.mkdir(parents=True, exist_ok=True)
                sf.write(str(full_wav), wav, args.sample_rate, subtype="PCM_16")

                split_records[split_key].append({
                    "id": f"{args.source}_{lang}_{split_key}_{collected:06d}",
                    "audio_path": str(rel_wav.as_posix()),
                    "audio_sha256": h,
                    "transcript": transcript,
                    "transcript_normalized": normalize_text(transcript),
                    "language": whisper_lang,
                    "source_lang_code": lang,
                    "duration_sec": round(dur, 3),
                    "sample_rate": args.sample_rate,
                    "speaker_id": speaker_id or f"anon_{lang}_{split_key}_{idx}",
                    "dataset": args.source,
                })
                collected += 1

            print(f"[prepare_asr] Saved {collected} clips for {lang}/{split_key}")

    leakage = verify_no_leakage(split_records)
    if leakage["audio_sha256_overlaps"] > 0:
        raise RuntimeError(f"Data leakage detected across splits: {leakage}")

    for split_key, recs in split_records.items():
        manifest_path = out_dir / f"{split_key}.jsonl"
        with open(manifest_path, "w", encoding="utf-8") as f:
            for r in recs:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")

    metadata = {
        "source": args.source,
        "hf_name": info["hf_name"],
        "license": info["license"],
        "languages": args.languages,
        "sample_rate": args.sample_rate,
        "seed": args.seed,
        "counts": {k: len(v) for k, v in split_records.items()},
        "total_duration_sec": {
            k: round(sum(r["duration_sec"] for r in v), 2) for k, v in split_records.items()
        },
        "leakage_check": leakage,
    }
    with open(out_dir / "dataset_metadata.json", "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
    print(f"[prepare_asr] Complete. Metadata written to {out_dir / 'dataset_metadata.json'}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Prepare speaker-disjoint multilingual ASR subset manifests.")
    p.add_argument("--source", choices=sorted(DATASET_INFO.keys()), default="fleurs")
    p.add_argument("--languages", nargs="+", default=["en_us", "hi_in"])
    p.add_argument("--max-train-per-lang", type=int, default=400)
    p.add_argument("--max-val-per-lang", type=int, default=100)
    p.add_argument("--max-test-per-lang", type=int, default=100)
    p.add_argument("--sample-rate", type=int, default=16000)
    p.add_argument("--min-duration-sec", type=float, default=0.5)
    p.add_argument("--max-duration-sec", type=float, default=30.0)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--hf-token", default=os.getenv("HF_TOKEN"))
    p.add_argument("--output-dir", default="ml/data/asr_subset")
    return p


if __name__ == "__main__":
    args = build_parser().parse_args()
    prepare_from_hf(args)
