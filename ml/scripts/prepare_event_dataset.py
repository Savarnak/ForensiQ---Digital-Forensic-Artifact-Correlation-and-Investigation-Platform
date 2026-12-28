"""
ForensiQ Forensic Audio Event Dataset Preparation Script.

Supports ESC-50 and UrbanSound8K using their OFFICIAL folds to strictly prevent
source-recording data leakage between train/val/test splits:
  - ESC-50: folds 1-3 -> train, fold 4 -> val, fold 5 -> test (CC BY-NC 3.0)
  - UrbanSound8K: folds 1-8 -> train, fold 9 -> val, fold 10 -> test (Academic non-commercial)

Outputs multi-label JSONL manifests mapped to ForensiQ's 10 forensic acoustic pattern classes.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
from typing import Dict, List

FORENSIC_CLASSES = [
    "glass_breaking_pattern",
    "alarm_or_siren_pattern",
    "gunshot_like_impulse",
    "explosion_like_impulse",
    "vehicle_sound",
    "human_shouting_or_screaming",
    "footsteps",
    "background_conversation",
    "environmental_noise",
    "other_or_unclassified_sound",
]

ESC50_CLASS_MAP: Dict[str, str] = {
    "glass_breaking": "glass_breaking_pattern",
    "siren": "alarm_or_siren_pattern",
    "clock_alarm": "alarm_or_siren_pattern",
    "car_horn": "vehicle_sound",
    "engine": "vehicle_sound",
    "train": "vehicle_sound",
    "helicopter": "vehicle_sound",
    "airplane": "vehicle_sound",
    "fireworks": "explosion_like_impulse",
    "footsteps": "footsteps",
    "crying_baby": "human_shouting_or_screaming",
    "laughing": "background_conversation",
    "coughing": "background_conversation",
    "sneezing": "background_conversation",
    "rain": "environmental_noise",
    "sea_waves": "environmental_noise",
    "wind": "environmental_noise",
    "thunderstorm": "environmental_noise",
    "crickets": "environmental_noise",
    "water_drops": "environmental_noise",
    "pouring_water": "environmental_noise",
    "door_wood_knock": "other_or_unclassified_sound",
    "door_wood_creaks": "other_or_unclassified_sound",
}

URBANSOUND8K_CLASS_MAP: Dict[str, str] = {
    "gun_shot": "gunshot_like_impulse",
    "siren": "alarm_or_siren_pattern",
    "car_horn": "vehicle_sound",
    "engine_idling": "vehicle_sound",
    "children_playing": "background_conversation",
    "air_conditioner": "environmental_noise",
    "drilling": "environmental_noise",
    "jackhammer": "environmental_noise",
    "street_music": "environmental_noise",
    "dog_bark": "other_or_unclassified_sound",
}


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def load_esc50(esc50_dir: Path) -> Dict[str, List[dict]]:
    meta_csv = esc50_dir / "meta" / "esc50.csv"
    audio_dir = esc50_dir / "audio"
    if not meta_csv.exists():
        raise FileNotFoundError(f"ESC-50 metadata CSV not found: {meta_csv}")

    splits: Dict[str, List[dict]] = {"train": [], "val": [], "test": []}
    with open(meta_csv, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            fold = int(row["fold"])
            split = "train" if fold in (1, 2, 3) else ("val" if fold == 4 else "test")
            orig_cat = row["category"]
            mapped = ESC50_CLASS_MAP.get(orig_cat, "other_or_unclassified_sound")
            wav_path = audio_dir / row["filename"]
            if not wav_path.exists():
                continue
            splits[split].append({
                "id": f"esc50_{row['filename']}",
                "audio_path": str(wav_path.resolve()),
                "audio_sha256": file_sha256(wav_path),
                "labels": [mapped],
                "original_label": orig_cat,
                "fold": fold,
                "dataset": "ESC-50",
                "license": "CC BY-NC 3.0",
            })
    return splits


def load_urbansound8k(us_dir: Path) -> Dict[str, List[dict]]:
    meta_csv = us_dir / "metadata" / "UrbanSound8K.csv"
    if not meta_csv.exists():
        raise FileNotFoundError(f"UrbanSound8K metadata CSV not found: {meta_csv}")

    splits: Dict[str, List[dict]] = {"train": [], "val": [], "test": []}
    with open(meta_csv, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            fold = int(row["fold"])
            split = "train" if fold <= 8 else ("val" if fold == 9 else "test")
            orig_cat = row["class"]
            mapped = URBANSOUND8K_CLASS_MAP.get(orig_cat, "other_or_unclassified_sound")
            wav_path = us_dir / "audio" / f"fold{fold}" / row["slice_file_name"]
            if not wav_path.exists():
                continue
            splits[split].append({
                "id": f"us8k_f{fold}_{row['slice_file_name']}",
                "audio_path": str(wav_path.resolve()),
                "audio_sha256": file_sha256(wav_path),
                "labels": [mapped],
                "original_label": orig_cat,
                "fold": fold,
                "source_id": row.get("fsID", ""),
                "dataset": "UrbanSound8K",
                "license": "Academic Non-Commercial",
            })
    return splits


def main() -> None:
    p = argparse.ArgumentParser(description="Prepare fold-disjoint forensic audio event manifests.")
    p.add_argument("--esc50-dir", type=str, default=None, help="Path to extracted ESC-50-master directory.")
    p.add_argument("--urbansound-dir", type=str, default=None, help="Path to extracted UrbanSound8K directory.")
    p.add_argument("--output-dir", type=str, default="ml/data/events_subset")
    args = p.parse_args()

    combined: Dict[str, List[dict]] = {"train": [], "val": [], "test": []}
    if args.esc50_dir:
        esc = load_esc50(Path(args.esc50_dir))
        for k in combined:
            combined[k].extend(esc[k])
    if args.urbansound_dir:
        us = load_urbansound8k(Path(args.urbansound_dir))
        for k in combined:
            combined[k].extend(us[k])

    if not any(combined.values()):
        raise SystemExit("Provide --esc50-dir and/or --urbansound-dir with downloaded datasets.")

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Verify zero SHA-256 overlap across splits
    split_hashes = {k: {r["audio_sha256"] for r in v} for k, v in combined.items()}
    overlaps = (
        len(split_hashes["train"] & split_hashes["val"])
        + len(split_hashes["train"] & split_hashes["test"])
        + len(split_hashes["val"] & split_hashes["test"])
    )
    if overlaps > 0:
        raise RuntimeError(f"Leakage detected: {overlaps} overlapping audio hashes across splits!")

    class_counts: Dict[str, Dict[str, int]] = {}
    for k, recs in combined.items():
        counts = {c: 0 for c in FORENSIC_CLASSES}
        with open(out_dir / f"{k}.jsonl", "w", encoding="utf-8") as f:
            for r in recs:
                f.write(json.dumps(r) + "\n")
                for lbl in r["labels"]:
                    counts[lbl] = counts.get(lbl, 0) + 1
        class_counts[k] = counts

    metadata = {
        "classes": FORENSIC_CLASSES,
        "counts": {k: len(v) for k, v in combined.items()},
        "class_distribution": class_counts,
        "split_policy": "Official dataset folds preserved (ESC-50: 1-3/4/5; UrbanSound8K: 1-8/9/10).",
        "audio_sha256_overlaps": overlaps,
    }
    with open(out_dir / "dataset_metadata.json", "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
    print(f"[prepare_events] Wrote manifests and metadata to {out_dir}")


if __name__ == "__main__":
    main()
