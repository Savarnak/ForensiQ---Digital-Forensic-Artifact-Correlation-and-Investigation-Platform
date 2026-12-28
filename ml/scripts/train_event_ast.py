"""
ForensiQ Forensic Audio Event Classification Training — Audio Spectrogram Transformer (AST).

Multi-label fine-tuning with BCEWithLogitsLoss, staged backbone freezing, mixed precision (fp16),
audio augmentation, periodic checkpoints/resume, and per-class F1 validation reporting.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from pathlib import Path
from typing import Dict, List

import numpy as np
import psutil

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from audio_augment import augment_waveform  # noqa: E402


def load_manifest(path: Path) -> List[dict]:
    records = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            if Path(r["audio_path"]).exists():
                records.append(r)
    return records


class EventDataset:
    def __init__(
        self,
        records: List[dict],
        feature_extractor,
        classes: List[str],
        sample_rate: int = 16000,
        clip_duration_sec: float = 10.0,
        augment: bool = False,
        augment_prob: float = 0.6,
        seed: int = 42,
    ):
        self.records = records
        self.fe = feature_extractor
        self.classes = classes
        self.class_to_idx = {c: i for i, c in enumerate(classes)}
        self.sr = sample_rate
        self.max_len = int(clip_duration_sec * sample_rate)
        self.augment = augment
        self.augment_prob = augment_prob
        self.rng = np.random.default_rng(seed)

    def __len__(self) -> int:
        return len(self.records)

    def __getitem__(self, idx: int):
        import librosa
        import soundfile as sf
        import torch

        rec = self.records[idx]
        wav, sr = sf.read(rec["audio_path"], dtype="float32")
        if wav.ndim > 1:
            wav = wav.mean(axis=1)
        if sr != self.sr:
            wav = librosa.resample(wav, orig_sr=sr, target_sr=self.sr)

        if self.augment:
            wav = augment_waveform(
                wav, sample_rate=self.sr, rng=self.rng, prob=self.augment_prob, allow_time_shift=True
            )

        if len(wav) > self.max_len:
            start = int(self.rng.integers(0, len(wav) - self.max_len)) if self.augment else 0
            wav = wav[start:start + self.max_len]
        elif len(wav) < self.max_len:
            wav = np.pad(wav, (0, self.max_len - len(wav)), mode="constant")

        inputs = self.fe(wav, sampling_rate=self.sr, return_tensors="pt")
        target = np.zeros(len(self.classes), dtype=np.float32)
        for lbl in rec.get("labels", []):
            if lbl in self.class_to_idx:
                target[self.class_to_idx[lbl]] = 1.0

        return {
            "input_values": inputs["input_values"].squeeze(0),
            "labels": torch.tensor(target, dtype=torch.float32),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Fine-tune AST for multi-label forensic audio events.")
    parser.add_argument("--config", default="ml/configs/event_ast_forensic.json")
    parser.add_argument("--manifest-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--epochs", type=int, default=None)
    parser.add_argument("--resume-from-checkpoint", default="auto")
    args = parser.parse_args()

    import torch
    import torch.nn as nn
    from sklearn.metrics import f1_score, precision_score, recall_score
    from torch.utils.data import DataLoader
    from transformers import AutoFeatureExtractor, AutoModelForAudioClassification

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    seed = int(cfg.get("seed", 42))
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)

    classes = cfg["classes"]
    id2label = {i: c for i, c in enumerate(classes)}
    label2id = {c: i for i, c in enumerate(classes)}
    manifest_dir = Path(args.manifest_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    train_recs = load_manifest(manifest_dir / "train.jsonl")
    val_recs = load_manifest(manifest_dir / "val.jsonl")
    if not train_recs or not val_recs:
        raise RuntimeError(f"Empty train/val event manifests in {manifest_dir}")

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_fp16 = bool(cfg.get("fp16", True)) and device.type == "cuda"

    fe = AutoFeatureExtractor.from_pretrained(cfg["model_name"])
    model = AutoModelForAudioClassification.from_pretrained(
        cfg["model_name"],
        num_labels=len(classes),
        id2label=id2label,
        label2id=label2id,
        problem_type="multi_label_classification",
        ignore_mismatched_sizes=True,
    ).to(device)

    train_loader = DataLoader(
        EventDataset(
            train_recs, fe, classes,
            sample_rate=int(cfg.get("sample_rate", 16000)),
            clip_duration_sec=float(cfg.get("clip_duration_sec", 10.0)),
            augment=True,
            augment_prob=float(cfg.get("augment_prob", 0.6)),
            seed=seed,
        ),
        batch_size=int(cfg.get("per_device_train_batch_size", 8)),
        shuffle=True,
        num_workers=0,
    )
    val_loader = DataLoader(
        EventDataset(
            val_recs, fe, classes,
            sample_rate=int(cfg.get("sample_rate", 16000)),
            clip_duration_sec=float(cfg.get("clip_duration_sec", 10.0)),
            augment=False,
            seed=seed,
        ),
        batch_size=int(cfg.get("per_device_eval_batch_size", 8)),
        shuffle=False,
        num_workers=0,
    )

    criterion = nn.BCEWithLogitsLoss()
    optimizer = torch.optim.AdamW(
        model.parameters(),
        lr=float(cfg.get("learning_rate", 5e-5)),
        weight_decay=float(cfg.get("weight_decay", 0.01)),
    )
    scaler = torch.amp.GradScaler("cuda", enabled=use_fp16)

    start_epoch = 0
    best_f1 = -1.0
    history: List[dict] = []
    ckpt_path = output_dir / "latest_state.pt"
    if args.resume_from_checkpoint != "none" and ckpt_path.exists():
        state = torch.load(ckpt_path, map_location=device)
        model.load_state_dict(state["model_state"])
        optimizer.load_state_dict(state["optimizer_state"])
        start_epoch = int(state["epoch"]) + 1
        best_f1 = float(state.get("best_f1", -1.0))
        history = state.get("history", [])
        print(f"[train_event_ast] Resumed from epoch {start_epoch} (best_f1={best_f1:.4f})")

    num_epochs = args.epochs if args.epochs is not None else int(cfg.get("num_train_epochs", 10))
    freeze_epochs = int(cfg.get("freeze_backbone_epochs", 2))
    grad_accum = int(cfg.get("gradient_accumulation_steps", 2))
    threshold = float(cfg.get("default_threshold", 0.35))

    t0 = time.time()
    for epoch in range(start_epoch, num_epochs):
        freeze_backbone = epoch < freeze_epochs
        for name, param in model.named_parameters():
            param.requires_grad = (not freeze_backbone) or ("classifier" in name)

        model.train()
        optimizer.zero_grad()
        train_loss_sum = 0.0
        for step, batch in enumerate(train_loader):
            x = batch["input_values"].to(device)
            y = batch["labels"].to(device)
            with torch.amp.autocast("cuda", enabled=use_fp16):
                logits = model(input_values=x).logits
                loss = criterion(logits, y) / grad_accum
            scaler.scale(loss).backward()
            train_loss_sum += loss.item() * grad_accum
            if (step + 1) % grad_accum == 0 or (step + 1) == len(train_loader):
                scaler.step(optimizer)
                scaler.update()
                optimizer.zero_grad()

        # Validation
        model.eval()
        val_loss_sum = 0.0
        all_probs, all_targets = [], []
        with torch.no_grad():
            for batch in val_loader:
                x = batch["input_values"].to(device)
                y = batch["labels"].to(device)
                with torch.amp.autocast("cuda", enabled=use_fp16):
                    logits = model(input_values=x).logits
                    loss = criterion(logits, y)
                val_loss_sum += loss.item()
                all_probs.append(torch.sigmoid(logits).cpu().numpy())
                all_targets.append(y.cpu().numpy())

        probs = np.concatenate(all_probs, axis=0)
        targets = np.concatenate(all_targets, axis=0)
        preds = (probs >= threshold).astype(int)

        val_f1 = float(f1_score(targets, preds, average="macro", zero_division=0))
        val_prec = float(precision_score(targets, preds, average="macro", zero_division=0))
        val_rec = float(recall_score(targets, preds, average="macro", zero_division=0))
        ep_row = {
            "epoch": epoch + 1,
            "train_loss": round(train_loss_sum / max(1, len(train_loader)), 4),
            "val_loss": round(val_loss_sum / max(1, len(val_loader)), 4),
            "val_macro_f1": round(val_f1, 4),
            "val_macro_precision": round(val_prec, 4),
            "val_macro_recall": round(val_rec, 4),
            "backbone_frozen": freeze_backbone,
        }
        history.append(ep_row)
        print(f"[train_event_ast] {ep_row}")

        torch.save(
            {
                "epoch": epoch,
                "model_state": model.state_dict(),
                "optimizer_state": optimizer.state_dict(),
                "best_f1": max(best_f1, val_f1),
                "history": history,
            },
            ckpt_path,
        )
        if val_f1 > best_f1:
            best_f1 = val_f1
            best_dir = output_dir / "best"
            model.save_pretrained(str(best_dir), safe_serialization=True)
            fe.save_pretrained(str(best_dir))
            with open(best_dir / "label_map.json", "w", encoding="utf-8") as f:
                json.dump({"classes": classes, "id2label": id2label, "threshold": threshold}, f, indent=2)

    elapsed = round(time.time() - t0, 2)
    meta = {
        "base_model": cfg["model_name"],
        "classes": classes,
        "train_samples": len(train_recs),
        "val_samples": len(val_recs),
        "best_val_macro_f1": round(best_f1, 4),
        "training_time_sec": elapsed,
        "history": history,
        "cpu_ram_rss_mb": round(psutil.Process(os.getpid()).memory_info().rss / (1024 ** 2), 2),
        "gpu_mem_peak_mb": round(torch.cuda.max_memory_allocated(0) / (1024 ** 2), 2) if torch.cuda.is_available() else 0.0,
        "config": cfg,
    }
    with open(output_dir / "training_metadata.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    print(f"[train_event_ast] Completed in {elapsed}s. Best val macro F1={best_f1:.4f}")


if __name__ == "__main__":
    main()
