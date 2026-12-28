"""
ForensiQ Multilingual ASR Fine-Tuning Pipeline — Whisper-small + LoRA (PEFT).

Designed for Google Colab free T4 (16 GB VRAM) and portable GPU hosts:
  - Mixed precision (fp16) on CUDA
  - Gradient accumulation & gradient checkpointing
  - LoRA parameter-efficient fine-tuning (or optional full fine-tuning)
  - Periodic checkpointing & automatic resume from interruption
  - Reproducible seeds & memory profiling (CPU RAM + GPU VRAM)
  - Exports adapter, merged weights, tokenizer/processor, config, and training_metadata.json

Usage:
  python ml/scripts/train_asr_whisper_lora.py \
      --config ml/configs/asr_whisper_small_lora.json \
      --manifest-dir ml/data/asr_fleurs_subset \
      --output-dir models/asr/checkpoints/whisper_small_lora \
      --resume-from-checkpoint auto
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import random
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Union

import numpy as np
import psutil

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from audio_augment import augment_waveform  # noqa: E402


def set_seed(seed: int) -> None:
    import torch

    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def get_memory_snapshot() -> Dict[str, float]:
    import torch

    proc = psutil.Process(os.getpid())
    snap = {
        "cpu_ram_rss_mb": round(proc.memory_info().rss / (1024 ** 2), 2),
        "system_ram_used_pct": round(psutil.virtual_memory().percent, 2),
    }
    if torch.cuda.is_available():
        snap["gpu_name"] = torch.cuda.get_device_name(0)
        snap["gpu_mem_allocated_mb"] = round(torch.cuda.memory_allocated(0) / (1024 ** 2), 2)
        snap["gpu_mem_peak_mb"] = round(torch.cuda.max_memory_allocated(0) / (1024 ** 2), 2)
    return snap


def load_manifest(path: Path, base_dir: Path) -> List[dict]:
    records: List[dict] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            ap = Path(item["audio_path"])
            if not ap.is_absolute():
                ap = base_dir / ap
            item["resolved_audio_path"] = str(ap)
            if ap.exists():
                records.append(item)
    return records


@dataclass
class DataCollatorSpeechSeq2SeqWithPadding:
    processor: Any
    decoder_start_token_id: int

    def __call__(self, features: List[Dict[str, Union[List[int], Any]]]) -> Dict[str, Any]:
        import torch

        input_features = [{"input_features": f["input_features"]} for f in features]
        batch = self.processor.feature_extractor.pad(input_features, return_tensors="pt")

        label_features = [{"input_ids": f["labels"]} for f in features]
        labels_batch = self.processor.tokenizer.pad(label_features, return_tensors="pt")

        labels = labels_batch["input_ids"].masked_fill(labels_batch.attention_mask.ne(1), -100)
        if labels.size(1) > 0 and (labels[:, 0] == self.decoder_start_token_id).all().cpu().item():
            labels = labels[:, 1:]
        batch["labels"] = labels
        return batch


class WhisperJsonlDataset:
    """Lazy-loading PyTorch Dataset to keep Colab CPU RAM low."""

    def __init__(
        self,
        records: List[dict],
        processor: Any,
        sample_rate: int = 16000,
        augment: bool = False,
        augment_prob: float = 0.5,
        aug_cfg: Dict[str, float] | None = None,
        seed: int = 42,
    ):
        self.records = records
        self.processor = processor
        self.sample_rate = sample_rate
        self.augment = augment
        self.augment_prob = augment_prob
        self.aug_cfg = aug_cfg or {}
        self.rng = np.random.default_rng(seed)

    def __len__(self) -> int:
        return len(self.records)

    def __getitem__(self, idx: int) -> Dict[str, Any]:
        import librosa
        import soundfile as sf

        rec = self.records[idx]
        wav, sr = sf.read(rec["resolved_audio_path"], dtype="float32")
        if wav.ndim > 1:
            wav = wav.mean(axis=1)
        if sr != self.sample_rate:
            wav = librosa.resample(wav, orig_sr=sr, target_sr=self.sample_rate)

        if self.augment:
            wav = augment_waveform(
                wav,
                sample_rate=self.sample_rate,
                rng=self.rng,
                prob=self.augment_prob,
                noise_snr_db_min=self.aug_cfg.get("noise_snr_db_min", 5.0),
                noise_snr_db_max=self.aug_cfg.get("noise_snr_db_max", 20.0),
                gain_db_min=self.aug_cfg.get("gain_db_min", -6.0),
                gain_db_max=self.aug_cfg.get("gain_db_max", 6.0),
                speed_perturb_min=self.aug_cfg.get("speed_perturb_min", 0.9),
                speed_perturb_max=self.aug_cfg.get("speed_perturb_max", 1.1),
            )

        features = self.processor.feature_extractor(wav, sampling_rate=self.sample_rate).input_features[0]
        lang = rec.get("language") or "en"
        try:
            self.processor.tokenizer.set_prefix_tokens(language=lang, task="transcribe")
        except Exception:
            pass
        labels = self.processor.tokenizer(rec["transcript"]).input_ids
        return {"input_features": features, "labels": labels}


def resolve_resume_checkpoint(output_dir: Path, flag: str | None) -> str | None:
    if not flag or flag.lower() == "none":
        return None
    if flag.lower() != "auto":
        return flag
    ckpts = sorted(
        [p for p in output_dir.glob("checkpoint-*") if p.is_dir()],
        key=lambda p: int(p.name.split("-")[-1]) if p.name.split("-")[-1].isdigit() else -1,
    )
    return str(ckpts[-1]) if ckpts else None


def main() -> None:
    parser = argparse.ArgumentParser(description="Fine-tune Whisper-small with LoRA for ForensiQ ASR.")
    parser.add_argument("--config", type=str, default="ml/configs/asr_whisper_small_lora.json")
    parser.add_argument("--manifest-dir", type=str, required=True)
    parser.add_argument("--output-dir", type=str, required=True)
    parser.add_argument("--max-steps", type=int, default=-1, help="Optional cap for quick smoke experiments.")
    parser.add_argument("--epochs", type=int, default=None, help="Override config num_train_epochs.")
    parser.add_argument("--resume-from-checkpoint", type=str, default="auto")
    parser.add_argument("--skip-merge", action="store_true", help="Skip merging LoRA adapter into full weights.")
    args = parser.parse_args()

    import jiwer
    import torch
    from peft import LoraConfig, get_peft_model
    from transformers import (
        Seq2SeqTrainer,
        Seq2SeqTrainingArguments,
        WhisperForConditionalGeneration,
        WhisperProcessor,
    )

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    seed = int(cfg.get("seed", 42))
    set_seed(seed)

    manifest_dir = Path(args.manifest_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    train_recs = load_manifest(manifest_dir / "train.jsonl", manifest_dir)
    val_recs = load_manifest(manifest_dir / "val.jsonl", manifest_dir)
    if not train_recs or not val_recs:
        raise RuntimeError(f"Empty train/val manifests in {manifest_dir} (train={len(train_recs)}, val={len(val_recs)})")

    print(f"[train_asr] Loaded {len(train_recs)} train, {len(val_recs)} val samples.")
    print(f"[train_asr] Memory before model load: {get_memory_snapshot()}")

    model_name = cfg["model_name"]
    use_fp16 = bool(cfg.get("fp16", True)) and torch.cuda.is_available()
    processor = WhisperProcessor.from_pretrained(model_name, task="transcribe")
    model = WhisperForConditionalGeneration.from_pretrained(
        model_name,
        torch_dtype=torch.float16 if use_fp16 else torch.float32,
    )
    model.config.use_cache = False
    model.config.forced_decoder_ids = None
    model.config.suppress_tokens = []

    if cfg.get("gradient_checkpointing", True):
        model.gradient_checkpointing_enable()
        model.enable_input_require_grads()

    use_lora = bool(cfg.get("use_lora", True))
    if use_lora:
        lora_cfg = LoraConfig(
            r=int(cfg.get("lora_r", 16)),
            lora_alpha=int(cfg.get("lora_alpha", 32)),
            lora_dropout=float(cfg.get("lora_dropout", 0.05)),
            target_modules=cfg.get("lora_target_modules", ["q_proj", "v_proj"]),
            bias="none",
        )
        model = get_peft_model(model, lora_cfg)
        model.print_trainable_parameters()

    train_ds = WhisperJsonlDataset(
        train_recs,
        processor,
        sample_rate=int(cfg.get("sample_rate", 16000)),
        augment=True,
        augment_prob=float(cfg.get("augment_prob", 0.5)),
        aug_cfg=cfg.get("augmentation", {}),
        seed=seed,
    )
    val_ds = WhisperJsonlDataset(
        val_recs,
        processor,
        sample_rate=int(cfg.get("sample_rate", 16000)),
        augment=False,
        seed=seed,
    )

    collator = DataCollatorSpeechSeq2SeqWithPadding(
        processor=processor,
        decoder_start_token_id=model.config.decoder_start_token_id,
    )

    def compute_metrics(pred):
        pred_ids = pred.predictions
        if isinstance(pred_ids, tuple):
            pred_ids = pred_ids[0]
        label_ids = np.where(pred.label_ids != -100, pred.label_ids, processor.tokenizer.pad_token_id)
        pred_str = processor.tokenizer.batch_decode(pred_ids, skip_special_tokens=True)
        label_str = processor.tokenizer.batch_decode(label_ids, skip_special_tokens=True)
        wer = jiwer.wer(label_str, pred_str)
        cer = jiwer.cer(label_str, pred_str)
        return {"wer": round(float(wer), 4), "cer": round(float(cer), 4)}

    num_epochs = args.epochs if args.epochs is not None else int(cfg.get("num_train_epochs", 3))
    per_dev_bs = int(cfg.get("per_device_train_batch_size", 4))
    grad_accum = int(cfg.get("gradient_accumulation_steps", 4))
    steps_per_epoch = max(1, (len(train_ds) + (per_dev_bs * grad_accum) - 1) // (per_dev_bs * grad_accum))
    total_steps = args.max_steps if args.max_steps > 0 else steps_per_epoch * num_epochs
    warmup_steps = max(1, int(round(total_steps * float(cfg.get("warmup_ratio", 0.1)))))

    training_args = Seq2SeqTrainingArguments(
        output_dir=str(output_dir),
        per_device_train_batch_size=per_dev_bs,
        per_device_eval_batch_size=int(cfg.get("per_device_eval_batch_size", 4)),
        gradient_accumulation_steps=grad_accum,
        learning_rate=float(cfg.get("learning_rate", 1e-4)),
        warmup_steps=warmup_steps,
        weight_decay=float(cfg.get("weight_decay", 0.01)),
        num_train_epochs=num_epochs,
        max_steps=args.max_steps,
        fp16=use_fp16,
        gradient_checkpointing=bool(cfg.get("gradient_checkpointing", True)),
        eval_strategy="steps",
        eval_steps=int(cfg.get("eval_steps", 100)),
        save_strategy="steps",
        save_steps=int(cfg.get("save_steps", 100)),
        logging_steps=int(cfg.get("logging_steps", 25)),
        save_total_limit=int(cfg.get("save_total_limit", 2)),
        predict_with_generate=True,
        generation_max_length=225,
        load_best_model_at_end=True,
        metric_for_best_model="wer",
        greater_is_better=False,
        remove_unused_columns=False,
        report_to=["none"],
        seed=seed,
    )

    trainer = Seq2SeqTrainer(
        model=model,
        args=training_args,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        data_collator=collator,
        compute_metrics=compute_metrics,
        processing_class=processor.feature_extractor,
    )

    resume_ckpt = resolve_resume_checkpoint(output_dir, args.resume_from_checkpoint)
    if resume_ckpt:
        print(f"[train_asr] Resuming training from checkpoint: {resume_ckpt}")

    t0 = time.time()
    train_result = trainer.train(resume_from_checkpoint=resume_ckpt)
    elapsed_sec = round(time.time() - t0, 2)
    eval_metrics = trainer.evaluate()

    best_adapter_dir = output_dir / "best_adapter"
    trainer.save_model(str(best_adapter_dir))
    processor.save_pretrained(str(output_dir / "tokenizer"))

    if use_lora and not args.skip_merge:
        merged_dir = output_dir / "best_merged"
        merged_dir.mkdir(parents=True, exist_ok=True)
        merged_model = model.merge_and_unload()
        merged_model.config.use_cache = True
        merged_model.save_pretrained(str(merged_dir), safe_serialization=True)
        processor.save_pretrained(str(merged_dir))
        print(f"[train_asr] Merged model saved to {merged_dir}")

    metadata = {
        "base_model": model_name,
        "use_lora": use_lora,
        "seed": seed,
        "train_samples": len(train_recs),
        "val_samples": len(val_recs),
        "languages": sorted(list({r.get("language", "unknown") for r in train_recs})),
        "training_time_sec": elapsed_sec,
        "train_metrics": train_result.metrics,
        "eval_metrics": eval_metrics,
        "log_history": trainer.state.log_history,
        "memory_snapshot": get_memory_snapshot(),
        "environment": {
            "python": platform.python_version(),
            "torch": torch.__version__,
            "cuda_available": torch.cuda.is_available(),
        },
        "config": cfg,
    }
    meta_path = output_dir / "training_metadata.json"
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"[train_asr] Finished in {elapsed_sec}s. Eval: {eval_metrics}")
    print(f"[train_asr] Metadata saved to {meta_path}")


if __name__ == "__main__":
    main()
