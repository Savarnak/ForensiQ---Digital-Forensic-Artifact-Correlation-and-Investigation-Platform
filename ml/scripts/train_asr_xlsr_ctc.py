"""
ForensiQ Multilingual ASR Fine-Tuning Pipeline — XLS-R 300M (CTC).

Secondary architecture for Indian-language & low-resource CTC benchmarking against
Whisper-small LoRA. Builds a reproducible character vocabulary from the training manifest,
freezes the CNN feature encoder, and trains with fp16 + gradient checkpointing + accumulation.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Union

import numpy as np
import psutil


CHARS_TO_IGNORE = r'[\,\?\.\!\-\;\:\"\“\%\‘\”\\(\)\[\]\{\}]'


def clean_transcript(text: str) -> str:
    text = re.sub(CHARS_TO_IGNORE, "", text or "")
    return " ".join(text.lower().split())


def build_vocab(records: List[dict], vocab_path: Path) -> Dict[str, int]:
    chars = set()
    for r in records:
        chars.update(clean_transcript(r["transcript"]))
    chars.discard(" ")
    vocab = {c: i for i, c in enumerate(sorted(chars))}
    vocab["|"] = len(vocab)
    vocab["[UNK]"] = len(vocab)
    vocab["[PAD]"] = len(vocab)
    vocab_path.parent.mkdir(parents=True, exist_ok=True)
    with open(vocab_path, "w", encoding="utf-8") as f:
        json.dump(vocab, f, ensure_ascii=False, indent=2)
    return vocab


def load_manifest(path: Path, base_dir: Path) -> List[dict]:
    items = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            ap = Path(r["audio_path"])
            if not ap.is_absolute():
                ap = base_dir / ap
            if ap.exists():
                r["resolved_audio_path"] = str(ap)
                items.append(r)
    return items


@dataclass
class DataCollatorCTCWithPadding:
    processor: Any
    padding: Union[bool, str] = True

    def __call__(self, features: List[Dict[str, Any]]) -> Dict[str, Any]:
        input_features = [{"input_values": f["input_values"]} for f in features]
        label_features = [{"input_ids": f["labels"]} for f in features]
        batch = self.processor.pad(input_features, padding=self.padding, return_tensors="pt")
        labels_batch = self.processor.pad(labels=label_features, padding=self.padding, return_tensors="pt")
        labels = labels_batch["input_ids"].masked_fill(labels_batch.attention_mask.ne(1), -100)
        batch["labels"] = labels
        return batch


class XlsrDataset:
    def __init__(self, records: List[dict], processor: Any, sample_rate: int = 16000):
        self.records = records
        self.processor = processor
        self.sample_rate = sample_rate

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
        input_values = self.processor(wav, sampling_rate=self.sample_rate).input_values[0]
        labels = self.processor(text=clean_transcript(rec["transcript"])).input_ids
        return {"input_values": input_values, "labels": labels}


def main() -> None:
    parser = argparse.ArgumentParser(description="Fine-tune XLS-R 300M CTC for multilingual ASR.")
    parser.add_argument("--config", default="ml/configs/asr_xlsr_ctc.json")
    parser.add_argument("--manifest-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--max-steps", type=int, default=-1)
    parser.add_argument("--resume-from-checkpoint", default="auto")
    args = parser.parse_args()

    import jiwer
    import torch
    from transformers import (
        Trainer,
        TrainingArguments,
        Wav2Vec2CTCTokenizer,
        Wav2Vec2FeatureExtractor,
        Wav2Vec2ForCTC,
        Wav2Vec2Processor,
    )

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    seed = int(cfg.get("seed", 42))
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)

    manifest_dir = Path(args.manifest_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    train_recs = load_manifest(manifest_dir / "train.jsonl", manifest_dir)
    val_recs = load_manifest(manifest_dir / "val.jsonl", manifest_dir)
    if not train_recs or not val_recs:
        raise RuntimeError("Empty train/val manifests.")

    vocab_path = output_dir / "tokenizer" / "vocab.json"
    build_vocab(train_recs, vocab_path)

    tokenizer = Wav2Vec2CTCTokenizer(
        str(vocab_path), unk_token="[UNK]", pad_token="[PAD]", word_delimiter_token="|"
    )
    feat_extractor = Wav2Vec2FeatureExtractor(
        feature_size=1,
        sampling_rate=int(cfg.get("sample_rate", 16000)),
        padding_value=0.0,
        do_normalize=True,
        return_attention_mask=True,
    )
    processor = Wav2Vec2Processor(feature_extractor=feat_extractor, tokenizer=tokenizer)

    model = Wav2Vec2ForCTC.from_pretrained(
        cfg["model_name"],
        attention_dropout=cfg.get("attention_dropout", 0.1),
        hidden_dropout=cfg.get("hidden_dropout", 0.1),
        feat_proj_dropout=cfg.get("feat_proj_dropout", 0.0),
        mask_time_prob=cfg.get("mask_time_prob", 0.05),
        ctc_loss_reduction="mean",
        pad_token_id=processor.tokenizer.pad_token_id,
        vocab_size=len(processor.tokenizer),
    )
    if cfg.get("freeze_feature_encoder", True):
        model.freeze_feature_encoder()
    if cfg.get("gradient_checkpointing", True):
        model.gradient_checkpointing_enable()

    def compute_metrics(pred):
        pred_ids = np.argmax(pred.predictions, axis=-1)
        label_ids = np.where(pred.label_ids != -100, pred.label_ids, processor.tokenizer.pad_token_id)
        pred_str = processor.batch_decode(pred_ids)
        label_str = processor.batch_decode(label_ids, group_tokens=False)
        return {
            "wer": round(float(jiwer.wer(label_str, pred_str)), 4),
            "cer": round(float(jiwer.cer(label_str, pred_str)), 4),
        }

    use_fp16 = bool(cfg.get("fp16", True)) and torch.cuda.is_available()
    per_dev_bs = int(cfg.get("per_device_train_batch_size", 4))
    grad_accum = int(cfg.get("gradient_accumulation_steps", 4))
    num_epochs = int(cfg.get("num_train_epochs", 5))
    steps_per_epoch = max(1, (len(train_recs) + (per_dev_bs * grad_accum) - 1) // (per_dev_bs * grad_accum))
    total_steps = args.max_steps if args.max_steps > 0 else steps_per_epoch * num_epochs
    warmup_steps = max(1, int(round(total_steps * float(cfg.get("warmup_ratio", 0.1)))))

    targs = TrainingArguments(
        output_dir=str(output_dir),
        per_device_train_batch_size=per_dev_bs,
        per_device_eval_batch_size=int(cfg.get("per_device_eval_batch_size", 4)),
        gradient_accumulation_steps=grad_accum,
        learning_rate=float(cfg.get("learning_rate", 3e-4)),
        warmup_steps=warmup_steps,
        weight_decay=float(cfg.get("weight_decay", 0.005)),
        num_train_epochs=num_epochs,
        max_steps=args.max_steps,
        fp16=use_fp16,
        eval_strategy="steps",
        eval_steps=int(cfg.get("eval_steps", 100)),
        save_strategy="steps",
        save_steps=int(cfg.get("save_steps", 100)),
        logging_steps=int(cfg.get("logging_steps", 25)),
        save_total_limit=int(cfg.get("save_total_limit", 2)),
        load_best_model_at_end=True,
        metric_for_best_model="wer",
        greater_is_better=False,
        remove_unused_columns=False,
        report_to=["none"],
        seed=seed,
    )

    trainer = Trainer(
        model=model,
        args=targs,
        train_dataset=XlsrDataset(train_recs, processor),
        eval_dataset=XlsrDataset(val_recs, processor),
        data_collator=DataCollatorCTCWithPadding(processor=processor),
        compute_metrics=compute_metrics,
    )

    t0 = time.time()
    resume = None
    if args.resume_from_checkpoint and args.resume_from_checkpoint.lower() == "auto":
        ckpts = sorted(output_dir.glob("checkpoint-*"))
        resume = str(ckpts[-1]) if ckpts else None
    elif args.resume_from_checkpoint and args.resume_from_checkpoint.lower() != "none":
        resume = args.resume_from_checkpoint

    train_res = trainer.train(resume_from_checkpoint=resume)
    eval_res = trainer.evaluate()
    elapsed = round(time.time() - t0, 2)

    best_dir = output_dir / "best"
    trainer.save_model(str(best_dir))
    processor.save_pretrained(str(best_dir))

    meta = {
        "base_model": cfg["model_name"],
        "architecture": "Wav2Vec2ForCTC",
        "training_time_sec": elapsed,
        "train_samples": len(train_recs),
        "val_samples": len(val_recs),
        "train_metrics": train_res.metrics,
        "eval_metrics": eval_res,
        "cpu_ram_rss_mb": round(psutil.Process(os.getpid()).memory_info().rss / (1024 ** 2), 2),
        "config": cfg,
    }
    with open(output_dir / "training_metadata.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    print(f"[train_xlsr_ctc] Done in {elapsed}s. Eval: {eval_res}")


if __name__ == "__main__":
    main()
