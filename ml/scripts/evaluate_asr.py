"""
ForensiQ ASR Evaluation Script — Baseline vs Fine-Tuned Comparison.

Computes real Word Error Rate (WER), Character Error Rate (CER), per-language metrics,
inference latency (Real-Time Factor), model size on disk, and CPU/GPU memory usage.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, List

import numpy as np
import psutil


def dir_size_mb(path: Path) -> float:
    if not path.exists():
        return 0.0
    total = sum(p.stat().st_size for p in path.rglob("*") if p.is_file())
    return round(total / (1024 ** 2), 2)


def eval_whisper_model(model_id_or_path: str, records: List[dict], base_dir: Path, device: str) -> Dict:
    import jiwer
    import librosa
    import soundfile as sf
    import torch
    from transformers import WhisperForConditionalGeneration, WhisperProcessor

    proc = psutil.Process(os.getpid())
    if torch.cuda.is_available() and device == "cuda":
        torch.cuda.reset_peak_memory_stats()

    dtype = torch.float16 if device == "cuda" else torch.float32
    processor = WhisperProcessor.from_pretrained(model_id_or_path)
    model = WhisperForConditionalGeneration.from_pretrained(model_id_or_path, torch_dtype=dtype).to(device)
    model.eval()

    refs, hyps = [], []
    per_lang: Dict[str, Dict[str, List[str]]] = defaultdict(lambda: {"refs": [], "hyps": []})
    total_audio_sec = 0.0
    total_infer_sec = 0.0

    for rec in records:
        ap = Path(rec["audio_path"])
        if not ap.is_absolute():
            ap = base_dir / ap
        if not ap.exists():
            continue
        wav, sr = sf.read(str(ap), dtype="float32")
        if wav.ndim > 1:
            wav = wav.mean(axis=1)
        if sr != 16000:
            wav = librosa.resample(wav, orig_sr=sr, target_sr=16000)
        total_audio_sec += len(wav) / 16000.0

        t0 = time.perf_counter()
        inputs = processor.feature_extractor(wav, sampling_rate=16000, return_tensors="pt").input_features.to(device, dtype=dtype)
        with torch.no_grad():
            generated_ids = model.generate(inputs, task="transcribe", max_new_tokens=225)
        pred_text = processor.tokenizer.batch_decode(generated_ids, skip_special_tokens=True)[0].strip()
        total_infer_sec += time.perf_counter() - t0

        ref_text = rec["transcript"].strip()
        refs.append(ref_text)
        hyps.append(pred_text)
        lang = rec.get("language", "unknown")
        per_lang[lang]["refs"].append(ref_text)
        per_lang[lang]["hyps"].append(pred_text)

    if not refs:
        return {"error": "No readable test audio samples found.", "model": model_id_or_path}

    per_lang_metrics = {
        lang: {
            "samples": len(vals["refs"]),
            "wer": round(float(jiwer.wer(vals["refs"], vals["hyps"])), 4),
            "cer": round(float(jiwer.cer(vals["refs"], vals["hyps"])), 4),
        }
        for lang, vals in sorted(per_lang.items())
    }

    return {
        "model": model_id_or_path,
        "device": device,
        "samples_evaluated": len(refs),
        "wer": round(float(jiwer.wer(refs, hyps)), 4),
        "cer": round(float(jiwer.cer(refs, hyps)), 4),
        "per_language": per_lang_metrics,
        "total_audio_sec": round(total_audio_sec, 2),
        "total_inference_sec": round(total_infer_sec, 2),
        "rtf": round(total_infer_sec / max(total_audio_sec, 1e-6), 4),
        "avg_latency_ms_per_clip": round((total_infer_sec / len(refs)) * 1000.0, 2),
        "model_size_mb": dir_size_mb(Path(model_id_or_path)) if Path(model_id_or_path).exists() else None,
        "cpu_ram_rss_mb": round(proc.memory_info().rss / (1024 ** 2), 2),
        "gpu_peak_mem_mb": round(torch.cuda.max_memory_allocated(0) / (1024 ** 2), 2) if device == "cuda" else 0.0,
    }


def main() -> None:
    p = argparse.ArgumentParser(description="Evaluate baseline vs fine-tuned Whisper ASR models.")
    p.add_argument("--test-manifest", required=True)
    p.add_argument("--baseline-model", default="openai/whisper-small")
    p.add_argument("--finetuned-model", default=None)
    p.add_argument("--max-samples", type=int, default=0, help="0 = evaluate all samples.")
    p.add_argument("--output-json", required=True)
    args = p.parse_args()

    import torch

    manifest_path = Path(args.test_manifest)
    records = [json.loads(l) for l in manifest_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if args.max_samples > 0:
        records = records[: args.max_samples]

    device = "cuda" if torch.cuda.is_available() else "cpu"
    report = {
        "test_manifest": str(manifest_path),
        "samples_requested": len(records),
        "baseline": eval_whisper_model(args.baseline_model, records, manifest_path.parent, device),
        "finetuned": None,
        "delta": None,
    }

    if args.finetuned_model:
        ft = eval_whisper_model(args.finetuned_model, records, manifest_path.parent, device)
        report["finetuned"] = ft
        if "wer" in report["baseline"] and "wer" in ft:
            report["delta"] = {
                "wer_change": round(ft["wer"] - report["baseline"]["wer"], 4),
                "cer_change": round(ft["cer"] - report["baseline"]["cer"], 4),
            }

    out = Path(args.output_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
