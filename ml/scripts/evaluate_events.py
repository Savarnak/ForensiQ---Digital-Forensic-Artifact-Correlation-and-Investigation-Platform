"""
ForensiQ Forensic Audio Event Classification Evaluation Script.

Computes multi-label Precision, Recall, F1 (macro/micro/weighted/per-class),
single-label argmax confusion matrix + PNG visualization, latency, model size, and memory.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

import numpy as np
import psutil


def dir_size_mb(path: Path) -> float:
    return round(sum(p.stat().st_size for p in path.rglob("*") if p.is_file()) / (1024 ** 2), 2)


def main() -> None:
    p = argparse.ArgumentParser(description="Evaluate AST audio event classifier.")
    p.add_argument("--test-manifest", required=True)
    p.add_argument("--model-dir", required=True)
    p.add_argument("--threshold", type=float, default=None)
    p.add_argument("--output-dir", required=True)
    args = p.parse_args()

    import librosa
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import soundfile as sf
    import torch
    from sklearn.metrics import classification_report, confusion_matrix, f1_score, precision_score, recall_score
    from transformers import AutoFeatureExtractor, AutoModelForAudioClassification

    model_dir = Path(args.model_dir)
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    label_map = json.loads((model_dir / "label_map.json").read_text(encoding="utf-8"))
    classes = label_map["classes"]
    class_to_idx = {c: i for i, c in enumerate(classes)}
    threshold = args.threshold if args.threshold is not None else float(label_map.get("threshold", 0.35))

    records = [json.loads(l) for l in Path(args.test_manifest).read_text(encoding="utf-8").splitlines() if l.strip()]
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    fe = AutoFeatureExtractor.from_pretrained(str(model_dir))
    model = AutoModelForAudioClassification.from_pretrained(str(model_dir)).to(device)
    model.eval()

    max_len = 16000 * 10
    y_true, y_prob = [], []
    infer_times = []

    for rec in records:
        ap = Path(rec["audio_path"])
        if not ap.exists():
            continue
        wav, sr = sf.read(str(ap), dtype="float32")
        if wav.ndim > 1:
            wav = wav.mean(axis=1)
        if sr != 16000:
            wav = librosa.resample(wav, orig_sr=sr, target_sr=16000)
        if len(wav) > max_len:
            wav = wav[:max_len]
        elif len(wav) < max_len:
            wav = np.pad(wav, (0, max_len - len(wav)))

        t0 = time.perf_counter()
        inputs = fe(wav, sampling_rate=16000, return_tensors="pt").to(device)
        with torch.no_grad():
            probs = torch.sigmoid(model(**inputs).logits).cpu().numpy()[0]
        infer_times.append((time.perf_counter() - t0) * 1000.0)

        target = np.zeros(len(classes), dtype=int)
        for lbl in rec.get("labels", []):
            if lbl in class_to_idx:
                target[class_to_idx[lbl]] = 1
        y_true.append(target)
        y_prob.append(probs)

    if not y_true:
        raise RuntimeError("No readable audio samples found in test manifest.")

    Y_true = np.asarray(y_true)
    Y_prob = np.asarray(y_prob)
    Y_pred = (Y_prob >= threshold).astype(int)

    # Single-label argmax confusion matrix for interpretability
    cm_true = np.argmax(Y_true, axis=1)
    cm_pred = np.argmax(Y_prob, axis=1)
    cm = confusion_matrix(cm_true, cm_pred, labels=list(range(len(classes))))

    fig, ax = plt.subplots(figsize=(10, 8))
    im = ax.imshow(cm, cmap="Blues")
    ax.set_xticks(range(len(classes)))
    ax.set_yticks(range(len(classes)))
    ax.set_xticklabels(classes, rotation=45, ha="right", fontsize=8)
    ax.set_yticklabels(classes, fontsize=8)
    ax.set_xlabel("Predicted Acoustic Pattern")
    ax.set_ylabel("Ground-Truth Label")
    ax.set_title("ForensiQ Audio Event Classification Confusion Matrix")
    fig.colorbar(im, ax=ax)
    for i in range(len(classes)):
        for j in range(len(classes)):
            ax.text(j, i, str(cm[i, j]), ha="center", va="center", fontsize=7)
    fig.tight_layout()
    cm_png = out_dir / "confusion_matrix.png"
    fig.savefig(cm_png, dpi=150)
    plt.close(fig)

    report = {
        "model_dir": str(model_dir),
        "test_manifest": args.test_manifest,
        "samples_evaluated": len(y_true),
        "threshold": threshold,
        "macro_precision": round(float(precision_score(Y_true, Y_pred, average="macro", zero_division=0)), 4),
        "macro_recall": round(float(recall_score(Y_true, Y_pred, average="macro", zero_division=0)), 4),
        "macro_f1": round(float(f1_score(Y_true, Y_pred, average="macro", zero_division=0)), 4),
        "micro_f1": round(float(f1_score(Y_true, Y_pred, average="micro", zero_division=0)), 4),
        "per_class": classification_report(Y_true, Y_pred, target_names=classes, output_dict=True, zero_division=0),
        "confusion_matrix": cm.tolist(),
        "confusion_matrix_plot": str(cm_png),
        "avg_latency_ms": round(float(np.mean(infer_times)), 2),
        "model_size_mb": dir_size_mb(model_dir),
        "cpu_ram_rss_mb": round(psutil.Process(os.getpid()).memory_info().rss / (1024 ** 2), 2),
        "gpu_peak_mem_mb": round(torch.cuda.max_memory_allocated(0) / (1024 ** 2), 2) if torch.cuda.is_available() else 0.0,
    }
    report_path = out_dir / "eval_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[evaluate_events] Report written to {report_path} (macro_f1={report['macro_f1']})")


if __name__ == "__main__":
    main()
