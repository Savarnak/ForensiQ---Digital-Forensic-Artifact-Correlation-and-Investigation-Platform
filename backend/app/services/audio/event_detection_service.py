"""
Forensic Audio Event Detection & Classification Service.

Loads fine-tuned Audio Spectrogram Transformer (AST) checkpoint from `AUDIO_EVENT_MODEL_PATH`,
or optionally pretrained `MIT/ast-finetuned-audioset-10-10-0.4593` when ML deps exist.
Sliding-window inference produces multi-label timestamped detections.

STRICT FORENSIC RULE:
  Every detection is labeled as an **acoustic pattern** (unconfirmed), NEVER a definitive claim
  about the real-world source of ambiguous sounds.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.core.config import settings
from app.core.logging import logger
from app.services.audio.audio_preprocessing import load_waveform_array

FORENSIC_DISPLAY_LABELS = {
    "glass_breaking_pattern": "Glass-breaking-like acoustic pattern (unconfirmed)",
    "alarm_or_siren_pattern": "Alarm/siren-like acoustic pattern (unconfirmed)",
    "gunshot_like_impulse": "Gunshot-like impulsive acoustic pattern (unconfirmed)",
    "explosion_like_impulse": "Explosion-like low-frequency impulse pattern (unconfirmed)",
    "vehicle_sound": "Vehicle-like engine/horn acoustic pattern (unconfirmed)",
    "human_shouting_or_screaming": "Elevated vocal/shouting acoustic pattern (unconfirmed)",
    "footsteps": "Footstep-like rhythmic acoustic pattern (unconfirmed)",
    "background_conversation": "Background speech/conversation pattern (unconfirmed)",
    "environmental_noise": "Ambient environmental noise pattern",
    "other_or_unclassified_sound": "Other / unclassified acoustic pattern",
}

AUDIOSET_KEYWORD_MAP = {
    "glass": "glass_breaking_pattern",
    "shatter": "glass_breaking_pattern",
    "alarm": "alarm_or_siren_pattern",
    "siren": "alarm_or_siren_pattern",
    "gunshot": "gunshot_like_impulse",
    "gunfire": "gunshot_like_impulse",
    "explosion": "explosion_like_impulse",
    "boom": "explosion_like_impulse",
    "vehicle": "vehicle_sound",
    "car": "vehicle_sound",
    "engine": "vehicle_sound",
    "motorcycle": "vehicle_sound",
    "shout": "human_shouting_or_screaming",
    "scream": "human_shouting_or_screaming",
    "yell": "human_shouting_or_screaming",
    "footstep": "footsteps",
    "walk": "footsteps",
    "speech": "background_conversation",
    "conversation": "background_conversation",
    "crowd": "background_conversation",
    "wind": "environmental_noise",
    "rain": "environmental_noise",
    "traffic": "environmental_noise",
    "noise": "environmental_noise",
}


class EventDetectionService:
    _model = None
    _feature_extractor = None
    _label_map: Optional[Dict[str, Any]] = None
    _loaded_source: Optional[str] = None
    _loaded_version: Optional[str] = None

    @classmethod
    def _has_local_checkpoint(cls) -> bool:
        p = Path(settings.AUDIO_EVENT_MODEL_PATH)
        if not p.exists() or not p.is_dir():
            return False
        return any(f.suffix.lower() in {".safetensors", ".bin", ".pt"} for f in p.iterdir() if f.is_file())

    @classmethod
    def _resolve_source(cls) -> tuple[Optional[str], str]:
        backend = (settings.AUDIO_EVENT_BACKEND or "auto").strip().lower()
        if backend == "disabled":
            return None, "disabled"
        has_local = cls._has_local_checkpoint()
        if backend == "local_checkpoint":
            return (settings.AUDIO_EVENT_MODEL_PATH, "fine-tuned-local") if has_local else (None, "missing_local_checkpoint")
        if backend == "huggingface":
            return settings.AUDIO_EVENT_BASE_MODEL, "pretrained-hf"
        if has_local:
            return settings.AUDIO_EVENT_MODEL_PATH, "fine-tuned-local"
        return settings.AUDIO_EVENT_BASE_MODEL, "pretrained-hf"

    @classmethod
    def _ensure_loaded(cls) -> tuple[bool, str]:
        source, version = cls._resolve_source()
        if not source:
            return False, version
        if cls._model is not None and cls._loaded_source == source:
            return True, cls._loaded_version or version

        import torch  # type: ignore
        from transformers import AutoFeatureExtractor, AutoModelForAudioClassification  # type: ignore

        device = "cuda" if torch.cuda.is_available() else "cpu"
        logger.info(f"[EventDetectionService] Loading '{source}' ({version}) on {device}")
        cls._feature_extractor = AutoFeatureExtractor.from_pretrained(source)
        cls._model = AutoModelForAudioClassification.from_pretrained(source).to(device)
        cls._model.eval()
        lm_path = Path(source) / "label_map.json"
        if lm_path.exists():
            cls._label_map = json.loads(lm_path.read_text(encoding="utf-8"))
        else:
            cls._label_map = None
        cls._loaded_source = source
        cls._loaded_version = version
        return True, version

    @staticmethod
    def _map_label(raw_label: str, is_forensic_checkpoint: bool) -> str:
        if is_forensic_checkpoint and raw_label in FORENSIC_DISPLAY_LABELS:
            return raw_label
        low = raw_label.lower()
        for kw, target in AUDIOSET_KEYWORD_MAP.items():
            if kw in low:
                return target
        return "other_or_unclassified_sound"

    @classmethod
    def classify(
        cls,
        file_path: str,
        threshold: Optional[float] = None,
        window_sec: float = 10.0,
        hop_sec: float = 5.0,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        source, version = cls._resolve_source()
        eff_threshold = float(threshold if threshold is not None else settings.AUDIO_EVENT_THRESHOLD)

        if not source:
            return {
                "status": "MODEL_UNAVAILABLE",
                "model_name": settings.AUDIO_EVENT_BASE_MODEL,
                "model_version": version,
                "events": [],
                "warnings": [f"Audio event classifier unavailable ({version})."],
                "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        try:
            import numpy as np  # type: ignore
            import torch  # type: ignore
            ok, active_version = cls._ensure_loaded()
            if not ok:
                raise RuntimeError(active_version)
        except ImportError:
            return {
                "status": "RUNTIME_NOT_INSTALLED",
                "model_name": source,
                "model_version": version,
                "events": [],
                "warnings": [
                    "Optional ML inference dependencies (`torch`, `transformers`, `librosa`, `soundfile`) "
                    "are not installed in this backend environment. No acoustic event predictions were generated."
                ],
                "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        except Exception as exc:
            return {
                "status": "MODEL_LOAD_FAILED",
                "model_name": source,
                "model_version": version,
                "events": [],
                "warnings": [f"Event classification model load failed: {exc}"],
                "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        try:
            wav, sr = load_waveform_array(file_path, target_sr=16000)
            device = next(cls._model.parameters()).device
            id2label = getattr(cls._model.config, "id2label", {})
            is_forensic = active_version == "fine-tuned-local" and cls._label_map is not None

            win_n = int(window_sec * sr)
            hop_n = int(hop_sec * sr)
            if len(wav) == 0:
                return {
                    "status": "COMPLETED",
                    "model_name": source,
                    "model_version": active_version,
                    "events": [],
                    "warnings": ["Audio file contains zero decodable samples."],
                    "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }

            starts = list(range(0, max(1, len(wav) - win_n + 1), hop_n))
            if not starts:
                starts = [0]

            events: List[Dict[str, Any]] = []
            for s_idx in starts:
                chunk = wav[s_idx:s_idx + win_n]
                actual_dur = len(chunk) / float(sr)
                if len(chunk) < win_n:
                    chunk = np.pad(chunk, (0, win_n - len(chunk)))

                inputs = cls._feature_extractor(chunk, sampling_rate=sr, return_tensors="pt").to(device)
                with torch.no_grad():
                    probs = torch.sigmoid(cls._model(**inputs).logits).cpu().numpy()[0]

                start_sec = round(s_idx / float(sr), 2)
                end_sec = round(start_sec + min(window_sec, actual_dur), 2)

                best_per_class: Dict[str, tuple[float, str]] = {}
                for cls_idx, prob in enumerate(probs):
                    score = float(prob)
                    if score < eff_threshold:
                        continue
                    raw_name = id2label.get(cls_idx, str(cls_idx))
                    mapped = cls._map_label(raw_name, is_forensic)
                    prev = best_per_class.get(mapped)
                    if prev is None or score > prev[0]:
                        best_per_class[mapped] = (score, raw_name)

                for mapped_lbl, (score, raw_name) in sorted(
                    best_per_class.items(), key=lambda kv: kv[1][0], reverse=True
                )[:5]:
                    events.append({
                        "label": mapped_lbl,
                        "raw_label": raw_name,
                        "display_label": FORENSIC_DISPLAY_LABELS.get(mapped_lbl, mapped_lbl),
                        "start_sec": start_sec,
                        "end_sec": end_sec,
                        "confidence": round(score, 4),
                        "pattern_status": "DETECTED_ACOUSTIC_PATTERN_UNCONFIRMED",
                        "note": "Detected acoustic pattern only; does not confirm the real-world source event.",
                    })

            warnings: List[str] = []
            if active_version == "pretrained-hf":
                warnings.append(
                    "Inference used pretrained AudioSet AST baseline (mapped to forensic categories; not fine-tuned locally)."
                )

            return {
                "status": "COMPLETED",
                "model_name": source,
                "model_version": active_version,
                "events": events,
                "warnings": warnings,
                "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        except Exception as exc:
            logger.error(f"[EventDetectionService] Classification failed: {exc}")
            return {
                "status": "FAILED",
                "model_name": source,
                "model_version": active_version,
                "events": [],
                "warnings": [f"Event classification error: {exc}"],
                "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
