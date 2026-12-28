"""
Multilingual Automatic Speech Recognition (ASR) Inference Service.

Loads fine-tuned Whisper-small (merged or LoRA adapter) checkpoints from `AUDIO_ASR_MODEL_PATH`
or optionally falls back to pretrained `openai/whisper-small` when ML dependencies are available.
Never fabricates transcripts when ML runtimes or checkpoints are unavailable.
"""
from __future__ import annotations

import math
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.core.config import settings
from app.core.logging import logger
from app.services.audio.audio_preprocessing import load_waveform_array


class ASRService:
    """Lazy-loading singleton service for multilingual ASR inference."""

    _model = None
    _processor = None
    _loaded_source: Optional[str] = None
    _loaded_version: Optional[str] = None

    @classmethod
    def _has_local_checkpoint(cls) -> bool:
        p = Path(settings.AUDIO_ASR_MODEL_PATH)
        if not p.exists() or not p.is_dir():
            return False
        return any(f.suffix.lower() in {".safetensors", ".bin", ".pt"} for f in p.iterdir() if f.is_file())

    @classmethod
    def _resolve_model_source(cls) -> tuple[Optional[str], str]:
        backend = (settings.AUDIO_ASR_BACKEND or "auto").strip().lower()
        if backend == "disabled":
            return None, "disabled"
        has_local = cls._has_local_checkpoint()
        if backend == "local_checkpoint":
            return (settings.AUDIO_ASR_MODEL_PATH, "fine-tuned-local") if has_local else (None, "missing_local_checkpoint")
        if backend == "huggingface":
            return settings.AUDIO_ASR_BASE_MODEL, "pretrained-hf"
        # auto
        if has_local:
            return settings.AUDIO_ASR_MODEL_PATH, "fine-tuned-local"
        return settings.AUDIO_ASR_BASE_MODEL, "pretrained-hf"

    @classmethod
    def _ensure_loaded(cls) -> tuple[bool, str]:
        source, version = cls._resolve_model_source()
        if not source:
            return False, version

        if cls._model is not None and cls._loaded_source == source:
            return True, cls._loaded_version or version

        import torch  # type: ignore
        from transformers import WhisperForConditionalGeneration, WhisperProcessor  # type: ignore

        device = "cuda" if torch.cuda.is_available() else "cpu"
        dtype = torch.float16 if device == "cuda" else torch.float32
        tokenizer_src = settings.AUDIO_ASR_TOKENIZER_PATH if (
            version == "fine-tuned-local" and Path(settings.AUDIO_ASR_TOKENIZER_PATH, "tokenizer_config.json").exists()
        ) else source

        logger.info(f"[ASRService] Loading ASR model '{source}' ({version}) on {device}")
        cls._processor = WhisperProcessor.from_pretrained(tokenizer_src)
        cls._model = WhisperForConditionalGeneration.from_pretrained(source, torch_dtype=dtype).to(device)
        cls._model.eval()
        cls._loaded_source = source
        cls._loaded_version = version
        return True, version

    @classmethod
    def transcribe(
        cls,
        file_path: str,
        language_hint: Optional[str] = None,
        chunk_length_sec: float = 25.0,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        source, version = cls._resolve_model_source()

        if not source:
            return {
                "status": "MODEL_UNAVAILABLE",
                "model_name": settings.AUDIO_ASR_BASE_MODEL,
                "model_version": version,
                "detected_language": None,
                "language_probability": None,
                "full_transcript": "",
                "segments": [],
                "warnings": [
                    f"ASR model unavailable ({version}). Train a checkpoint via "
                    "ml/scripts/train_asr_whisper_lora.py or install backend/requirements-audio.txt."
                ],
                "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        try:
            import torch  # type: ignore
            ok, active_version = cls._ensure_loaded()
            if not ok:
                raise RuntimeError(f"ASR backend not ready: {active_version}")
        except ImportError:
            return {
                "status": "RUNTIME_NOT_INSTALLED",
                "model_name": source,
                "model_version": version,
                "detected_language": None,
                "language_probability": None,
                "full_transcript": "",
                "segments": [],
                "warnings": [
                    "Optional ML inference dependencies (`torch`, `transformers`, `librosa`, `soundfile`) "
                    "are not installed in this backend environment. No transcript was generated."
                ],
                "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        except Exception as exc:
            logger.warning(f"[ASRService] Model load failed: {exc}")
            return {
                "status": "MODEL_LOAD_FAILED",
                "model_name": source,
                "model_version": version,
                "detected_language": None,
                "language_probability": None,
                "full_transcript": "",
                "segments": [],
                "warnings": [f"ASR model load failed: {exc}"],
                "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        try:
            wav, sr = load_waveform_array(file_path, target_sr=16000)
            device = next(cls._model.parameters()).device
            dtype = next(cls._model.parameters()).dtype

            chunk_samples = int(chunk_length_sec * sr)
            total_samples = len(wav)
            if total_samples == 0:
                return {
                    "status": "COMPLETED",
                    "model_name": source,
                    "model_version": active_version,
                    "detected_language": language_hint,
                    "language_probability": None,
                    "full_transcript": "",
                    "segments": [],
                    "warnings": ["Audio file contains zero decodable samples."],
                    "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }

            segments: List[Dict[str, Any]] = []
            full_texts: List[str] = []
            detected_lang: Optional[str] = language_hint
            lang_prob: Optional[float] = None

            for start_idx in range(0, total_samples, chunk_samples):
                end_idx = min(total_samples, start_idx + chunk_samples)
                chunk = wav[start_idx:end_idx]
                if len(chunk) < int(0.25 * sr):
                    continue
                start_sec = round(start_idx / float(sr), 2)
                end_sec = round(end_idx / float(sr), 2)

                inputs = cls._processor.feature_extractor(
                    chunk, sampling_rate=sr, return_tensors="pt"
                ).input_features.to(device, dtype=dtype)

                gen_kwargs: Dict[str, Any] = {
                    "task": "transcribe",
                    "max_new_tokens": 225,
                    "return_dict_in_generate": True,
                    "output_scores": True,
                }
                if language_hint:
                    gen_kwargs["language"] = language_hint

                with torch.no_grad():
                    outputs = cls._model.generate(inputs, **gen_kwargs)

                text = cls._processor.tokenizer.batch_decode(
                    outputs.sequences, skip_special_tokens=True
                )[0].strip()

                # Estimate token confidence from average selected-token log probability
                conf: Optional[float] = None
                if getattr(outputs, "scores", None):
                    logprobs = []
                    for step_idx, score_tensor in enumerate(outputs.scores):
                        probs = torch.softmax(score_tensor[0].float(), dim=-1)
                        tok_pos = outputs.sequences.shape[1] - len(outputs.scores) + step_idx
                        tok_id = outputs.sequences[0, tok_pos]
                        p_val = float(probs[tok_id].item())
                        logprobs.append(math.log(max(p_val, 1e-8)))
                    if logprobs:
                        conf = round(math.exp(sum(logprobs) / len(logprobs)), 3)

                # Extract auto-detected language token from Whisper sequence when unhinted
                if detected_lang is None:
                    decoded_raw = cls._processor.tokenizer.batch_decode(
                        outputs.sequences[:, :4], skip_special_tokens=False
                    )[0]
                    if "<|" in decoded_raw:
                        for part in decoded_raw.split("<|"):
                            if "|>" in part:
                                tok = part.split("|>")[0]
                                if len(tok) in (2, 3) and tok.isalpha():
                                    detected_lang = tok
                                    break

                if text:
                    segments.append({
                        "start_sec": start_sec,
                        "end_sec": end_sec,
                        "text": text,
                        "language": detected_lang,
                        "confidence": conf,
                    })
                    full_texts.append(text)

            warnings: List[str] = []
            if active_version == "pretrained-hf":
                warnings.append(
                    "Inference used pretrained base model (not a locally fine-tuned checkpoint)."
                )

            return {
                "status": "COMPLETED",
                "model_name": source,
                "model_version": active_version,
                "detected_language": detected_lang or "unknown",
                "language_probability": lang_prob,
                "full_transcript": " ".join(full_texts),
                "segments": segments,
                "warnings": warnings,
                "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        except Exception as exc:
            logger.error(f"[ASRService] Transcription failed: {exc}")
            return {
                "status": "FAILED",
                "model_name": source,
                "model_version": active_version,
                "detected_language": None,
                "language_probability": None,
                "full_transcript": "",
                "segments": [],
                "warnings": [f"ASR inference error: {exc}"],
                "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
