"""
Speaker Diarization Service (Anonymous Acoustic Source Clustering ONLY).

Priority order in `auto` mode:
  1. `pyannote/speaker-diarization-3.1` (if `pyannote.audio` + `HF_TOKEN` configured) — supports overlaps.
  2. `speechbrain/spkrec-ecapa-voxceleb` + energy VAD + cosine clustering (ungated fallback).
  3. Honest `RUNTIME_NOT_INSTALLED` status if neither ML runtime is present.

STRICT FORENSIC RULE:
  Labels are strictly anonymous (`Speaker 1`, `Speaker 2`, ...).
  Cross-recording speaker similarity is strictly an unverified acoustic cosine score.
"""
from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional

from app.core.config import settings
from app.core.logging import logger
from app.services.audio.audio_preprocessing import load_waveform_array


def cosine_similarity(vec_a: List[float], vec_b: List[float]) -> Optional[float]:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return None
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    na = math.sqrt(sum(a * a for a in vec_a))
    nb = math.sqrt(sum(b * b for b in vec_b))
    if na < 1e-12 or nb < 1e-12:
        return None
    return round(dot / (na * nb), 4)


def _mark_overlapping_segments(segments: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    sorted_segs = sorted(segments, key=lambda s: (s["start_sec"], s["end_sec"]))
    for i, s in enumerate(sorted_segs):
        overlap = False
        for j, o in enumerate(sorted_segs):
            if i == j or o["speaker"] == s["speaker"]:
                continue
            if o["start_sec"] < s["end_sec"] and o["end_sec"] > s["start_sec"]:
                overlap = True
                break
        s["overlap"] = overlap
    return sorted_segs


class DiarizationService:
    _pyannote_pipeline = None
    _ecapa_model = None

    @classmethod
    def _run_pyannote(cls, file_path: str) -> Dict[str, Any]:
        from pyannote.audio import Pipeline  # type: ignore
        import torch  # type: ignore

        if cls._pyannote_pipeline is None:
            cls._pyannote_pipeline = Pipeline.from_pretrained(
                settings.AUDIO_DIARIZATION_MODEL_ID,
                use_auth_token=settings.HF_TOKEN,
            )
            if torch.cuda.is_available():
                cls._pyannote_pipeline.to(torch.device("cuda"))

        diar = cls._pyannote_pipeline(file_path)
        anon_map: Dict[str, str] = {}
        segments: List[Dict[str, Any]] = []
        for turn, _, raw_spk in diar.itertracks(yield_label=True):
            if raw_spk not in anon_map:
                anon_map[raw_spk] = f"Speaker {len(anon_map) + 1}"
            segments.append({
                "speaker": anon_map[raw_spk],
                "start_sec": round(float(turn.start), 3),
                "end_sec": round(float(turn.end), 3),
                "overlap": False,
                "confidence": None,
            })

        segments = _mark_overlapping_segments(segments)
        return {
            "status": "COMPLETED",
            "model_name": settings.AUDIO_DIARIZATION_MODEL_ID,
            "model_version": "pyannote-3.1",
            "speaker_count": len(anon_map),
            "segments": segments,
            "embeddings": {},
            "warnings": [],
        }

    @classmethod
    def _run_speechbrain_vad(cls, file_path: str) -> Dict[str, Any]:
        import numpy as np  # type: ignore
        import torch  # type: ignore
        from sklearn.cluster import AgglomerativeClustering  # type: ignore
        from speechbrain.inference.speaker import EncoderClassifier  # type: ignore

        if cls._ecapa_model is None:
            cls._ecapa_model = EncoderClassifier.from_hparams(
                source="speechbrain/spkrec-ecapa-voxceleb",
                savedir="models/diarization/checkpoints/ecapa_voxceleb",
            )

        wav, sr = load_waveform_array(file_path, target_sr=16000)
        win_sec, hop_sec = 1.5, 0.75
        win_n, hop_n = int(win_sec * sr), int(hop_sec * sr)
        raw_chunks = []
        embeddings = []

        for s_idx in range(0, max(1, len(wav) - win_n + 1), hop_n):
            chunk = wav[s_idx:s_idx + win_n]
            if len(chunk) < int(0.4 * sr):
                continue
            rms = float(np.sqrt(np.mean(chunk ** 2)))
            if rms < 0.018:  # energy VAD threshold
                continue
            tensor = torch.tensor(chunk).unsqueeze(0)
            with torch.no_grad():
                emb = cls._ecapa_model.encode_batch(tensor).squeeze().cpu().numpy()
            raw_chunks.append((round(s_idx / sr, 3), round((s_idx + len(chunk)) / sr, 3)))
            embeddings.append(emb)

        if not raw_chunks:
            return {
                "status": "COMPLETED",
                "model_name": "speechbrain/spkrec-ecapa-voxceleb",
                "model_version": "ecapa-vad-agglom",
                "speaker_count": 0,
                "segments": [],
                "embeddings": {},
                "warnings": ["No active speech segments exceeded VAD energy threshold."],
            }

        emb_mat = np.vstack(embeddings)
        if len(emb_mat) == 1:
            labels = np.array([0])
        else:
            clustering = AgglomerativeClustering(
                n_clusters=None,
                metric="cosine",
                linkage="average",
                distance_threshold=0.55,
            )
            labels = clustering.fit_predict(emb_mat)

        # Normalize anonymous speaker IDs in order of first appearance
        label_map: Dict[int, str] = {}
        merged: List[Dict[str, Any]] = []
        speaker_embs: Dict[str, List[np.ndarray]] = {}

        for (start, end), raw_lbl, emb in zip(raw_chunks, labels, embeddings):
            lbl_int = int(raw_lbl)
            if lbl_int not in label_map:
                label_map[lbl_int] = f"Speaker {len(label_map) + 1}"
            spk = label_map[lbl_int]
            speaker_embs.setdefault(spk, []).append(emb)
            if merged and merged[-1]["speaker"] == spk and start <= merged[-1]["end_sec"] + 0.3:
                merged[-1]["end_sec"] = max(merged[-1]["end_sec"], end)
            else:
                merged.append({
                    "speaker": spk,
                    "start_sec": start,
                    "end_sec": end,
                    "overlap": False,
                    "confidence": None,
                })

        avg_embs = {
            spk: [round(float(x), 6) for x in np.mean(vecs, axis=0)]
            for spk, vecs in speaker_embs.items()
        }
        return {
            "status": "COMPLETED",
            "model_name": "speechbrain/spkrec-ecapa-voxceleb",
            "model_version": "ecapa-vad-agglom",
            "speaker_count": len(label_map),
            "segments": merged,
            "embeddings": avg_embs,
            "warnings": [
                "Anonymous speaker clustering via ECAPA-TDNN + energy VAD (limited overlapping speech separation)."
            ],
        }

    @classmethod
    def diarize(cls, file_path: str) -> Dict[str, Any]:
        t0 = time.perf_counter()
        backend = (settings.AUDIO_DIARIZATION_BACKEND or "auto").strip().lower()

        if backend == "disabled":
            return {
                "status": "DISABLED",
                "model_name": None,
                "model_version": None,
                "speaker_count": None,
                "segments": [],
                "embeddings": {},
                "warnings": ["Speaker diarization disabled via AUDIO_DIARIZATION_BACKEND=disabled."],
                "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        errors: List[str] = []
        if backend in ("auto", "pyannote"):
            if settings.HF_TOKEN:
                try:
                    res = cls._run_pyannote(file_path)
                    res["execution_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                    return res
                except Exception as exc:
                    errors.append(f"pyannote unavailable: {exc}")
                    if backend == "pyannote":
                        return {
                            "status": "MODEL_UNAVAILABLE",
                            "model_name": settings.AUDIO_DIARIZATION_MODEL_ID,
                            "model_version": "pyannote-3.1",
                            "speaker_count": None,
                            "segments": [],
                            "embeddings": {},
                            "warnings": errors,
                            "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                        }
            elif backend == "pyannote":
                errors.append("HF_TOKEN not configured for gated pyannote/speaker-diarization-3.1 model.")

        if backend in ("auto", "speechbrain_vad"):
            try:
                res = cls._run_speechbrain_vad(file_path)
                res["execution_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                return res
            except ImportError:
                errors.append(
                    "Optional diarization dependencies (`pyannote.audio` or `speechbrain` + `torch` + `scikit-learn`) "
                    "are not installed. No speaker segments generated."
                )
            except Exception as exc:
                errors.append(f"speechbrain diarization error: {exc}")

        return {
            "status": "RUNTIME_NOT_INSTALLED",
            "model_name": settings.AUDIO_DIARIZATION_MODEL_ID,
            "model_version": "unavailable",
            "speaker_count": None,
            "segments": [],
            "embeddings": {},
            "warnings": errors or ["No diarization backend available."],
            "execution_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    @classmethod
    def align_transcript_with_speakers(
        cls,
        transcript_segments: List[Dict[str, Any]],
        speaker_segments: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Assigns each ASR segment to the anonymous speaker with maximum temporal overlap."""
        if not speaker_segments:
            return transcript_segments
        aligned: List[Dict[str, Any]] = []
        for seg in transcript_segments:
            s0, s1 = float(seg["start_sec"]), float(seg["end_sec"])
            best_spk: Optional[str] = None
            best_ov = 0.0
            for spk in speaker_segments:
                ov = max(0.0, min(s1, float(spk["end_sec"])) - max(s0, float(spk["start_sec"])))
                if ov > best_ov:
                    best_ov = ov
                    best_spk = spk["speaker"]
            new_seg = dict(seg)
            new_seg["speaker"] = best_spk or "Unassigned"
            aligned.append(new_seg)
        return aligned
