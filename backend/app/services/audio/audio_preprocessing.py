"""
Forensic Audio Validation, Integrity Checking, and Preprocessing Utilities.

Supports:
  - Extension & magic-byte validation (blocks executables / deceptive files)
  - Size & duration limits
  - Zero-dependency WAV parsing (Python stdlib `wave` + `struct` / `array`)
  - Optional `soundfile` / `librosa` decoding for MP3, FLAC, OGG, M4A, AAC, OPUS
  - Mono downmix, linear/librosa resampling to 16 kHz, peak normalization, signal metrics
"""
from __future__ import annotations

import array
import math
import os
import wave
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException, status

from app.core.config import settings

SUPPORTED_AUDIO_EXTENSIONS = {".wav", ".mp3", ".flac", ".ogg", ".opus", ".m4a", ".aac"}

AUDIO_MIME_TYPES = {
    ".wav": "audio/wav",
    ".mp3": "audio/mpeg",
    ".flac": "audio/flac",
    ".ogg": "audio/ogg",
    ".opus": "audio/opus",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
}

AUDIO_MAGIC_CHECKS = {
    ".wav": lambda b: len(b) >= 12 and b[:4] == b"RIFF" and b[8:12] == b"WAVE",
    ".flac": lambda b: len(b) >= 4 and b[:4] == b"fLaC",
    ".ogg": lambda b: len(b) >= 4 and b[:4] == b"OggS",
    ".opus": lambda b: len(b) >= 4 and b[:4] == b"OggS",
    ".mp3": lambda b: len(b) >= 3 and (
        b[:3] == b"ID3"
        or (b[0] == 0xFF and (b[1] & 0xE0) == 0xE0)
    ),
    ".m4a": lambda b: len(b) >= 12 and b[4:8] == b"ftyp",
    ".aac": lambda b: len(b) >= 2 and b[0] == 0xFF and (b[1] & 0xF0) == 0xF0,
}


def validate_audio_bytes(filename: str, content: bytes) -> Dict[str, Any]:
    """Validates uploaded audio extension, size, non-emptiness, and container magic bytes."""
    ext = Path(filename or "").suffix.lower()
    if ext not in SUPPORTED_AUDIO_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Unsupported audio format '{ext or 'unknown'}'. "
                f"Supported: {sorted(SUPPORTED_AUDIO_EXTENSIONS)}"
            ),
        )

    if not content:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Empty audio file uploaded.",
        )

    max_bytes = int(settings.AUDIO_MAX_FILE_SIZE_BYTES)
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Audio file exceeds max allowed size ({max_bytes // (1024 * 1024)} MB).",
        )

    # Block disguised executables even if extension is audio
    for sig, label in ((b"MZ", "PE/DOS"), (b"\x7fELF", "ELF"), (b"<?php", "PHP"), (b"#!", "Shell")):
        if content.startswith(sig):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Security violation: Disallowed {label} header detected in audio upload.",
            )

    checker = AUDIO_MAGIC_CHECKS.get(ext)
    if checker and not checker(content[:16]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Content signature does not match declared audio extension '{ext}'.",
        )

    return {
        "extension": ext,
        "format": ext.lstrip("."),
        "mime_type": AUDIO_MIME_TYPES.get(ext, "application/octet-stream"),
        "size_bytes": len(content),
    }


def _decode_wav_stdlib(path: str) -> Tuple[List[float], int, int]:
    """Pure-stdlib PCM WAV decoder (8/16/32-bit PCM) returning mono float samples in [-1, 1]."""
    with wave.open(path, "rb") as wf:
        channels = wf.getnchannels()
        sampwidth = wf.getsampwidth()
        sample_rate = wf.getframerate()
        n_frames = wf.getnframes()
        raw = wf.readframes(n_frames)

    if sampwidth == 1:
        vals = [(b - 128) / 128.0 for b in raw]
    elif sampwidth == 2:
        arr = array.array("h")
        arr.frombytes(raw)
        vals = [v / 32768.0 for v in arr]
    elif sampwidth == 4:
        arr = array.array("i")
        arr.frombytes(raw)
        vals = [v / 2147483648.0 for v in arr]
    else:
        raise ValueError(f"Unsupported PCM sample width: {sampwidth} bytes.")

    if channels > 1:
        mono = []
        for i in range(0, len(vals) - channels + 1, channels):
            mono.append(sum(vals[i:i + channels]) / channels)
        vals = mono

    return vals, sample_rate, channels


def inspect_audio_file(file_path: str) -> Dict[str, Any]:
    """
    Extracts container metadata and forensic signal metrics without modifying the original file.
    Works with zero ML dependencies for WAV files; uses soundfile/librosa when installed.
    """
    ext = Path(file_path).suffix.lower()
    meta: Dict[str, Any] = {
        "audio_format": ext.lstrip(".") or "unknown",
        "sample_rate": None,
        "channels": None,
        "duration_sec": None,
        "signal_metrics": {},
        "decoder": "none",
    }

    samples: Optional[List[float]] = None
    sr: Optional[int] = None
    channels: Optional[int] = None

    if ext == ".wav":
        try:
            with wave.open(file_path, "rb") as wf:
                channels = wf.getnchannels()
                sr = wf.getframerate()
                n_frames = wf.getnframes()
                duration = n_frames / float(sr) if sr else 0.0
                meta.update({
                    "sample_rate": sr,
                    "channels": channels,
                    "duration_sec": round(duration, 3),
                    "sampwidth_bytes": wf.getsampwidth(),
                    "decoder": "stdlib_wave",
                })
            # Decode signal metrics for manageable files (< 15 minutes)
            if duration <= 900.0:
                samples, sr, channels = _decode_wav_stdlib(file_path)
        except Exception as exc:
            meta["signal_metrics"] = {"decode_error": str(exc)}

    if samples is None:
        try:
            import soundfile as sf  # type: ignore

            info = sf.info(file_path)
            meta.update({
                "sample_rate": info.samplerate,
                "channels": info.channels,
                "duration_sec": round(info.duration, 3),
                "subtype": info.subtype,
                "decoder": "soundfile",
            })
            if info.duration <= 900.0:
                data, sr = sf.read(file_path, dtype="float32")
                if getattr(data, "ndim", 1) > 1:
                    data = data.mean(axis=1)
                samples = [float(x) for x in data]
                channels = info.channels
        except ImportError:
            if meta["decoder"] == "none":
                meta["signal_metrics"] = {
                    "note": "Install soundfile/librosa for deep decoding of non-WAV containers."
                }
        except Exception as exc:
            meta["signal_metrics"] = {"decode_error": str(exc)}

    if samples and sr:
        meta["signal_metrics"] = compute_signal_metrics(samples, sr)

    return meta


def compute_signal_metrics(samples: List[float], sample_rate: int) -> Dict[str, Any]:
    """Computes genuine acoustic diagnostics: RMS dBFS, peak, clipping, silence ratio, transient spikes."""
    n = len(samples)
    if n == 0 or sample_rate <= 0:
        return {}

    sq_sum = 0.0
    peak = 0.0
    clipped = 0
    for s in samples:
        a = abs(s)
        if a > peak:
            peak = a
        if a >= 0.99:
            clipped += 1
        sq_sum += s * s

    rms = math.sqrt(sq_sum / n)
    rms_dbfs = round(20.0 * math.log10(max(rms, 1e-9)), 2)
    peak_dbfs = round(20.0 * math.log10(max(peak, 1e-9)), 2)

    # Frame-level energy (50 ms frames) for silence & transient peak analysis
    frame_len = max(1, int(0.05 * sample_rate))
    frame_energies: List[float] = []
    for i in range(0, n, frame_len):
        chunk = samples[i:i + frame_len]
        if not chunk:
            continue
        f_rms = math.sqrt(sum(c * c for c in chunk) / len(chunk))
        frame_energies.append(f_rms)

    silence_thresh = 0.015
    silent_frames = sum(1 for e in frame_energies if e < silence_thresh)
    silence_ratio = round(silent_frames / max(1, len(frame_energies)), 3)

    # Simple SNR proxy: 90th percentile vs 15th percentile frame energy
    sorted_e = sorted(frame_energies)
    low_e = sorted_e[int(0.15 * (len(sorted_e) - 1))] if sorted_e else 1e-9
    high_e = sorted_e[int(0.90 * (len(sorted_e) - 1))] if sorted_e else 1e-9
    snr_proxy_db = round(20.0 * math.log10(max(high_e, 1e-9) / max(low_e, 1e-9)), 2)

    # Detect notable transient energy peaks (e.g., loud impulses — strictly unlabelled acoustic facts)
    transient_threshold = max(0.25, rms * 3.5)
    transients: List[Dict[str, float]] = []
    last_t = -1.0
    for idx, f_rms in enumerate(frame_energies):
        t_sec = round(idx * (frame_len / float(sample_rate)), 2)
        if f_rms >= transient_threshold and (t_sec - last_t) >= 0.5:
            transients.append({
                "timestamp_sec": t_sec,
                "frame_rms": round(f_rms, 4),
            })
            last_t = t_sec
            if len(transients) >= 25:
                break

    return {
        "num_samples": n,
        "rms_dbfs": rms_dbfs,
        "peak_amplitude": round(peak, 4),
        "peak_dbfs": peak_dbfs,
        "clipping_ratio": round(clipped / n, 5),
        "silence_ratio": silence_ratio,
        "estimated_dynamic_snr_db": snr_proxy_db,
        "transient_peaks_detected": len(transients),
        "transient_peaks": transients,
    }


def enforce_duration_limit(duration_sec: Optional[float]) -> None:
    if duration_sec is None:
        return
    max_dur = float(settings.AUDIO_MAX_DURATION_SEC)
    if duration_sec > max_dur:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Audio duration ({duration_sec:.1f}s) exceeds maximum allowed limit ({max_dur:.0f}s).",
        )


def load_waveform_array(file_path: str, target_sr: int = 16000):
    """Loads waveform as 1D float32 numpy array normalized to [-0.95, 0.95] at target_sr."""
    import numpy as np  # type: ignore

    ext = Path(file_path).suffix.lower()
    wav = None
    sr = target_sr

    try:
        import librosa  # type: ignore

        wav, sr = librosa.load(file_path, sr=target_sr, mono=True)
        wav = np.asarray(wav, dtype=np.float32)
    except Exception:
        if ext == ".wav":
            vals, orig_sr, _ = _decode_wav_stdlib(file_path)
            arr = np.asarray(vals, dtype=np.float32)
            if orig_sr != target_sr and len(arr) > 1:
                new_len = max(1, int(round(len(arr) * target_sr / float(orig_sr))))
                old_idx = np.linspace(0, len(arr) - 1, len(arr))
                new_idx = np.linspace(0, len(arr) - 1, new_len)
                arr = np.interp(new_idx, old_idx, arr).astype(np.float32)
            wav = arr
            sr = target_sr
        else:
            import soundfile as sf  # type: ignore

            data, orig_sr = sf.read(file_path, dtype="float32")
            if data.ndim > 1:
                data = data.mean(axis=1)
            wav = data.astype(np.float32)
            sr = orig_sr

    peak = float(np.max(np.abs(wav))) if wav.size else 0.0
    if peak > 1e-6:
        wav = (wav * (0.95 / peak)).astype(np.float32)
    return wav, sr
