"""
Reproducible audio augmentation utilities for ForensiQ training pipelines.
Operates on 1D float32 numpy waveforms normalized to [-1.0, 1.0].
"""
from __future__ import annotations

import numpy as np
from typing import Optional


def peak_normalize(waveform: np.ndarray, target_peak: float = 0.95) -> np.ndarray:
    max_abs = float(np.max(np.abs(waveform))) if waveform.size else 0.0
    if max_abs < 1e-8:
        return waveform.astype(np.float32)
    return (waveform * (target_peak / max_abs)).astype(np.float32)


def add_gaussian_noise_snr(
    waveform: np.ndarray,
    snr_db: float,
    rng: np.random.Generator,
) -> np.ndarray:
    signal_power = float(np.mean(waveform ** 2))
    if signal_power < 1e-10:
        return waveform
    noise_power = signal_power / (10.0 ** (snr_db / 10.0))
    noise = rng.normal(0.0, np.sqrt(noise_power), size=waveform.shape).astype(np.float32)
    return np.clip(waveform + noise, -1.0, 1.0).astype(np.float32)


def random_gain(waveform: np.ndarray, gain_db: float) -> np.ndarray:
    factor = float(10.0 ** (gain_db / 20.0))
    return np.clip(waveform * factor, -1.0, 1.0).astype(np.float32)


def time_shift(waveform: np.ndarray, max_shift_ratio: float, rng: np.random.Generator) -> np.ndarray:
    if waveform.size == 0:
        return waveform
    max_shift = int(len(waveform) * max_shift_ratio)
    if max_shift <= 0:
        return waveform
    shift = int(rng.integers(-max_shift, max_shift + 1))
    return np.roll(waveform, shift).astype(np.float32)


def speed_perturb_linear(waveform: np.ndarray, rate: float) -> np.ndarray:
    """Lightweight resampling-based speed perturbation without external deps."""
    if abs(rate - 1.0) < 1e-3 or waveform.size < 4:
        return waveform.astype(np.float32)
    new_len = max(1, int(round(len(waveform) / rate)))
    old_idx = np.linspace(0.0, len(waveform) - 1, num=len(waveform), dtype=np.float64)
    new_idx = np.linspace(0.0, len(waveform) - 1, num=new_len, dtype=np.float64)
    return np.interp(new_idx, old_idx, waveform).astype(np.float32)


def augment_waveform(
    waveform: np.ndarray,
    sample_rate: int = 16000,
    rng: Optional[np.random.Generator] = None,
    prob: float = 0.5,
    noise_snr_db_min: float = 5.0,
    noise_snr_db_max: float = 20.0,
    gain_db_min: float = -6.0,
    gain_db_max: float = 6.0,
    speed_perturb_min: float = 0.9,
    speed_perturb_max: float = 1.1,
    allow_time_shift: bool = False,
) -> np.ndarray:
    """Applies randomized forensic-safe acoustic augmentations for training robustness."""
    if rng is None:
        rng = np.random.default_rng(42)
    out = peak_normalize(waveform.astype(np.float32))
    if rng.random() > prob:
        return out

    if rng.random() < 0.7:
        snr = float(rng.uniform(noise_snr_db_min, noise_snr_db_max))
        out = add_gaussian_noise_snr(out, snr, rng)

    if rng.random() < 0.6:
        gain = float(rng.uniform(gain_db_min, gain_db_max))
        out = random_gain(out, gain)

    if rng.random() < 0.4:
        rate = float(rng.uniform(speed_perturb_min, speed_perturb_max))
        out = speed_perturb_linear(out, rate)

    if allow_time_shift and rng.random() < 0.5:
        out = time_shift(out, 0.15, rng)

    return peak_normalize(out)
