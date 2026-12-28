import io
import math
import struct
import wave
import pytest
from fastapi import HTTPException

from app.services.audio.audio_preprocessing import (
    compute_signal_metrics,
    inspect_audio_file,
    validate_audio_bytes,
)


def make_wav_bytes(duration_sec: float = 1.0, sample_rate: int = 16000, freq: float = 440.0) -> bytes:
    buf = io.BytesIO()
    n = int(duration_sec * sample_rate)
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        frames = bytearray()
        for i in range(n):
            val = int(16000 * math.sin(2.0 * math.pi * freq * i / sample_rate))
            frames.extend(struct.pack("<h", val))
        wf.writeframes(bytes(frames))
    return buf.getvalue()


def test_validate_audio_bytes_accepts_valid_wav():
    wav = make_wav_bytes(0.5)
    info = validate_audio_bytes("sample.wav", wav)
    assert info["format"] == "wav"
    assert info["mime_type"] == "audio/wav"
    assert info["size_bytes"] == len(wav)


def test_validate_audio_bytes_rejects_bad_extension():
    with pytest.raises(HTTPException) as exc:
        validate_audio_bytes("malware.exe", b"MZ\x90\x00" + b"\x00" * 32)
    assert exc.value.status_code == 400


def test_validate_audio_bytes_rejects_disguised_executable():
    with pytest.raises(HTTPException) as exc:
        validate_audio_bytes("fake.wav", b"MZ\x90\x00" + b"\x00" * 32)
    assert exc.value.status_code == 400


def test_validate_audio_bytes_rejects_mismatched_signature():
    with pytest.raises(HTTPException) as exc:
        validate_audio_bytes("corrupt.wav", b"NOT_A_WAV_FILE_HEADER_123456")
    assert exc.value.status_code == 400


def test_inspect_audio_file_stdlib_wav(tmp_path):
    wav_path = tmp_path / "tone.wav"
    wav_path.write_bytes(make_wav_bytes(duration_sec=2.0, sample_rate=16000))
    meta = inspect_audio_file(str(wav_path))
    assert meta["audio_format"] == "wav"
    assert meta["sample_rate"] == 16000
    assert meta["channels"] == 1
    assert abs(meta["duration_sec"] - 2.0) < 0.01
    assert meta["decoder"] == "stdlib_wave"
    metrics = meta["signal_metrics"]
    assert metrics["peak_amplitude"] > 0.4
    assert metrics["rms_dbfs"] < 0.0


def test_compute_signal_metrics_detects_transient():
    sr = 16000
    samples = [0.005] * (sr * 2)
    # Inject loud 0.1s impulse at 1.0s
    for i in range(sr, sr + 1600):
        samples[i] = 0.85
    metrics = compute_signal_metrics(samples, sr)
    assert metrics["transient_peaks_detected"] >= 1
    assert any(0.8 <= p["timestamp_sec"] <= 1.2 for p in metrics["transient_peaks"])
