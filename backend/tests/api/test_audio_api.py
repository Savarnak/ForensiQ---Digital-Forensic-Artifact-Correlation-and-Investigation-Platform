import io
import math
import struct
import uuid
import wave
import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app


def _wav_bytes(duration_sec: float = 1.5, sr: int = 16000) -> bytes:
    buf = io.BytesIO()
    n = int(duration_sec * sr)
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        frames = bytearray()
        for i in range(n):
            val = int(12000 * math.sin(2.0 * math.pi * 300.0 * i / sr))
            frames.extend(struct.pack("<h", val))
        wf.writeframes(bytes(frames))
    return buf.getvalue()


@pytest.mark.asyncio
async def test_audio_end_to_end_workflow():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # 1. Model status endpoint
        st_res = await ac.get("/api/audio/models/status")
        assert st_res.status_code == 200
        status_json = st_res.json()
        assert "runtime" in status_json and "asr" in status_json and "event_classification" in status_json

        # 2. Create case
        case_res = await ac.post(
            "/api/cases",
            json={
                "case_number": f"CASE-AUD-{uuid.uuid4().hex[:8].upper()}",
                "title": "Audio Forensics Integration Test",
                "description": "Tests audio upload, integrity, analysis pipeline, and report export.",
            },
        )
        assert case_res.status_code == 201
        case_id = case_res.json()["id"]

        # 3. Reject invalid disguised executable upload
        bad_res = await ac.post(
            "/api/audio/upload",
            data={"case_id": case_id},
            files={"file": ("evil.wav", b"MZ\x90\x00" + b"\x00" * 64, "audio/wav")},
        )
        assert bad_res.status_code == 400

        # 4. Upload valid WAV audio evidence
        wav = _wav_bytes(1.5, 16000)
        up_res = await ac.post(
            "/api/audio/upload",
            data={"case_id": case_id},
            files={"file": ("recording_01.wav", wav, "audio/wav")},
        )
        assert up_res.status_code == 201
        up = up_res.json()
        ev_id = up["evidence_id"]
        assert up["file_type"] == "AUDIO"
        assert len(up["hash_sha256"]) == 64
        assert abs(up["duration_sec"] - 1.5) < 0.05

        # 5. List audio artifacts in case
        list_res = await ac.get(f"/api/audio/cases/{case_id}/artifacts")
        assert list_res.status_code == 200
        assert any(a["evidence_id"] == ev_id for a in list_res.json())

        # 6. Run full analysis pipeline (works truthfully even without PyTorch installed)
        an_res = await ac.post(
            "/api/audio/analyze",
            json={
                "evidence_id": ev_id,
                "run_asr": True,
                "run_diarization": True,
                "run_event_classification": True,
                "run_correlation": True,
            },
        )
        assert an_res.status_code == 200
        an = an_res.json()
        assert an["sha256_verified"] is True
        assert an["sample_rate"] == 16000
        assert an["status"] in ("COMPLETED", "PARTIAL")
        assert an["asr_status"] in ("COMPLETED", "RUNTIME_NOT_INSTALLED", "MODEL_UNAVAILABLE", "MODEL_LOAD_FAILED")
        assert an["disclaimer"]

        # 7. Individual component endpoints
        tr_res = await ac.post("/api/audio/transcribe", json={"evidence_id": ev_id})
        assert tr_res.status_code == 200
        di_res = await ac.post("/api/audio/diarize", json={"evidence_id": ev_id})
        assert di_res.status_code == 200
        cl_res = await ac.post("/api/audio/classify", json={"evidence_id": ev_id})
        assert cl_res.status_code == 200

        # 8. Results retrieval
        res_out = await ac.get(f"/api/audio/{ev_id}/results")
        assert res_out.status_code == 200
        rj = res_out.json()
        assert rj["integrity_verified"] is True
        assert rj["analyses_count"] >= 4
        assert rj["latest_analysis"] is not None

        # 9. Authenticated streaming endpoint
        stream_res = await ac.get(f"/api/audio/{ev_id}/stream")
        assert stream_res.status_code == 200
        assert len(stream_res.content) == len(wav)

        # 10. Report export endpoint
        rep_res = await ac.get(f"/api/audio/{ev_id}/report")
        assert rep_res.status_code == 200
        rep = rep_res.json()
        assert rep["report_type"] == "FORENSIQ_AUDIO_FORENSICS_REPORT"
        assert rep["evidence"]["hash_sha256"] == up["hash_sha256"]
