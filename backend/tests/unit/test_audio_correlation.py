import pytest

from app.services.audio.audio_entity_extractor import extract_entities_from_transcript
from app.services.audio.diarization_service import DiarizationService, cosine_similarity


def test_extract_entities_with_timestamps_and_speakers():
    segs = [
        {
            "start_sec": 1.0,
            "end_sec": 4.5,
            "speaker": "Speaker 1",
            "text": "Contact @suspect_dev at dev@example.org or +1 555-234-5678 on 2026-03-14 about server 192.168.1.45 near Central Station.",
        }
    ]
    out = extract_entities_from_transcript(segs)
    assert any(e["value"] == "@suspect_dev" and e["speaker"] == "Speaker 1" for e in out["handles"])
    assert any(e["value"] == "dev@example.org" for e in out["emails"])
    assert any(e["value"] == "192.168.1.45" for e in out["ip_addresses"])
    assert any(e["value"] == "2026-03-14" for e in out["dates"])
    assert any(e["value"] == "server" for e in out["keywords"])
    assert out["total_entities"] >= 5


def test_align_transcript_with_speakers_overlap():
    transcript = [
        {"start_sec": 0.2, "end_sec": 2.4, "text": "Hello"},
        {"start_sec": 3.0, "end_sec": 5.5, "text": "Confirmed"},
    ]
    speakers = [
        {"speaker": "Speaker 1", "start_sec": 0.0, "end_sec": 2.5},
        {"speaker": "Speaker 2", "start_sec": 2.8, "end_sec": 6.0},
    ]
    aligned = DiarizationService.align_transcript_with_speakers(transcript, speakers)
    assert aligned[0]["speaker"] == "Speaker 1"
    assert aligned[1]["speaker"] == "Speaker 2"


def test_cosine_similarity_bounds():
    assert cosine_similarity([1.0, 0.0], [1.0, 0.0]) == 1.0
    assert cosine_similarity([1.0, 0.0], [0.0, 1.0]) == 0.0
    assert cosine_similarity([], [1.0]) is None
