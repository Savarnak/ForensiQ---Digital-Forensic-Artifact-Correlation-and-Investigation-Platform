import sys
from pathlib import Path

ML_SCRIPTS = Path(__file__).resolve().parents[3] / "ml" / "scripts"
if str(ML_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(ML_SCRIPTS))

from evaluate_diarization import compute_der_segments


def test_der_zero_under_permuted_anonymous_labels():
    ref = [
        {"speaker": "Speaker 1", "start_sec": 0.0, "end_sec": 3.0},
        {"speaker": "Speaker 2", "start_sec": 3.5, "end_sec": 6.5},
    ]
    # Swapped speaker numbers should still yield DER == 0.0
    hyp = [
        {"speaker": "Speaker 2", "start_sec": 0.0, "end_sec": 3.0},
        {"speaker": "Speaker 1", "start_sec": 3.5, "end_sec": 6.5},
    ]
    res = compute_der_segments(ref, hyp, collar_sec=0.25)
    assert res["der"] == 0.0
    assert res["missed_speech_rate"] == 0.0
    assert res["false_alarm_rate"] == 0.0
    assert res["speaker_confusion_rate"] == 0.0


def test_der_detects_missed_and_false_alarm():
    ref = [{"speaker": "Speaker 1", "start_sec": 0.0, "end_sec": 4.0}]
    hyp = [
        {"speaker": "Speaker 1", "start_sec": 0.0, "end_sec": 2.0},
        {"speaker": "Speaker 1", "start_sec": 6.0, "end_sec": 8.0},
    ]
    res = compute_der_segments(ref, hyp, collar_sec=0.0)
    assert abs(res["missed_speech_rate"] - 0.5) < 0.05
    assert abs(res["false_alarm_rate"] - 0.5) < 0.05
    assert abs(res["der"] - 1.0) < 0.05
