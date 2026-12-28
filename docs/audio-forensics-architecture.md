# ForensiQ Multilingual AI Audio Forensics Module

Integrated audio-forensics extension for **ForensiQ — Digital Forensic Artifact Correlation and Investigation Platform**.

## Architecture Summary

```mermaid
flowchart LR
    UI["React AudioForensicsView"] --> API["FastAPI /api/audio/*"]
    API --> EV["EvidenceService (SHA-256 + read-only master)"]
    API --> PIPE["AudioAnalysisPipeline"]
    PIPE --> PREP["audio_preprocessing.py"]
    PIPE --> ASR["ASRService (Whisper-small LoRA / XLS-R)"]
    PIPE --> DIAR["DiarizationService (pyannote / ECAPA-TDNN)"]
    PIPE --> EVT["EventDetectionService (AST multi-label)"]
    PIPE --> ENT["audio_entity_extractor.py"]
    ENT --> CORR["AudioCorrelationService"]
    CORR --> DB["SQLAlchemy (audio_analyses, audio_correlations, findings, audit_events)"]
```

## Components

| Component | Training Script | Primary Architecture | Evaluation Metric |
|---|---|---|---|
| Multilingual ASR | `ml/scripts/train_asr_whisper_lora.py` | `openai/whisper-small` + LoRA (fp16, grad checkpointing) | WER, CER, RTF, RAM/VRAM |
| Multilingual ASR (CTC Alt) | `ml/scripts/train_asr_xlsr_ctc.py` | `facebook/wav2vec2-xls-r-300m` | WER, CER |
| Speaker Diarization | `ml/scripts/prepare_diarization_dataset.py` | `pyannote/speaker-diarization-3.1` / SpeechBrain ECAPA-TDNN | DER (collar-aware) |
| Audio Event Classification | `ml/scripts/train_event_ast.py` | `MIT/ast-finetuned-audioset-10-10-0.4593` | Precision, Recall, F1, Confusion Matrix |

## API Usage Examples

### 1. Upload Audio Evidence
```bash
curl -X POST http://localhost:8000/api/audio/upload \
  -H "Authorization: Bearer $TOKEN" \
  -F "case_id=$CASE_ID" \
  -F "file=@data/synthetic/demo_audio_evidence.wav"
```

### 2. Run Full Analysis Pipeline (sync or background async)
```bash
curl -X POST http://localhost:8000/api/audio/analyze \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "evidence_id": "<EVIDENCE_ID>",
    "run_asr": true,
    "run_diarization": true,
    "run_event_classification": true,
    "run_correlation": true,
    "language_hint": "hi",
    "run_async": false
  }'
```

### 3. Individual Component Calls
- `POST /api/audio/transcribe` — ASR only
- `POST /api/audio/diarize` — Anonymous speaker diarization only
- `POST /api/audio/classify` — Multi-label acoustic event detection only

### 4. Fetch Results, Stream Audio, Export Report & Review Correlation
- `GET /api/audio/{evidence_id}/results` — Integrity status + latest analysis + correlations + model status
- `GET /api/audio/{evidence_id}/stream` — Authenticated audio stream for synchronized playback
- `GET /api/audio/{evidence_id}/report` — Exportable forensic JSON report
- `POST /api/audio/correlations/{correlation_id}/review` — Confirm / Dismiss / Needs Verification
- `GET /api/audio/models/status` — Truthful runtime and checkpoint availability check

## Forensic Safeguards & Honest Limitations

1. **No Fabricated Results**: When PyTorch/Transformers/Pyannote runtimes or fine-tuned checkpoints are not installed in the backend container, endpoints truthfully return `RUNTIME_NOT_INSTALLED` or `MODEL_UNAVAILABLE` — never fake transcripts, speaker labels, or event predictions.
2. **Anonymous Speakers Only**: Diarization labels (`Speaker 1`, `Speaker 2`, ...) represent acoustic clusters, never real-world identities.
3. **Pattern Detection, Not Source Proof**: Event labels are qualified as unconfirmed acoustic patterns.
4. **Investigator-in-the-Loop**: All correlations default to `PENDING_REVIEW` and never automatically assert causation.
5. **Local Training Status**: Because the local development workstation has **no NVIDIA GPU**, model fine-tuning has **not** been executed locally. Use `ml/notebooks/ForensiQ_Colab_Audio_Training.ipynb` on a Google Colab T4 GPU to generate real fine-tuned checkpoints and evaluation reports.

## Demonstration Workflow

1. Generate a deterministic non-sensitive demo WAV:
   ```bash
   python ml/scripts/export_sample_audio.py --output data/synthetic/demo_audio_evidence.wav
   ```
2. Start backend (`uvicorn app.main:app --reload` in `backend/`) and frontend (`npm run dev` in `frontend/`).
3. Sign in, select or create a case, open **Audio Forensics** in the left navigation sidebar.
4. Upload `data/synthetic/demo_audio_evidence.wav`, verify `SHA-256 VERIFIED INTACT`.
5. Click **Run Full Analysis** to inspect WAV signal diagnostics, transient peaks, interactive timeline, model status, and exportable forensic report (and ASR/Diarization/Events once `backend/requirements-audio.txt` and checkpoints are installed).
