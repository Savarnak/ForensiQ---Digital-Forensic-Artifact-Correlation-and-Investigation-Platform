# ForensiQ Audio Forensics Model Storage

Large binary checkpoints (`.bin`, `.safetensors`, `.pt`, `.pth`, `.ckpt`, `.onnx`, `.tflite`) are **excluded from Git** via `.gitignore`.
Use Git LFS, Hugging Face Hub (private repo), Google Drive, or S3-compatible object storage for deployment.

## Directory Layout

```text
models/
  asr/
    checkpoints/    # Fine-tuned Whisper-small LoRA adapters or merged weights / XLS-R CTC checkpoints
    tokenizer/      # Tokenizer / processor configuration & vocab files
    config/         # training_metadata.json, model_card.json, eval_report.json
  diarization/
    checkpoints/    # Optional cached speaker embedding / VAD / pyannote weights
    config/         # diarization_config.json, threshold calibration metadata
  audio_classification/
    checkpoints/    # Fine-tuned AST (or YAMNet head) checkpoints & label_map.json
    config/         # training_metadata.json, eval_report.json, class_thresholds.json
```

## Environment Variables

Configure paths in `.env` (see `.env.example`):

- `AUDIO_MODELS_ROOT=./models`
- `AUDIO_ASR_MODEL_PATH=./models/asr/checkpoints/latest`
- `AUDIO_ASR_TOKENIZER_PATH=./models/asr/tokenizer`
- `AUDIO_ASR_BASE_MODEL=openai/whisper-small`
- `AUDIO_ASR_BACKEND=auto` (`local_checkpoint`, `huggingface`, `auto`, `disabled`)
- `AUDIO_DIARIZATION_BACKEND=auto` (`pyannote`, `speechbrain_vad`, `auto`, `disabled`)
- `AUDIO_DIARIZATION_MODEL_ID=pyannote/speaker-diarization-3.1`
- `AUDIO_EVENT_MODEL_PATH=./models/audio_classification/checkpoints/latest`
- `AUDIO_EVENT_BASE_MODEL=MIT/ast-finetuned-audioset-10-10-0.4593`
- `AUDIO_EVENT_BACKEND=auto` (`local_checkpoint`, `huggingface`, `yamnet`, `auto`, `disabled`)
- `HF_TOKEN=` (only required if downloading gated Hugging Face models such as `pyannote/speaker-diarization-3.1`)

> **Important Forensic Rule**: Do not serve the `models/` directory directly from FastAPI static files. All inference runs strictly inside authenticated backend endpoints.
