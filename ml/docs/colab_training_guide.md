# Google Colab (T4 GPU) Training & Evaluation Guide

This guide reproduces training and evaluation in Google Colab (free T4 16 GB GPU) or any portable Linux GPU host without changing repository architecture.

## 1. Setup on Google Colab
1. Open `ml/notebooks/ForensiQ_Colab_Audio_Training.ipynb` in Google Colab.
2. Select **Runtime → Change runtime type → T4 GPU**.
3. Mount Google Drive to persist checkpoints across Colab disconnects:
   ```python
   from google.colab import drive
   drive.mount('/content/drive')
   ```
4. Install training dependencies only:
   ```bash
   pip install -q -r ml/requirements-train.txt
   ```

## 2. Reproducible Dataset Preparation (Manageable Subsets)
```bash
# Example: 1,500 streaming clips per language (EN + HI + TA) with speaker-independent splits
python ml/scripts/prepare_asr_dataset.py \
  --source fleurs \
  --languages en_us hi_in ta_in \
  --max-train-per-lang 600 \
  --max-val-per-lang 150 \
  --max-test-per-lang 150 \
  --output-dir /content/drive/MyDrive/forensiq_data/asr_fleurs_subset

# Example: ESC-50 + UrbanSound8K (official fold splits — zero leakage)
python ml/scripts/prepare_event_dataset.py \
  --esc50-dir /content/data/ESC-50-master \
  --urbansound-dir /content/data/UrbanSound8K \
  --output-dir /content/drive/MyDrive/forensiq_data/events_subset
```

## 3. Fine-Tuning with Checkpointing & Resume
```bash
# A. ASR: Whisper-small LoRA (T4-safe: fp16, grad checkpointing, grad accum=4)
python ml/scripts/train_asr_whisper_lora.py \
  --config ml/configs/asr_whisper_small_lora.json \
  --manifest-dir /content/drive/MyDrive/forensiq_data/asr_fleurs_subset \
  --output-dir /content/drive/MyDrive/forensiq_models/asr/checkpoints/whisper_small_lora \
  --resume-from-checkpoint auto

# Optional: XLS-R 300M CTC head-to-head experiment
python ml/scripts/train_asr_xlsr_ctc.py \
  --config ml/configs/asr_xlsr_ctc.json \
  --manifest-dir /content/drive/MyDrive/forensiq_data/asr_fleurs_subset \
  --output-dir /content/drive/MyDrive/forensiq_models/asr/checkpoints/xlsr_ctc

# B. Audio Event Classification: AST multi-label fine-tuning
python ml/scripts/train_event_ast.py \
  --config ml/configs/event_ast_forensic.json \
  --manifest-dir /content/drive/MyDrive/forensiq_data/events_subset \
  --output-dir /content/drive/MyDrive/forensiq_models/audio_classification/checkpoints/ast_forensic \
  --resume-from-checkpoint auto
```

## 4. Baseline vs. Fine-Tuned Evaluation
```bash
python ml/scripts/evaluate_asr.py \
  --test-manifest /content/drive/MyDrive/forensiq_data/asr_fleurs_subset/test.jsonl \
  --baseline-model openai/whisper-small \
  --finetuned-model /content/drive/MyDrive/forensiq_models/asr/checkpoints/whisper_small_lora/best_merged \
  --output-json /content/drive/MyDrive/forensiq_models/asr/config/eval_report.json

python ml/scripts/evaluate_diarization.py \
  --manifest /content/drive/MyDrive/forensiq_data/diarization/test.jsonl \
  --output-json /content/drive/MyDrive/forensiq_models/diarization/config/eval_report.json

python ml/scripts/evaluate_events.py \
  --test-manifest /content/drive/MyDrive/forensiq_data/events_subset/test.jsonl \
  --model-dir /content/drive/MyDrive/forensiq_models/audio_classification/checkpoints/ast_forensic/best \
  --output-dir /content/drive/MyDrive/forensiq_models/audio_classification/config
```

## 5. Deploying Checkpoints to ForensiQ Backend
Copy the exported checkpoint folders (never commit weights to Git!) into:
- `models/asr/checkpoints/latest/` + `models/asr/tokenizer/` + `models/asr/config/eval_report.json`
- `models/audio_classification/checkpoints/latest/` + `models/audio_classification/config/eval_report.json`
- `models/diarization/config/diarization_config.json`

Then configure `.env`:
```env
AUDIO_ASR_BACKEND=local_checkpoint
AUDIO_ASR_MODEL_PATH=./models/asr/checkpoints/latest
AUDIO_EVENT_BACKEND=local_checkpoint
AUDIO_EVENT_MODEL_PATH=./models/audio_classification/checkpoints/latest
AUDIO_DIARIZATION_BACKEND=auto
```
