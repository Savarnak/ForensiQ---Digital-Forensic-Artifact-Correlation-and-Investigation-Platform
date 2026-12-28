# Model Selection & Architecture Comparison (ForensiQ Audio Forensics)

All selections prioritize **Google Colab free T4 (16 GB VRAM)** feasibility, multilingual Indian + international coverage, legal accessibility, genuine fine-tuning capability, and reproducible evaluation.

> **Excluded**: `openai/whisper-large-v3` (~1.55B params) is intentionally excluded due to excessive VRAM, training latency, and deployment footprint.

---

## A. Multilingual Automatic Speech Recognition (ASR)

| Model | Params | Languages | Architecture | T4 Fine-Tuning Strategy | Est. VRAM (fp16) | Relative Inference Speed | Notes |
|---|---|---|---|---|---|---|---|
| **`openai/whisper-small`** (**PRIMARY**) | 244M | 99 (incl. Hindi, Tamil, Telugu, Bengali, Marathi, Gujarati, Kannada, Malayalam, Punjabi, Urdu + EN, ES, FR, DE, AR, ZH, etc.) | Encoder-Decoder Seq2Seq | LoRA (`r=16`, `q_proj/v_proj`) + fp16 + grad checkpointing | ~6–9 GB (bs=4, ga=4) | Fast (RTF ~0.1–0.25 on T4) | Built-in language ID token, punctuation/casing, strong noise robustness, easy merged export |
| `facebook/wav2vec2-xls-r-300m` (**SECONDARY CTC**) | 317M | 128 pretrained languages | Self-supervised CTC Encoder | Frozen CNN feature extractor + fp16 + grad checkpointing | ~7–10 GB (bs=4, ga=4) | Very fast (non-autoregressive) | Strong option for low-resource Indian languages; needs external LM or language classifier |
| `openai/whisper-base` | 74M | 99 | Encoder-Decoder Seq2Seq | Full or LoRA fine-tuning | ~3–5 GB | Very fast (CPU usable) | Good for smoke tests & rapid ablation; lower accuracy on noisy Indian accents |
| `openai/whisper-medium` | 769M | 99 | Encoder-Decoder Seq2Seq | QLoRA 8-bit/4-bit | ~11–14 GB | Slower | Tight on T4 free tier; optional upgrade when A100/L4 is available |
| `ai4bharat/indicwav2vec-hindi` (or regional) | 317M | Single/grouped Indic | CTC | Fine-tune head/top layers | ~6–8 GB | Very fast | Monolingual/regional Indic alternative |

### Choice
- **Primary**: `openai/whisper-small` with LoRA (`ml/scripts/train_asr_whisper_lora.py`) — provides automatic language detection, multi-accent robustness, punctuation, timestamps, and fits comfortably on a T4 GPU with `fp16=True`, gradient checkpointing, and gradient accumulation.
- **Secondary CTC baseline**: `facebook/wav2vec2-xls-r-300m` (`ml/scripts/train_asr_xlsr_ctc.py`) — included so Indian-language CTC fine-tuning can be directly benchmarked against Whisper-small LoRA on the same speaker-independent splits.

---

## B. Speaker Diarization

| Approach | Components | Model Size | Overlap Support | Access / License | Suitability |
|---|---|---|---|---|---|
| **`pyannote/speaker-diarization-3.1`** (**PRIMARY**) | PyanNet segmentation-3.0 + WeSpeaker ResNet34-LM embeddings + VBx clustering | ~30 MB total | Yes (frame-level overlapped speech) | MIT code; gated HF weights (requires free HF token + license acceptance) | Best open-source accuracy & DER benchmark |
| **SpeechBrain ECAPA-TDNN + VAD + Clustering** (**OPEN FALLBACK**) | Energy/Silero VAD + `speechbrain/spkrec-ecapa-voxceleb` + agglomerative cosine clustering | ~80 MB | Limited (single-speaker turns) | Apache 2.0 (ungated) | Great zero-token fallback & cross-recording cosine similarity |
| Spectral/MFCC Baseline | Energy VAD + MFCC stats + agglomerative clustering | <1 MB | No | Standard SciPy/sklearn | Debug/smoke baseline only (higher DER) |

### Forensic Constraints
- Speaker labels are strictly anonymous audio source clusters: `Speaker 1`, `Speaker 2`, `Speaker 3`, ...
- Cross-recording speaker embedding similarity is reported strictly as a **cosine similarity score subject to validation** (`"acoustic_similarity_unverified"`), **never** as biometric identity confirmation.

---

## C. Audio Event Classification

| Model | Params | Input Representation | Pretraining Data | Multi-Label Support | T4 Fine-Tuning | Notes |
|---|---|---|---|---|---|---|
| **`MIT/ast-finetuned-audioset-10-10-0.4593`** (**PRIMARY**) | 87M | 128-bin log-mel spectrogram (1024×128) | ImageNet + AudioSet (527 classes) | Native sigmoid multi-label | ~5–8 GB VRAM (fp16, bs=8) | State-of-the-art compact spectrogram transformer; supports sliding-window event timestamps |
| `YAMNet` (Google TF-Hub) | 3.7M | 64-bin log-mel patch (96×64) | AudioSet (521 classes) | Native sigmoid multi-label | Very light (CPU-friendly) | Ultra-fast edge/CPU fallback; lower precision on hard impulse sounds |
| `PANNs CNN14` | 81M | 64-bin log-mel | AudioSet (527 classes) | Native | ~4–6 GB | Strong CNN baseline; AST generally outperforms on overlapping events |
| `laion/clap-htsat-unfused` | ~150M+ | Audio + text dual encoder | LAION-Audio-630K | Zero-shot cosine similarity | Heavier | Useful for exploratory open-vocabulary tagging; harder to calibrate for forensic F1 |

### Target Forensic Acoustic Taxonomy (10 classes + multi-label)
1. `glass_breaking_pattern`
2. `alarm_or_siren_pattern`
3. `gunshot_like_impulse` *(acoustic pattern only — unconfirmed)*
4. `explosion_like_impulse` *(acoustic pattern only — unconfirmed)*
5. `vehicle_sound`
6. `human_shouting_or_screaming`
7. `footsteps`
8. `background_conversation`
9. `environmental_noise`
10. `other_or_unclassified_sound`

> **Forensic Framing Rule**: Every predicted label is explicitly qualified as an **acoustic pattern detection** (with probability score, sliding window timestamps, and model version), never a definitive determination of the real-world source event.
