# Dataset Preparation Guide (Legal Access, Splits, Leakage Prevention)

Never auto-download full multi-hundred-GB datasets on Colab or local machines. Start with **manageable subsets** using the scripts in `ml/scripts/`.

---

## 1. Multilingual ASR Datasets

| Dataset | Languages Covered | Typical Use | License / Restrictions | Official Split Strategy | Recommended Colab Subset |
|---|---|---|---|---|---|
| **IndicVoices** (AI4Bharat) | 22 Indian scheduled languages (Hindi, Tamil, Telugu, Bengali, Marathi, Gujarati, Kannada, Malayalam, Punjabi, Odia, Assamese, Urdu, etc.) | Primary Indian accent & spontaneous speech fine-tuning | CC BY 4.0 (verify per-release terms on HuggingFace) | Official train / valid / test (speaker-disjoint) | 1–3 hours per target language via HF streaming |
| **Mozilla Common Voice** | 100+ international & Indian langs (EN, HI, TA, BN, MR, UR, ES, FR, AR, DE, etc.) | Multilingual read speech & accent diversity | CC0 1.0 Public Domain | Official `train` / `validation` / `test` (speaker-disjoint by `client_id`) | 1,000–3,000 train clips per language |
| **Google FLEURS** | 102 languages (10–12 hrs/lang) | **Primary cross-lingual benchmark / test set** | CC BY 4.0 | Official `train` / `validation` / `test` | Full test split for a few selected langs (~1–2 hrs/lang) |
| **VoxPopuli** | 23 European languages + EN | Formal/noisy international speech | CC0 (EU Parliament recordings) | Official speaker-disjoint splits | Optional EN/DE/FR/ES subset (1–2 hrs) |
| **LibriSpeech** (`clean`/`other`) | English (100/360/500 hrs) | Clean EN baseline & sanity check | CC BY 4.0 | `train-clean-100`, `dev-clean`, `test-clean`, `test-other` | Streaming 500–2,000 utterances |

### Leakage Prevention
- Partition splits **by speaker ID** (`client_id` / `speaker_id`), never randomly by clip.
- Deduplicate exact audio hashes (SHA-256) and normalized transcripts across splits.
- `ml/scripts/prepare_asr_dataset.py` enforces speaker-group splitting when official splits lack speaker isolation and verifies zero SHA-256 overlap between train/val/test.

---

## 2. Speaker Diarization Datasets

| Dataset | Content | License / Access | Splits | Forensic Value |
|---|---|---|---|---|
| **AMI Meeting Corpus** | ~100 hrs multi-speaker meetings (headset + far-field), overlaps | CC BY 4.0 (academic/research; free registration) | Official train / dev / eval (meeting-disjoint) | Overlapping speech, speaker turn boundaries, DER benchmarking |
| **LibriCSS / Synthetic LibriSpeech Mixtures** | Controlled 2–4 speaker conversations with adjustable overlap ratio | CC BY 4.0 (synthetic script provided) | Speaker-disjoint mixtures | Immediate Colab benchmarking without large downloads |
| **VoxConverse** | In-the-wild multi-speaker YouTube audio | CC BY 4.0 | Dev / Test | Noisy background & short turn robustness |

> `ml/scripts/prepare_diarization_dataset.py` converts RTTM annotations to ForensiQ JSON manifests and can also build speaker-disjoint synthetic 2–3 speaker test mixtures with exact ground-truth RTTM files from any folder of speaker WAVs.

---

## 3. Audio Event Classification Datasets

| Dataset | Size / Classes | License / Access | Splits | Mapped ForensiQ Forensic Classes |
|---|---|---|---|---|
| **ESC-50** | 2,000 × 5s clips, 50 classes | CC BY-NC 3.0 (non-commercial research) | 5 official folds (use folds 1–3 train, 4 val, 5 test; never shuffle inside folds!) | `glass_breaking`, `siren`, `footsteps`, `car_horn`/`engine` → `vehicle_sound`, `crying_baby`/`laughing` or `screaming`, `wind`/`rain` → `environmental_noise`, etc. |
| **UrbanSound8K** | 8,732 ≤4s clips, 10 urban classes | Free academic download (non-commercial) | 10 official folds (**CRITICAL**: never split clips from the same source recording across folds; use folds 1–8 train, 9 val, 10 test) | `gun_shot` → `gunshot_like_impulse`, `siren` → `alarm_or_siren_pattern`, `car_horn`/`engine_idling` → `vehicle_sound`, `street_music`/`jackhammer`/`drilling` → `environmental_noise`, `children_playing` → `background_conversation` |
| **AudioSet** (balanced subset) | ~20K 10s multi-label clips, 527 classes | CC BY 4.0 metadata (YouTube audio IDs) | Official balanced train / eval | Multi-label `explosion`, `gunshot`, `glass`, `screaming`, `shouting`, `alarm`, `footsteps`, `speech`, `vehicle` |

> **Important**: ESC-50 and UrbanSound8K carry **non-commercial research licenses** (CC BY-NC / academic). Document licensing before any commercial deployment; for commercial use, replace with AudioSet-derived licensed corpora or proprietary recordings.
