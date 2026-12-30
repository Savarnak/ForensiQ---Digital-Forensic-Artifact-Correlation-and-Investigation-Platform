# Whisper Runtime Selection and CPU Optimization Decision

**Milestone:** M8C.6G.5C
**Branch:** `feature/windows-forensic-support`
**Baseline Commit:** `2466d18`
**Status:** Closed â€” **Retain Fine-Tuned Whisper Small FP32**

---

## 1. Objective and Constraints

This document records the final CPU inference runtime selection for ForensiQ's fine-tuned Whisper Small automatic speech recognition (ASR) model following the M8C.6G profiling and optimization phase.

Target hardware constraints:
- Platform: Windows (CPU-only, no CUDA GPU)
- CPU: Intel Core i3-1115G4 (2 physical cores, 4 logical processors)
- Memory: ~7.7 GiB total physical RAM
- Existing launch safety threshold: `3.0 GiB` minimum available RAM before launching each audio worker

Normal application configuration remains unchanged:
- `AUDIO_SUBPROCESS_INTEGRATION_ENABLED=false`
- `AUDIO_ALLOW_PRETRAINED_FALLBACK=false`

---

## 2. Final Decision

| Component | Decision | Runtime / Artifact |
| :--- | :--- | :--- |
| **Whisper Small (ASR)** | **RETAIN (Default)** | Fine-tuned FP32 (`backend/venv-audio`, `models/asr/checkpoints/latest/`) |
| **PyTorch Dynamic INT8** | **REJECT** | Experimental only; increased peak memory and broke tied embeddings |
| **CTranslate2 INT8** | **EXPERIMENTAL ONLY** | `backend/venv-ct2`, `models/asr/checkpoints/ct2_int8/`; failed predeclared aggregate CER criterion |
| **AST (Event Classification)** | **RETAIN (Unchanged)** | Fine-tuned checkpoint (`backend/venv-audio`) |
| **Community-1 (Diarization)** | **RETAIN (Unchanged)** | Safetensors-only pretrained reconstruction (`backend/venv-diarization-v4`) |
| **Memory Launch Threshold** | **RETAIN (Unchanged)** | `3.0 GiB` minimum available RAM |

### Decision Rationale
1. **Failed predeclared accuracy gate:** On the 30-clip multilingual paired benchmark (`google/fleurs`), CTranslate2 INT8 failed the aggregate CER threshold (`+6.4237 pp` vs `<= +1.0 pp` maximum allowed regression).
2. **Severe individual-recording regressions:** Large CER increases occurred on Hindi (`1743`) and Tamil (`1901`, `1997`) clips.
3. **Memory trade-off:** Although Torch-free CTranslate2 INT8 reduced peak sampled process-tree working set by `64.7%`, it increased peak private committed memory by `57.6%` (`2.50 GiB` vs `1.58 GiB`).
4. **Forensic conservatism:** Because ForensiQ transcripts serve as investigative aids requiring traceability and repeatability, performance gains do not override a failed accuracy criterion.

---

## 3. Baseline and Evaluated Candidates

### 3.1 Original Fine-Tuned FP32 Baseline
- **Model directory:** `models/asr/checkpoints/latest/`
- **Weights:** `model.safetensors` (483,525,200 bytes)
- **SHA-256:** `B5FFEBB587B62C1E2F1C9994C71049960F5618D632C70DD9A128EF4EF2E25497`
- **Runtime:** `backend/venv-audio` (Python 3.12, PyTorch `2.16.0+cpu`, Transformers `5.24.1`, Safetensors `0.8.0`)

### 3.2 PyTorch Dynamic INT8 Experiment (M8C.6G.3C)
A controlled 6-run benchmark comparing FP32 against runtime `torch.ao.quantization.quantize_dynamic` (report: `m8c6g3c_controlled_whisper_benchmark.json`):

| Metric (Median) | FP32 | Dynamic INT8 | Delta |
| :--- | :---: | :---: | :---: |
| Wall-clock time | `21.8275 s` | `18.9868 s` | `-13.0%` |
| Generation time | `13.1595 s` | `7.6018 s` | `-42.2%` |
| Quantization overhead | `â€”` | `2.5435 s` | `â€”` |
| Peak sampled tree working set | `1,469.7 MiB` | `1,714.1 MiB` | `+16.6%` |
| Peak private committed memory | `1,622.3 MiB` | `1,976.7 MiB` | `+21.8%` |

**Finding:** Dynamic INT8 increased both working-set and private committed memory. With `tie_word_embeddings=true`, quantizing all 193 `Linear` layers (including `proj_out`) broke weight tying between the token embeddings and the output projection. Cross-runtime transcription parity failed. **Decision: Rejected.**

### 3.3 CTranslate2 INT8 Conversion and Torch-Free Runtime (M8C.6G.4Bâ€“4E)
- **Isolated environment:** `backend/venv-ct2/` (Python `3.12.10`, `ctranslate2==4.9.5`, `torch==2.16.0+cpu`, `transformers==4.57.6`, `safetensors==0.8.0`, `tokenizers==0.22.2`, `numpy==2.6.0`, `soundfile==0.14.0`; gitignored)
- **Converted artifact:** `models/asr/checkpoints/ct2_int8/` (`249,673,761` bytes / `238.11 MiB`)
- **Derived `model.bin` SHA-256:** `3121C3BD85ADA8E55727966BE22745B9FFF03718597A9974C8E7F9A69B888559`
- **Conversion note:** Transformers `5.24.1` stores `extra_special_tokens` as a list while Transformers `4.57.6` expects `additional_special_tokens`. A temporary staging copy renamed this key for conversion; the original checkpoint files were not modified. Full 51,865-token vocabulary, special token IDs, and feature extractor parity (`max_abs_diff = 0.0`) were verified.
- **Torch-free loading:** Setting `USE_TORCH=0`, `USE_TF=0`, and `USE_FLAX=0` before importing `transformers` eliminated PyTorch imports (`torch_imported: false`), reducing import time from `6.12 s` to `1.66 s`.

---

## 4. Controlled Single-Clip Performance Benchmark (M8C.6G.5A)

6/6 completed runs on `models/test_samples/tamil_sample_16k.wav` (duration `9.184 s`; report: `m8c6g5a_final_runtime_benchmark.json`):

| Metric (Median) | FP32 | Torch-Free CT2 INT8 | Delta |
| :--- | :---: | :---: | :---: |
| Wall-clock time | `22.3440 s` | `7.0832 s` | `-68.3%` |
| Wall time (excl. imports) | `16.3013 s` | `5.3723 s` | `-67.0%` |
| CPU time | `36.3906 s` | `11.1250 s` | `-69.4%` |
| Generation time | `13,365.975 ms` | `4,248.520 ms` | `-68.2%` |
| Peak sampled tree working set | `1,534,201,856 B` | `541,360,128 B` | `-64.7%` |
| Peak private committed memory | `1,699,790,848 B` | `2,679,574,528 B` | `+57.6%` |
| Within-runtime reproducibility | `true` (text & tokens) | `true` (text & tokens) | `â€”` |

Cross-runtime disagreement on the benchmark clip: `char_edit_distance = 118`, `word_edit_distance = 16`, `token_edit_distance = 105`.

---

## 5. Multilingual Paired Accuracy Benchmark (M8C.6G.5B)

### 5.1 Dataset and Integrity Verification
- **Source:** Official `google/fleurs` dataset (CC BY 4.0), `test` split
- **Pinned revision:** `70bb2e84b976b7e960aa89f1c648e09c59f894dd`
- **Subset:** 30 recordings (`10 en_us`, `10 hi_in`, `10 ta_in`), deterministic seed `20261230`, durations `4.44â€“20.18 s` (median `9.63 s`)
- **Manifest location:** `models/test_samples/fleurs_eval_30/` (gitignored)
- **Manifest SHA-256:** `5FFCBBB031930D5806851373050950AD667FE78EFF948EAF815636C6285CC5DF`
- **Training overlap status:** `unknown_same_dataset_comparative`

Read-only verification confirmed:
- 30 FP32 and 30 CT2 completed predictions (60 total), zero failures, zero empty predictions
- Identical paired sample IDs and input audio SHA-256 hashes
- Original checkpoint integrity: `10/10` entries matched
- CT2 checkpoint integrity: `7/7` entries matched
- Dataset WAV integrity: `30/30` files matched
- Scorer note: Unicode punctuation normalization strips Devanagari danda (`U+0964`) and double danda (`U+0965`).

### 5.2 Aggregate and Per-Language WER / CER Results

| Metric | FP32 | CT2 INT8 | Delta (CT2 âˆ’ FP32) | Criterion | Status |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Aggregate WER** | `42.9498%` | `41.6532%` | `-1.2966 pp` | `<= +1.0 pp` | PASS |
| **Aggregate CER** | `14.5042%` | `20.9279%` | **`+6.4237 pp`** | `<= +1.0 pp` | **FAIL** |
| **`en_us` WER** | `8.1897%` | `8.1897%` | `0.0000 pp` | `<= +5.0 pp` | PASS |
| **`hi_in` WER** | `54.3779%` | `58.9862%` | `+4.6083 pp` | `<= +5.0 pp` | PASS |
| **`ta_in` WER** | `76.1905%` | `65.4762%` | `-10.7143 pp` | `<= +5.0 pp` | PASS |
| **Failed inferences** | `0` | `0` | `0` | `0` | PASS |
| **CT2 empty where FP32 non-empty** | `â€”` | `0` | `0` | `0` | PASS |

**Overall predeclared acceptance (`passed_all_thresholds`):** **`false` (FAILED)**

### 5.3 Notable Individual-Recording Regressions

| Sample ID | Language | FP32 WER / CER | CT2 INT8 WER / CER | FP32 Elapsed | CT2 Elapsed |
| :---: | :---: | :---: | :---: | :---: | :---: |
| `1778` | `ta_in` | `0.7143` / `0.2973` | `0.8571` / `0.3243` | `363,591.1 ms` | `3,434.12 ms` |
| `1743` | `hi_in` | `0.4545` / `0.1526` | `0.7273` / `0.5703` | `17,306 ms` | `4,402 ms` |
| `1901` | `ta_in` | `0.3333` / `0.1010` | `0.5417` / `0.3535` | `13,246 ms` | `4,291 ms` |
| `1997` | `ta_in` | `0.7727` / `0.2570` | `0.7727` / `0.4860` | `17,744 ms` | `4,213 ms` |

### 5.4 Runtime Sensitivity Excluding Outlier Sample `1778`
- **All 30 recordings (batch wall time):** FP32 `632.6301 s` vs CT2 `109.5135 s` (`~5.78x`)
- **All 30 recordings (sum of per-clip `elapsed_ms`):** FP32 `621.66 s` vs CT2 `105.09 s`
- **Excluding Tamil sample `1778` (29 recordings, sum of `elapsed_ms`):** FP32 `258.07 s` vs CT2 `101.66 s` (**`2.54x`**)

The `1778` timing outlier substantially inflates the headline batch speedup; the underlying cause of the single-clip FP32 latency spike was not separately investigated and is reported solely as an observed measurement.

---

## 6. Reproducibility Reference Artifacts

All raw datasets, checkpoints, and JSON benchmark reports remain gitignored.

| Artifact (repo-relative) | Identifier / SHA-256 |
| :--- | :--- |
| `models/asr/checkpoints/latest/model.safetensors` | `B5FFEBB587B62C1E2F1C9994C71049960F5618D632C70DD9A128EF4EF2E25497` |
| `models/asr/checkpoints/ct2_int8/model.bin` | `3121C3BD85ADA8E55727966BE22745B9FFF03718597A9974C8E7F9A69B888559` |
| `models/test_samples/fleurs_eval_30/` manifest | `5FFCBBB031930D5806851373050950AD667FE78EFF948EAF815636C6285CC5DF` |
| `models/test_samples/m8c6g3c_controlled_whisper_benchmark.json` | Controlled FP32 vs PyTorch Dynamic INT8 (6 runs) |
| `models/test_samples/m8c6g5a_final_runtime_benchmark.json` | Controlled FP32 vs Torch-free CT2 INT8 (6 runs) |
| `models/test_samples/m8c6g5b_accuracy_benchmark.json` | Paired 30-clip FLEURS summary report |
| `models/test_samples/m8c6g5b_accuracy_predictions.jsonl` | Paired 60-transcription prediction records |

---

## 7. Forensic and Methodological Limitations

1. **Small evaluation set:** 30 recordings (`10` per language) cannot capture the full variance of real-world forensic audio.
2. **Dataset overlap unknown:** `google/fleurs` was used for comparative runtime testing, while the fine-tuned model's exact training split membership is recorded as `unknown_same_dataset_comparative`.
3. **Domain gap:** Read speech in FLEURS differs materially from noisy telephone, VoIP, or covert recordings typically encountered in digital forensics.
4. **High absolute HI/TA WER:** Baseline FP32 WER for Hindi (`54.38%`) and Tamil (`76.19%`) indicates that automated transcripts in these languages must be treated as fallible investigative aids requiring human verification.
5. **CER definition:** CER is computed over Unicode code points, which can penalize diacritic or combining-mark differences differently from grapheme clusters in Indic scripts.
6. **Confounded attribution:** Cross-runtime differences reflect both INT8 quantization and runtime/decoding implementation differences between Hugging Face Transformers and CTranslate2; error changes cannot be attributed solely to quantization.
