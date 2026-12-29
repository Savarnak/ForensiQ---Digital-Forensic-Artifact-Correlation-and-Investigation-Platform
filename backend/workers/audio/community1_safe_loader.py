"""
M8C.6F.4 — Production-oriented Safetensors-only Community-1 model & pipeline loader.

Security guarantees:
- Standalone module (zero FastAPI, Pydantic, SQLAlchemy, DB, or S3 imports).
- Loads neural network weights EXCLUSIVELY via safetensors.torch.load_file.
- Parses metadata EXCLUSIVELY via JSON.
- Verifies conversion_manifest.json, both Safetensors weights (pinned SHA-256),
  both metadata JSON files, and both numeric PLDA NPZ files (allow_pickle=False
  + expected array names, shapes, numeric dtypes, and finite values).
- Uses explicit trusted architecture imports (no dynamic import_module).
- Calls model.build() and enforces model.load_state_dict(..., strict=True).
- Injects reconstructed Model and PLDA objects directly into SpeakerDiarization.
- NEVER calls torch.load, pickle.load, Model.from_pretrained, PLDA.from_pretrained,
  Pipeline.from_pretrained, legacy Pyannote 3.1, or SpeechBrain fallbacks.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Optional

REPO_ID = "pyannote/speaker-diarization-community-1"
PINNED_REVISION = "3533c8cf8e369892e6b79ff1bf80f7b0286a54ee"

PINNED_SEGMENTATION_SHA256 = "51090ADEA8A55E947568C49C119BDB348357D9C27E21815D0B92B9B6DEAA5C66"
PINNED_EMBEDDING_SHA256 = "F71B678AFC0E34B69B4992482D4B2DDE98AAC4D125332E366DB593B1F5BE2F96"

EXPECTED_NUMERIC_ASSETS: Dict[str, Dict[str, Any]] = {
    "config.yaml": {
        "size_bytes": 444,
        "sha256": "5CE2BFA9A938DC132CEC1172592D65173CBB8F444EA1E4133F10F9391DE155BE",
    },
    "plda/plda.npz": {
        "size_bytes": 133852,
        "sha256": "9B77BCD840692710DD3496F62ECFEED8D8E5F002FD991B785079B244EAB7D255",
        "arrays": {
            "mu": (128,),
            "tr": (128, 128),
            "psi": (128,),
        },
    },
    "plda/xvec_transform.npz": {
        "size_bytes": 134376,
        "sha256": "325F1CE8E48F7E55E9C8AA47E05D2766B7C48C4B25B8DE8DD751E7A4CC5FBE8F",
        "arrays": {
            "mean1": (256,),
            "mean2": (128,),
            "lda": (256, 128),
        },
    },
}

ALLOWLISTED_COMPONENTS: Dict[str, Dict[str, Any]] = {
    "segmentation": {
        "arch": ("pyannote.audio.models.segmentation.PyanNet", "PyanNet"),
        "pinned_weight_sha256": PINNED_SEGMENTATION_SHA256,
        "allowed_ctor_params": frozenset(
            {"sincnet", "lstm", "linear", "sample_rate", "num_channels"}
        ),
    },
    "embedding": {
        "arch": ("pyannote.audio.models.embedding.wespeaker", "WeSpeakerResNet34"),
        "pinned_weight_sha256": PINNED_EMBEDDING_SHA256,
        "allowed_ctor_params": frozenset(
            {
                "sample_rate",
                "num_channels",
                "num_mel_bins",
                "frame_length",
                "frame_shift",
                "dither",
                "window_type",
                "use_energy",
            }
        ),
    },
}

ALLOWED_METADATA_KEYS = frozenset(
    {
        "source_repo",
        "source_revision",
        "license",
        "attribution",
        "component",
        "architecture",
        "constructor_kwargs",
        "ignored_hyper_parameter_keys",
        "specifications",
        "source_versions",
        "tensor_count",
        "parameter_count",
        "tensor_bytes",
    }
)

OFFICIAL_PIPELINE_PARAMS: Dict[str, Dict[str, float]] = {
    "segmentation": {"min_duration_off": 0.0},
    "clustering": {"threshold": 0.6, "Fa": 0.07, "Fb": 0.8},
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _verify_file(path: Path, expected_sha256: str, expected_size: Optional[int] = None) -> str:
    if not path.is_file():
        raise FileNotFoundError(f"Required asset missing: {path}")
    if expected_size is not None and path.stat().st_size != expected_size:
        raise RuntimeError(
            f"Size mismatch for {path.name}: actual={path.stat().st_size} expected={expected_size}"
        )
    actual = sha256_file(path)
    if actual != expected_sha256.upper():
        raise RuntimeError(
            f"SHA-256 mismatch for {path.name}: actual={actual} expected={expected_sha256.upper()}"
        )
    return actual


def verify_and_load_conversion_manifest(
    safe_dir: Path,
    expected_manifest_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    manifest_path = safe_dir / "conversion_manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"conversion_manifest.json missing: {manifest_path}")
    if expected_manifest_sha256 is not None:
        _verify_file(manifest_path, expected_manifest_sha256)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("conversion_manifest.json root must be a JSON object.")
    if manifest.get("all_validations_passed") is not True:
        raise RuntimeError("conversion_manifest.json does not report all_validations_passed=True.")
    if manifest.get("source_repo") != REPO_ID or manifest.get("source_revision") != PINNED_REVISION:
        raise RuntimeError("conversion_manifest.json provenance mismatch.")
    return manifest


def validate_plda_npz_arrays(npz_path: Path, expected_arrays: Dict[str, tuple]) -> None:
    import numpy as np

    with np.load(str(npz_path), allow_pickle=False) as data:
        actual_names = set(data.files)
        expected_names = set(expected_arrays.keys())
        if actual_names != expected_names:
            raise RuntimeError(
                f"PLDA NPZ array names mismatch in {npz_path.name}: "
                f"actual={sorted(actual_names)} expected={sorted(expected_names)}"
            )
        for arr_name, exp_shape in expected_arrays.items():
            arr = data[arr_name]
            if arr.dtype.hasobject or arr.dtype.kind not in ("f", "i", "u"):
                raise RuntimeError(f"Disallowed dtype {arr.dtype} in {npz_path.name}:{arr_name}")
            if tuple(arr.shape) != tuple(exp_shape):
                raise RuntimeError(
                    f"Shape mismatch in {npz_path.name}:{arr_name}: "
                    f"actual={arr.shape} expected={exp_shape}"
                )
            if arr.dtype.kind == "f" and not np.isfinite(arr).all():
                raise RuntimeError(f"Non-finite values in {npz_path.name}:{arr_name}")


def _reconstruct_specifications(spec_dict: Dict[str, Any]):
    from pyannote.audio.core.task import Problem, Resolution, Specifications

    if not isinstance(spec_dict, dict):
        raise TypeError("specifications metadata must be a JSON object.")
    required = {"problem", "resolution", "duration"}
    missing = required - set(spec_dict.keys())
    if missing:
        raise KeyError(f"Missing required specifications fields: {sorted(missing)}")
    allowed = {
        "problem",
        "resolution",
        "duration",
        "min_duration",
        "warm_up",
        "classes",
        "powerset_max_classes",
        "permutation_invariant",
    }
    unexpected = set(spec_dict.keys()) - allowed
    if unexpected:
        raise ValueError(f"Unexpected specifications fields: {sorted(unexpected)}")

    problem = Problem(int(spec_dict["problem"]["value"]))
    if problem.name != spec_dict["problem"]["name"]:
        raise ValueError(f"Problem enum mismatch: {spec_dict['problem']}")
    resolution = Resolution(int(spec_dict["resolution"]["value"]))
    if resolution.name != spec_dict["resolution"]["name"]:
        raise ValueError(f"Resolution enum mismatch: {spec_dict['resolution']}")

    warm_up_raw = spec_dict.get("warm_up")
    warm_up = (float(warm_up_raw[0]), float(warm_up_raw[1])) if warm_up_raw is not None else None
    classes_raw = spec_dict.get("classes")
    classes = [str(c) for c in classes_raw] if classes_raw is not None else None

    return Specifications(
        problem=problem,
        resolution=resolution,
        duration=float(spec_dict["duration"]),
        min_duration=(
            float(spec_dict["min_duration"]) if spec_dict.get("min_duration") is not None else None
        ),
        warm_up=warm_up,
        classes=classes,
        powerset_max_classes=(
            int(spec_dict["powerset_max_classes"])
            if spec_dict.get("powerset_max_classes") is not None
            else None
        ),
        permutation_invariant=bool(spec_dict.get("permutation_invariant", False)),
    )


def load_safe_component(component_name: str, safe_dir: Path, manifest: Dict[str, Any]):
    import torch
    from pyannote.audio.models.embedding.wespeaker import WeSpeakerResNet34
    from pyannote.audio.models.segmentation import PyanNet
    from safetensors.torch import load_file as safetensors_load_file

    spec = ALLOWLISTED_COMPONENTS[component_name]
    comp_info = manifest.get("components", {}).get(component_name)
    if not isinstance(comp_info, dict):
        raise KeyError(f"Component {component_name!r} missing from conversion_manifest.json")

    sf_path = safe_dir / comp_info["output_safetensors_rel"]
    meta_path = safe_dir / comp_info["output_metadata_rel"]

    # Verify against both manifest AND pinned weight SHA-256
    actual_wsha = _verify_file(
        sf_path,
        comp_info["output_safetensors_sha256"],
        comp_info.get("output_safetensors_size_bytes"),
    )
    if actual_wsha != spec["pinned_weight_sha256"].upper():
        raise RuntimeError(f"Pinned weight SHA-256 mismatch for {component_name}.")
    _verify_file(meta_path, comp_info["output_metadata_sha256"])

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    unexpected_meta = set(meta.keys()) - ALLOWED_METADATA_KEYS
    if unexpected_meta:
        raise ValueError(f"Unexpected metadata keys in {component_name}: {sorted(unexpected_meta)}")
    if meta.get("source_repo") != REPO_ID or meta.get("source_revision") != PINNED_REVISION:
        raise RuntimeError(f"Unexpected provenance in {component_name} metadata.")

    arch = meta.get("architecture", {})
    arch_tuple = (arch.get("module"), arch.get("class"))
    if arch_tuple != spec["arch"]:
        raise RuntimeError(
            f"Unsupported architecture for {component_name}: {arch_tuple} (expected {spec['arch']})"
        )

    ctor_kwargs = meta.get("constructor_kwargs", {})
    if not isinstance(ctor_kwargs, dict):
        raise TypeError(f"constructor_kwargs for {component_name} must be a dict.")
    bad_params = set(ctor_kwargs.keys()) - spec["allowed_ctor_params"]
    if bad_params:
        raise ValueError(f"Disallowed constructor kwargs for {component_name}: {sorted(bad_params)}")

    specs = _reconstruct_specifications(meta["specifications"])
    registry = {
        ("pyannote.audio.models.segmentation.PyanNet", "PyanNet"): PyanNet,
        ("pyannote.audio.models.embedding.wespeaker", "WeSpeakerResNet34"): WeSpeakerResNet34,
    }
    model = registry[arch_tuple](**ctor_kwargs)
    model.specifications = specs
    model.build()

    state_dict = safetensors_load_file(str(sf_path), device="cpu")
    if len(state_dict) != int(meta["tensor_count"]):
        raise RuntimeError(
            f"Tensor count mismatch for {component_name}: "
            f"loaded={len(state_dict)} metadata={meta['tensor_count']}"
        )

    load_res = model.load_state_dict(state_dict, strict=True)
    if load_res.missing_keys or load_res.unexpected_keys:
        raise RuntimeError(
            f"strict=True load mismatch for {component_name}: "
            f"missing={load_res.missing_keys}, unexpected={load_res.unexpected_keys}"
        )

    model.eval()
    model.to(torch.device("cpu"))
    return model


def verify_and_load_plda(orig_dir: Path):
    from pyannote.audio.core.plda import PLDA

    for rel, info in EXPECTED_NUMERIC_ASSETS.items():
        asset_path = orig_dir / rel
        _verify_file(asset_path, info["sha256"], info["size_bytes"])
        if "arrays" in info:
            validate_plda_npz_arrays(asset_path, info["arrays"])

    return PLDA(
        transform_npz=str(orig_dir / "plda" / "xvec_transform.npz"),
        plda_npz=str(orig_dir / "plda" / "plda.npz"),
        lda_dimension=128,
    )


def build_community1_safe_pipeline(
    safe_dir: Path,
    orig_dir: Path,
    *,
    expected_manifest_sha256: Optional[str] = None,
    segmentation_batch_size: int = 2,
    embedding_batch_size: int = 2,
    min_duration_off: float = 0.0,
):
    import torch
    from pyannote.audio.pipelines import SpeakerDiarization

    manifest = verify_and_load_conversion_manifest(safe_dir, expected_manifest_sha256)
    seg_model = load_safe_component("segmentation", safe_dir, manifest)
    emb_model = load_safe_component("embedding", safe_dir, manifest)
    plda_obj = verify_and_load_plda(orig_dir)

    pipeline = SpeakerDiarization(
        legacy=False,
        segmentation=seg_model,
        embedding=emb_model,
        embedding_exclude_overlap=True,
        plda=plda_obj,
        clustering="VBxClustering",
        segmentation_batch_size=segmentation_batch_size,
        embedding_batch_size=embedding_batch_size,
    )
    params = {
        "segmentation": {"min_duration_off": float(min_duration_off)},
        "clustering": dict(OFFICIAL_PIPELINE_PARAMS["clustering"]),
    }
    pipeline.instantiate(params)
    pipeline.to(torch.device("cpu"))
    return pipeline
