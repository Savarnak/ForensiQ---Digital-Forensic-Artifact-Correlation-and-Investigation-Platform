"""
Isolated unit tests for Case 004 (SCHARDT) read-only evidence manifest generator.
Uses synthetic tmp_path fixtures only — never reads real evidence or modifies databases.
"""
import json
from pathlib import Path
import pytest

from scripts.prepare_case004_manifest import (
    CASE_003_NUMBER,
    CASE_003_UUID,
    IE_INDEX_DAT_MAGIC,
    LNK_CLSID,
    LNK_MAGIC,
    OE_DBX_MAGIC,
    PCAP_LE_MAGIC,
    REGF_MAGIC,
    build_case004_manifest,
    classify_artifact,
    deterministic_evidence_id,
    load_or_create_case_identity,
    parse_schardt_log,
)


def test_case_identity_persistence_and_case003_guard(tmp_path: Path):
    id_file = tmp_path / "case004_identity.json"
    first = load_or_create_case_identity(id_file)
    second = load_or_create_case_identity(id_file)
    assert first == second
    assert first["case_id"] != CASE_003_UUID
    assert first["case_number"] == "CASE-2004-NIST-SCHARDT-004"

    bad_file = tmp_path / "bad_id.json"
    bad_file.write_text(json.dumps({"case_id": CASE_003_UUID, "case_number": "CASE-X"}), encoding="utf-8")
    with pytest.raises(ValueError, match="Case 003"):
        load_or_create_case_identity(bad_file)

    with pytest.raises(ValueError, match="Case 003"):
        load_or_create_case_identity(tmp_path / "bad2.json", case_number=CASE_003_NUMBER)


def test_signature_based_classification_rules():
    # Valid LNK
    lnk = classify_artifact("Recent/doc.lnk", "doc.lnk", 128, LNK_MAGIC + LNK_CLSID + b"\x00" * 16)
    assert lnk["detected_type"] == "WINDOWS_LNK"
    assert lnk["is_binary"] is True
    assert lnk["processing_status"] == "SUPPORTED_PLANNED_PHASE3"

    # Malformed LNK
    bad_lnk = classify_artifact("Recent/bad.lnk", "bad.lnk", 32, b"NOT_AN_LNK")
    assert bad_lnk["processing_status"] == "MALFORMED"

    # Classic LE PCAP v2.4 Ethernet (extensionless 'interception')
    import struct
    pcap_hdr = PCAP_LE_MAGIC + struct.pack("<HHiiii", 2, 4, 0, 0, 65535, 1)
    pcap = classify_artifact("interception", "interception", 173372, pcap_hdr)
    assert pcap["detected_type"] == "PCAP_CAPTURE"
    assert pcap["extra_metadata"]["pcap_header"]["version"] == "2.4"
    assert pcap["extra_metadata"]["pcap_header"]["linktype_name"] == "ETHERNET"

    # Registry hive vs transaction log
    reg = classify_artifact("NTUSER.DAT", "NTUSER.DAT", 262144, REGF_MAGIC + b"\x00" * 32)
    assert reg["detected_type"] == "WINDOWS_REGISTRY_HIVE"
    assert reg["processing_status"] == "SUPPORTED_PLANNED_PHASE4"
    reg_log = classify_artifact("ntuser.dat.LOG", "ntuser.dat.LOG", 1024, REGF_MAGIC + b"\x00" * 32)
    assert reg_log["detected_type"] == "WINDOWS_REGISTRY_TX_LOG"
    assert reg_log["artifact_role"] == "SYSTEM_REGISTRY_RECOVERY_LOG"

    # HTML disguised as .gif => SIGNATURE_MISMATCH (not confirmed malformed binary)
    fake_gif = classify_artifact("Content.IE5/fpcount[1].gif", "fpcount[1].gif", 737, b"<!DOCTYPE HTML><html></html>")
    assert fake_gif["detected_type"] == "SIGNATURE_MISMATCH_HTML_AS_IMAGE"
    assert fake_gif["processing_status"] == "SIGNATURE_MISMATCH"

    # IE index.dat
    idat = classify_artifact("Cookies/index.dat", "index.dat", 32768, IE_INDEX_DAT_MAGIC + b" 5.2\x00")
    assert idat["detected_type"] == "IE_INDEX_DAT"

    # Outlook Express DBX
    dbx = classify_artifact("Inbox.dbx", "Inbox.dbx", 65536, OE_DBX_MAGIC + b"\x00" * 32)
    assert dbx["detected_type"] == "OUTLOOK_EXPRESS_DBX"

    # Executable PE quarantine
    exe = classify_artifact("mirc.exe", "mirc.exe", 1024, b"MZ\x90\x00" + b"\x00" * 32)
    assert exe["artifact_role"] == "EXECUTABLE_QUARANTINED"
    assert exe["processing_status"] == "QUARANTINED_METADATA_ONLY"
    assert exe["is_executable"] is True

    # Trivial 58-byte Sound Recorder WAV template
    wav_hdr = b"RIFF\x32\x00\x00\x00WAVEfmt " + b"\x00" * 42
    wav = classify_artifact("Templates/sndrec.wav", "sndrec.wav", 58, wav_hdr)
    assert wav["artifact_role"] == "TRIVIAL_AUDIO_TEMPLATE"
    assert wav["processing_status"] == "SKIPPED_TRIVIAL_TEMPLATE"
    assert wav["extra_metadata"]["is_meaningful_audio"] is False

    # Browser cache image marked UNCLASSIFIED (not suspicious)
    gif = classify_artifact(
        "Local Settings/Temporary Internet Files/Content.IE5/ABCD/ad[1].gif",
        "ad[1].gif",
        512,
        b"GIF89a" + b"\x00" * 20,
    )
    assert gif["detected_type"] == "IMAGE_GIF"
    assert gif["artifact_role"] == "BROWSER_CACHE_IMAGE"
    assert gif["relevance_classification"] == "UNCLASSIFIED_CACHE"

    # mIRC log
    mirc = classify_artifact("logs/#chan.log", "#chan.log", 256, b"Session Start: Wed Sep 08 16:08:25 2004\r\n")
    assert mirc["detected_type"] == "MIRC_LOG"
    assert mirc["processing_status"] == "SUPPORTED_PLANNED_PHASE3"


def test_manifest_repeatability_duplicates_and_md5_verification(tmp_path: Path):
    import hashlib

    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    seg_bytes = b"SCHARDT_SEGMENT_TEST_BYTES"
    seg_md5 = hashlib.md5(seg_bytes).hexdigest().upper()
    spaced_md5 = " ".join(seg_md5[i : i + 8] for i in range(0, 32, 8))
    (raw_dir / "SCHARDT.001").write_bytes(seg_bytes)
    (raw_dir / "SCHARDT.LOG").write_text(
        f"""
*       FORENSIC MD5     Serial No.: 50527  Software: V1.77    *
*  Operating Mode: DD Img(650M)      Address Mode: LBA                 *
*  Verify        : MD5-File              Speed   : UDMA-2              *
*  Drive Model: TEST-SRC *
*       Serial: SRC123 *
*       100        15       63          1000            1.0 GB    *
* SCHARDT.001: From: 0, To: 100, Size: 100, MD5 Value:
* ...{spaced_md5}...
""",
        encoding="latin-1",
    )

    ext1 = tmp_path / "ext1"
    ext2 = tmp_path / "ext2"
    ext1.mkdir()
    ext2.mkdir()
    dup_content = b"Session Start: Wed Sep 08 16:08:25 2004\nhello world\n"
    (ext1 / "chan.log").write_bytes(dup_content)
    (ext2 / "chan_copy.log").write_bytes(dup_content)
    (ext1 / "unknown_bin").write_bytes(b"\x01\x02\x00\x03\x04")

    identity = load_or_create_case_identity(tmp_path / "id.json")
    m1 = build_case004_manifest(
        identity,
        raw_image_dir=raw_dir,
        extracted_sources=[("GROUP_A", ext1), ("GROUP_B", ext2)],
    )
    m2 = build_case004_manifest(
        identity,
        raw_image_dir=raw_dir,
        extracted_sources=[("GROUP_A", ext1), ("GROUP_B", ext2)],
    )

    # Identical fingerprint & deterministic evidence IDs
    assert m1["manifest_integrity"]["manifest_fingerprint_sha256"] == m2["manifest_integrity"]["manifest_fingerprint_sha256"]
    assert deterministic_evidence_id(identity["case_id"], "GROUP_A", "chan.log") == m1["extracted_artifacts"][0]["evidence_id"]

    # Raw segment MD5 verified
    assert m1["raw_disk_image_segments"][0]["md5_verification_status"] == "MATCH"
    assert m1["raw_disk_image_segments"][0]["immutable_original"] is True
    assert m1["acquisition_provenance"]["source_drive"]["model"] == "TEST-SRC"
    assert m1["acquisition_provenance"]["operating_mode"] == "DD Img(650M)"

    # Both duplicate references preserved, only first marked as independent corroboration source!
    assert m1["duplicate_content_report"]["total_duplicate_groups"] == 1
    assert m1["duplicate_content_report"]["total_files_in_duplicate_groups"] == 2
    assert len(m1["extracted_artifacts"]) == 3
    dup_refs = m1["duplicate_content_report"]["groups"][0]["references"]
    assert sum(1 for r in dup_refs if r["is_independent_corroboration_source"]) == 1

    # Unsupported extensionless binary explicitly recorded
    assert len(m1["unsupported_artifacts"]) == 1
    assert m1["unsupported_artifacts"][0]["relative_path"] == "unknown_bin"


def test_parse_schardt_log_flags_duplicate_expected_md5(tmp_path: Path):
    log_file = tmp_path / "SCHARDT.LOG"
    log_file.write_text(
        """
* SCHARDT.006: From: 6506240, To: 7895987, Size: 1301248, MD5 Value:
* ...99511901 DA2DEA77 2005B5D0 D764E750...
* SCHARDT.007: From: 7807488, To: 9197235, Size: 1301248, MD5 Value:
* ...99511901 DA2DEA77 2005B5D0 D764E750...
""",
        encoding="latin-1",
    )
    parsed = parse_schardt_log(log_file)
    assert len(parsed["segments_in_log"]) == 2
    assert any("identical expected MD5" in n for n in parsed["acquisition_notes"])
