"""
Windows Forensic Artifact Parser Tool (Phase 5).

Registered in global ToolRegistry so LangGraph PlannerAgent and EvidenceAnalysisAgent
can invoke case-aware, binary-safe Windows parsing through the existing tool contract.
"""
from __future__ import annotations

import time
from typing import List

from app.parsers.dispatcher import CASE_PROFILE_WINDOWS_004, CaseAwareForensicDispatcher
from app.tools.registry import (
    BaseInvestigativeTool,
    StandardizedFinding,
    ToolInputSchema,
    ToolOutputSchema,
    register_tool,
)


@register_tool()
class WindowsArtifactParserTool(BaseInvestigativeTool):
    name = "WindowsArtifactParserTool"
    description = (
        "Dispatches binary-safe, signature-first Windows forensic parsers "
        "(LNK, mIRC, PCAP, Registry, IE index.dat, Outlook Express DBX, IE cookies, INI/URL/bookmarks)."
    )
    supported_input_types = [
        "WINDOWS_LNK", "MIRC_LOG", "PCAP_CAPTURE", "WINDOWS_REGISTRY_HIVE",
        "WINDOWS_REGISTRY_TX_LOG", "IE_INDEX_DAT", "OUTLOOK_EXPRESS_DBX",
        "IE_COOKIE_TEXT", "INI_CONFIG", "INTERNET_SHORTCUT_URL", "BOOKMARK_FILE",
    ]
    capabilities = [
        "windows_artifact_parsing",
        "binary_forensics",
        "registry_parsing",
        "browser_forensics",
        "network_capture",
        "email_store_parsing",
    ]

    async def execute(self, input_data: ToolInputSchema) -> ToolOutputSchema:
        start_time = time.time()
        params = input_data.parameters or {}
        file_path = input_data.file_path
        if not file_path:
            return ToolOutputSchema(
                tool_name=self.name,
                success=False,
                findings_extracted=0,
                error_message="Missing file_path for WindowsArtifactParserTool.",
                execution_time_ms=(time.time() - start_time) * 1000,
            )

        res = CaseAwareForensicDispatcher.dispatch_local_file(
            file_path,
            case_profile=params.get("case_profile", CASE_PROFILE_WINDOWS_004),
            case_id=input_data.case_id,
            evidence_id=input_data.evidence_id,
            file_name=params.get("file_name"),
            source_path=params.get("source_path") or file_path,
            expected_sha256=params.get("expected_sha256"),
            allowed_roots=params.get("allowed_roots"),
            is_duplicate_source=bool(params.get("is_duplicate_source", False)),
            is_independent_corroboration_source=bool(params.get("is_independent_corroboration_source", True)),
        )

        records = res.get("records") or []
        findings: List[StandardizedFinding] = [
            StandardizedFinding(
                case_id=input_data.case_id,
                evidence_id=input_data.evidence_id,
                finding_type=rec.get("record_type", "WINDOWS_ARTIFACT_RECORD"),
                entity_type=res.get("artifact_type", "WINDOWS_ARTIFACT"),
                entity=rec.get("source_reference"),
                attribute="parsed_record",
                value=rec.get("parsed_fields") or {},
                confidence=1.0,
                source_tool=self.name,
                supporting_evidence=rec.get("provenance") or {},
            )
            for rec in records[:250]  # Bound tool output size; full bundle stays cached in adapter
        ]

        ok = res.get("status") in (
            "PARSED", "PARSED_WITH_WARNINGS", "PARTIAL", "EMPTY",
            "QUARANTINED_EXECUTABLE", "TRIVIAL_TEMPLATE", "SIGNATURE_MISMATCH",
            "DEFERRED_MULTIMODAL", "UNSUPPORTED",
        )
        return ToolOutputSchema(
            tool_name=self.name,
            success=ok,
            findings_extracted=len(records),
            data={
                "status": res.get("status"),
                "artifact_type": res.get("artifact_type"),
                "parser_key": res.get("parser_key"),
                "records_count": len(records),
                "summary": res.get("summary") or {},
                "warnings": res.get("warnings") or [],
            },
            findings=findings,
            error_message=None if ok else f"Parser status: {res.get('status')}",
            execution_time_ms=(time.time() - start_time) * 1000,
        )
