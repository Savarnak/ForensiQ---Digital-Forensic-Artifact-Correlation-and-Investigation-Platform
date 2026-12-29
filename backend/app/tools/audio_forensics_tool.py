"""
Registers the ForensiQ Audio Forensics capability into the global ToolRegistry
so the existing LangGraph orchestrator can discover it without breaking any existing tools.
"""
from __future__ import annotations

import time
from typing import List

from app.core.config import settings
from app.services.audio.audio_preprocessing import inspect_audio_file
from app.tools.registry import (
    BaseInvestigativeTool,
    StandardizedFinding,
    ToolInputSchema,
    ToolOutputSchema,
    register_tool,
)


@register_tool()
class AudioForensicsTool(BaseInvestigativeTool):
    name = "AudioForensicsTool"
    description = (
        "Performs forensic audio inspection, multilingual ASR, anonymous speaker diarization, "
        "and acoustic sound-event pattern detection on audio evidence artifacts."
    )
    supported_input_types: List[str] = ["AUDIO"]
    capabilities: List[str] = [
        "audio_forensics",
        "speech_recognition",
        "speaker_diarization",
        "audio_event_detection",
    ]

    async def execute(self, input_data: ToolInputSchema) -> ToolOutputSchema:
        t0 = time.time()
        file_path = input_data.file_path
        if not file_path:
            return ToolOutputSchema(
                tool_name=self.name,
                success=False,
                findings_extracted=0,
                error_message="No audio file_path provided.",
                execution_time_ms=(time.time() - t0) * 1000,
            )

        meta = inspect_audio_file(file_path)
        if not settings.AUDIO_SUBPROCESS_INTEGRATION_ENABLED:
            asr: dict = {"status": "UNAVAILABLE", "full_transcript": ""}
            diar: dict = {"status": "UNAVAILABLE", "segments": []}
            events: dict = {"status": "UNAVAILABLE", "events": []}
        else:
            asr = {"status": "UNAVAILABLE", "full_transcript": "", "warning": "Use AudioAnalysisPipeline subprocess orchestrator."}
            diar = {"status": "UNAVAILABLE", "segments": [], "warning": "Use AudioAnalysisPipeline subprocess orchestrator."}
            events = {"status": "UNAVAILABLE", "events": [], "warning": "Use AudioAnalysisPipeline subprocess orchestrator."}

        findings: List[StandardizedFinding] = [
            StandardizedFinding(
                case_id=input_data.case_id,
                evidence_id=input_data.evidence_id,
                finding_type="AUDIO_METADATA",
                entity_type="AUDIO_FILE",
                entity=file_path,
                attribute="audio_properties",
                value=meta,
                confidence=1.0,
                source_tool=self.name,
            )
        ]

        if asr.get("full_transcript"):
            findings.append(
                StandardizedFinding(
                    case_id=input_data.case_id,
                    evidence_id=input_data.evidence_id,
                    finding_type="AUDIO_TRANSCRIPT",
                    entity_type="TRANSCRIPT",
                    entity=asr.get("detected_language") or "unknown",
                    attribute="full_transcript",
                    value=asr.get("full_transcript"),
                    confidence=0.8,
                    source_tool=self.name,
                )
            )

        return ToolOutputSchema(
            tool_name=self.name,
            success=True,
            findings_extracted=len(findings),
            data={
                "audio_metadata": meta,
                "asr": asr,
                "diarization": diar,
                "events": events,
            },
            findings=findings,
            execution_time_ms=(time.time() - t0) * 1000,
        )
