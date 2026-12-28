"""
Registers the ForensiQ Audio Forensics capability into the global ToolRegistry
so the existing LangGraph orchestrator can discover it without breaking any existing tools.
"""
from __future__ import annotations

import time
from typing import List

from app.services.audio.audio_preprocessing import inspect_audio_file
from app.services.audio.asr_service import ASRService
from app.services.audio.diarization_service import DiarizationService
from app.services.audio.event_detection_service import EventDetectionService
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
        asr = ASRService.transcribe(file_path)
        diar = DiarizationService.diarize(file_path)
        events = EventDetectionService.classify(file_path)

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
