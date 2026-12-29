import time
import re
from typing import List
from app.tools.registry import BaseInvestigativeTool, ToolInputSchema, ToolOutputSchema, StandardizedFinding, register_tool


@register_tool()
class TimelineExtractor(BaseInvestigativeTool):
    name = "TimelineExtractor"
    description = "Parses timestamps, date expressions, chronological sequences, and event logs from evidence text to build timelines."
    supported_input_types = ["TEXT", "CHAT_LOG", "TIMELINE", "DOCUMENT", "LOG", "EVENT_LOG", "FILE", "CALL_LOG", "GPS_LOG"]
    capabilities = ["timeline_extraction", "temporal_analysis", "event_sequencing", "chronology"]

    DATE_PATTERNS = [
        r'\b\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?\b',
        r'\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* \d{1,2},? \d{4}(?: \d{1,2}:\d{2}(?::\d{2})?(?: ?[AP]M)?)?\b',
        r'\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\b',
        r'\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b',
        r'\b\d{1,2}/\d{1,2}/\d{4}\b',
    ]

    async def execute(self, input_data: ToolInputSchema) -> ToolOutputSchema:
        start_time = time.time()
        text = input_data.text_content or ""
        case_id = input_data.case_id
        evidence_id = input_data.evidence_id

        extracted_events = []
        seen = set()

        for line_num, line in enumerate(text.splitlines(), start=1):
            line_str = line.strip()
            if not line_str:
                continue
            matched_spans = []
            for pattern in self.DATE_PATTERNS:
                for m in re.finditer(pattern, line_str, re.IGNORECASE):
                    start, end = m.span()
                    if any(not (end <= s or start >= e) for s, e in matched_spans):
                        continue
                    matched_spans.append((start, end))
                    ts = m.group(0)
                    key = (line_num, ts)
                    if key not in seen:
                        seen.add(key)
                        extracted_events.append({
                            "timestamp": ts,
                            "line_number": line_num,
                            "context": line_str[:240],
                        })

        findings: List[StandardizedFinding] = []
        for event in extracted_events:
            findings.append(StandardizedFinding(
                case_id=case_id,
                evidence_id=evidence_id,
                finding_type="TIMELINE_EVENT",
                entity_type="DATETIME",
                entity=event["timestamp"],
                attribute="event_timestamp",
                value=event,
                confidence=0.90,
                source_tool=self.name,
                supporting_evidence={
                    "line_reference": f"Line {event['line_number']}",
                    "context_snippet": event["context"],
                },
            ))

        return ToolOutputSchema(
            tool_name=self.name,
            success=True,
            findings_extracted=len(findings),
            data={
                "events_count": len(findings),
                "timeline_events": [f.value for f in findings],
            },
            findings=findings,
            execution_time_ms=(time.time() - start_time) * 1000,
        )
