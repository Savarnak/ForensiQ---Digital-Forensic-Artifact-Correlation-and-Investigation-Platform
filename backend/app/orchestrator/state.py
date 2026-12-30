from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field, ConfigDict

class TaskStep(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    task_id: str
    task_type: str = "GENERAL"  # METADATA_EXTRACTION, OCR, ENTITY_EXTRACTION, EVIDENCE_SEARCH, TIMELINE_RECONSTRUCTION
    tool_name: str
    objective: str
    evidence_id: Optional[str] = None
    file_name: Optional[str] = None
    status: str = "PENDING"  # PENDING, COMPLETED, FAILED
    result: Optional[Dict[str, Any]] = None

    def __getitem__(self, item):
        return getattr(self, item)

    def get(self, item, default=None):
        return getattr(self, item, default)

class CaseState(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    case_id: str
    case_number: str
    case_profile: Optional[str] = None
    run_id: str = ""
    investigation_goal: str
    evidence_items: List[Dict[str, Any]] = Field(default_factory=list)
    parsed_windows_bundle: Optional[Dict[str, Any]] = None
    windows_intelligence: Optional[Dict[str, Any]] = None
    timeline_buckets: Dict[str, List[Dict[str, Any]]] = Field(default_factory=dict)
    llm_used: bool = False
    insufficient_evidence: bool = False
    tasks: List[TaskStep] = Field(default_factory=list)
    raw_findings: List[Dict[str, Any]] = Field(default_factory=list)
    standardized_findings: List[Dict[str, Any]] = Field(default_factory=list)
    knowledge_graph_nodes: List[Dict[str, Any]] = Field(default_factory=list)
    knowledge_graph_edges: List[Dict[str, Any]] = Field(default_factory=list)
    audio_observation_bundles: List[Dict[str, Any]] = Field(default_factory=list)
    audio_entity_mentions: List[Dict[str, Any]] = Field(default_factory=list)
    audio_absolute_timeline_events: List[Dict[str, Any]] = Field(default_factory=list)
    audio_relative_timelines: List[Dict[str, Any]] = Field(default_factory=list)
    audio_candidate_correlations: List[Dict[str, Any]] = Field(default_factory=list)
    audio_candidate_leads: List[Dict[str, Any]] = Field(default_factory=list)
    timeline_events: List[Dict[str, Any]] = Field(default_factory=list)
    undated_activity: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_gaps: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_contradictions: List[Dict[str, Any]] = Field(default_factory=list)
    detected_anomalies: List[Dict[str, Any]] = Field(default_factory=list)
    proposed_leads: List[Dict[str, Any]] = Field(default_factory=list)
    reconstructed_activities: List[Dict[str, Any]] = Field(default_factory=list)
    activity_chains: List[Dict[str, Any]] = Field(default_factory=list)
    investigative_hypotheses: List[Dict[str, Any]] = Field(default_factory=list)
    execution_logs: List[str] = Field(default_factory=list)
    agent_telemetry: List[Dict[str, Any]] = Field(default_factory=list)
    audit_events: List[Dict[str, Any]] = Field(default_factory=list)
    iteration_count: int = 0
    max_iterations: int = 2
    needs_additional_investigation: bool = False
    investigation_summary: str = ""
    error: Optional[str] = None
