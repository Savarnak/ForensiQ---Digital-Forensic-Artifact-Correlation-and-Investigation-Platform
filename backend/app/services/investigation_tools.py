"""
Phase 8D, Milestone 4B — Bounded, Read-Only Investigation Tools.

Implements all 7 case-isolated, read-only adaptive evidence retrieval tools:
1. get_activity_by_id
2. get_relationship_by_id
3. get_evidence_metadata
4. search_normalized_records
5. search_timeline
6. retrieve_approved_communication_excerpt
7. get_related_activities

Enforces strict tool-call budget, case isolation, bounded output counts,
and secret redaction. Zero SQL, shell, filesystem, or network access.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.services.llm_reasoning import redact_secrets, wrap_untrusted_excerpt


class BoundedInvestigationToolbox:
    """Case-isolated, read-only evidence retrieval toolbox with call budget."""

    def __init__(
        self,
        *,
        case_id: str,
        activities: Optional[List[Dict[str, Any]]] = None,
        relationships: Optional[List[Dict[str, Any]]] = None,
        evidence_metadata: Optional[List[Dict[str, Any]]] = None,
        timeline_events: Optional[List[Dict[str, Any]]] = None,
        approved_excerpts: Optional[Dict[str, str]] = None,
        max_tool_calls: int = 6,
    ) -> None:
        self.case_id = case_id
        self.max_tool_calls = max_tool_calls
        self.calls_used = 0
        self.call_log: List[Dict[str, Any]] = []

        self._activities = {
            str(a["activity_id"]): a
            for a in (activities or [])
            if a.get("case_id") == case_id and a.get("activity_id")
        }
        self._relationships = {
            str(r["relationship_id"]): r
            for r in (relationships or [])
            if r.get("case_id") == case_id and r.get("relationship_id")
        }
        self._evidence = {
            str(e.get("evidence_id") or e.get("id")): e
            for e in (evidence_metadata or [])
            if (e.get("case_id") in (None, case_id)) and (e.get("evidence_id") or e.get("id"))
        }
        self._timeline = [t for t in (timeline_events or []) if t.get("case_id") in (None, case_id)]
        self._excerpts = approved_excerpts or {}

    def _consume(self, tool_name: str, arg_summary: str) -> Optional[Dict[str, Any]]:
        if self.calls_used >= self.max_tool_calls:
            self.call_log.append({"tool": tool_name, "arg": arg_summary, "status": "BUDGET_EXCEEDED"})
            return {"error": "TOOL_CALL_BUDGET_EXCEEDED", "max_tool_calls": self.max_tool_calls}
        self.calls_used += 1
        self.call_log.append({"tool": tool_name, "arg": arg_summary, "status": "OK"})
        return None

    def get_activity_by_id(self, activity_id: str) -> Dict[str, Any]:
        err = self._consume("get_activity_by_id", activity_id)
        if err:
            return err
        item = self._activities.get(str(activity_id))
        return {"found": bool(item), "activity": item} if item else {"found": False, "activity": None}

    def get_relationship_by_id(self, relationship_id: str) -> Dict[str, Any]:
        err = self._consume("get_relationship_by_id", relationship_id)
        if err:
            return err
        item = self._relationships.get(str(relationship_id))
        return {"found": bool(item), "relationship": item} if item else {"found": False, "relationship": None}

    def get_evidence_metadata(self, evidence_id: str) -> Dict[str, Any]:
        err = self._consume("get_evidence_metadata", evidence_id)
        if err:
            return err
        item = self._evidence.get(str(evidence_id))
        if not item:
            return {"found": False, "metadata": None}
        # Allow-list safe metadata fields only (never raw file bytes or credentials)
        return {
            "found": True,
            "metadata": {
                "evidence_id": item.get("evidence_id") or item.get("id"),
                "file_name": item.get("file_name") or item.get("extracted_filename"),
                "artifact_type": item.get("artifact_type") or item.get("artifact_classification"),
                "sha256": item.get("sha256"),
                "file_size_bytes": item.get("file_size_bytes"),
            },
        }

    def search_normalized_records(self, query: str, limit: int = 10) -> Dict[str, Any]:
        q = (query or "").strip().lower()
        err = self._consume("search_normalized_records", q[:60])
        if err:
            return err
        limit = max(1, min(int(limit), 20))
        hits = []
        for a in self._activities.values():
            hay = f"{a.get('activity_category')} {a.get('application_or_object')} {a.get('action')} {a.get('target')}".lower()
            if q and q in hay:
                hits.append({
                    "activity_id": a.get("activity_id"),
                    "category": a.get("activity_category"),
                    "object": a.get("application_or_object"),
                    "timestamp": a.get("normalized_timestamp") or a.get("original_timestamp"),
                })
                if len(hits) >= limit:
                    break
        return {"query": q, "count": len(hits), "results": hits}

    def search_timeline(self, query: str, limit: int = 10) -> Dict[str, Any]:
        q = (query or "").strip().lower()
        err = self._consume("search_timeline", q[:60])
        if err:
            return err
        limit = max(1, min(int(limit), 20))
        hits = []
        for t in self._timeline:
            desc = redact_secrets(str(t.get("description") or t.get("normalized_description") or ""))
            if not q or q in desc.lower():
                hits.append({
                    "event_id": t.get("event_id"),
                    "timestamp": t.get("event_timestamp") or t.get("timestamp"),
                    "description": desc[:200],
                })
                if len(hits) >= limit:
                    break
        return {"query": q, "count": len(hits), "results": hits}

    def retrieve_approved_communication_excerpt(self, record_id: str) -> Dict[str, Any]:
        err = self._consume("retrieve_approved_communication_excerpt", record_id)
        if err:
            return err
        raw = self._excerpts.get(str(record_id))
        if raw is None:
            return {"found": False, "excerpt": None}
        return {"found": True, "excerpt": wrap_untrusted_excerpt(raw, max_chars=300)}

    def get_related_activities(self, activity_id: str, limit: int = 10) -> Dict[str, Any]:
        err = self._consume("get_related_activities", activity_id)
        if err:
            return err
        act = self._activities.get(str(activity_id))
        if not act:
            return {"found": False, "related": []}
        limit = max(1, min(int(limit), 20))
        related = []
        for rid in act.get("relationship_ids", [])[:limit]:
            rel = self._relationships.get(str(rid))
            if not rel:
                continue
            other_id = (
                rel["target_activity_id"]
                if rel["source_activity_id"] == activity_id
                else rel["source_activity_id"]
            )
            other = self._activities.get(str(other_id))
            related.append({
                "relationship_id": rid,
                "relationship_type": rel.get("relationship_type"),
                "observation_status": rel.get("observation_status"),
                "activity_id": other_id,
                "object": other.get("application_or_object") if other else None,
            })
        return {"found": True, "related": related}
