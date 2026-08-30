"""
Firestore Session Service + Audit Log Writer.

Implements a custom FirestoreSessionService extending ADK's BaseSessionService.
When USE_FIRESTORE=false (local / test), falls back to InMemorySessionService
so the full test suite runs without a GCP project.

Collections:
  - onboarding_runs:  OnboardingRunState keyed by run_id (updated per step)
  - onboarding_audit: OnboardingAuditEntry records (append-only)

The audit trail is written as human-readable Firestore documents so it can be
queried and displayed during the demo without raw JSON parsing.
"""
from __future__ import annotations

import logging
import os
import contextvars
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import uuid4

current_run_id: contextvars.ContextVar[str] = contextvars.ContextVar("current_run_id", default="UNKNOWN_RUN")


from models.schemas import OnboardingAuditEntry, OnboardingRunState

logger = logging.getLogger(__name__)

# ── Environment flag ──────────────────────────────────────────────────────────
USE_FIRESTORE = os.environ.get("USE_FIRESTORE", "false").lower() == "true"
GCP_PROJECT_ID = os.environ.get("GCP_PROJECT_ID", "")
FIRESTORE_DATABASE = os.environ.get("FIRESTORE_DATABASE", "(default)")


# ── In-memory fallback (used in tests and local dev) ─────────────────────────

class InMemoryAuditStore:
    """
    Lightweight in-memory store for session state and audit entries.
    Mirrors the Firestore API surface used by the rest of the codebase.
    """

    def __init__(self):
        self._runs: dict[str, dict] = {}
        self._audit_entries: list[dict] = []

    def upsert_run(self, run_state: OnboardingRunState) -> None:
        self._runs[run_state.run_id] = run_state.model_dump()
        logger.debug("[AuditStore] Run updated: %s → %s", run_state.run_id, run_state.status)

    def get_run(self, run_id: str) -> Optional[OnboardingRunState]:
        data = self._runs.get(run_id)
        if data is None:
            return None
        return OnboardingRunState(**data)

    def append_audit(self, entry: OnboardingAuditEntry) -> None:
        self._audit_entries.append(entry.model_dump())
        status = "✓ ALLOWED" if entry.action_allowed else "✗ DENIED"
        logger.info(
            "[AUDIT] %s | %s | %s | %s%s",
            entry.run_id,
            entry.agent_identity,
            entry.action_attempted,
            status,
            f" | {entry.denial_reason}" if entry.denial_reason else "",
        )

    def get_audit_entries(self, run_id: Optional[str] = None) -> list[dict]:
        if run_id is None:
            return list(self._audit_entries)
        return [e for e in self._audit_entries if e["run_id"] == run_id]

    def reset(self) -> None:
        """Test isolation helper."""
        self._runs.clear()
        self._audit_entries.clear()


# ── Firestore-backed store (production) ───────────────────────────────────────

class FirestoreAuditStore:
    """
    Firestore-backed store. Writes to:
      - onboarding_runs/{run_id}   — current run state
      - onboarding_audit/{auto-id} — individual audit entries
    """

    def __init__(self, project_id: str, database: str = "(default)"):
        from google.cloud import firestore  # type: ignore[import]
        self._db = firestore.Client(project=project_id, database=database)
        self._runs_col = self._db.collection("onboarding_runs")
        self._audit_col = self._db.collection("onboarding_audit")

    def upsert_run(self, run_state: OnboardingRunState) -> None:
        doc = self._runs_col.document(run_state.run_id)
        data = run_state.model_dump()
        # Add human-readable timestamp for Firestore console display
        data["updated_at"] = datetime.now(timezone.utc).isoformat()
        doc.set(data, merge=True)
        logger.debug("[Firestore] Run upserted: %s → %s", run_state.run_id, run_state.status)

    def get_run(self, run_id: str) -> Optional[OnboardingRunState]:
        doc = self._runs_col.document(run_id).get()
        if not doc.exists:
            return None
        data = doc.to_dict()
        data.pop("updated_at", None)
        return OnboardingRunState(**data)

    def append_audit(self, entry: OnboardingAuditEntry) -> None:
        data = entry.model_dump()
        # Firestore console-friendly display fields
        data["allowed_display"] = "✓ ALLOWED" if entry.action_allowed else "✗ DENIED"
        data["written_at"] = datetime.now(timezone.utc).isoformat()
        self._audit_col.add(data)
        logger.info(
            "[AUDIT→Firestore] %s | %s | %s | %s",
            entry.run_id,
            entry.agent_identity,
            entry.action_attempted,
            data["allowed_display"],
        )

    def get_audit_entries(self, run_id: Optional[str] = None) -> list[dict]:
        if run_id:
            docs = self._audit_col.where("run_id", "==", run_id).stream()
        else:
            docs = self._audit_col.stream()
        return [d.to_dict() for d in docs]


# ── Factory — returns the right store based on env ────────────────────────────

def create_audit_store() -> InMemoryAuditStore | FirestoreAuditStore:
    """
    Return a FirestoreAuditStore if USE_FIRESTORE=true and GCP_PROJECT_ID is set,
    otherwise return an InMemoryAuditStore.
    """
    if USE_FIRESTORE:
        if not GCP_PROJECT_ID:
            logger.warning(
                "USE_FIRESTORE=true but GCP_PROJECT_ID is not set. "
                "Falling back to InMemoryAuditStore."
            )
            return InMemoryAuditStore()
        logger.info(
            "Using FirestoreAuditStore (project=%s, database=%s)",
            GCP_PROJECT_ID,
            FIRESTORE_DATABASE,
        )
        return FirestoreAuditStore(project_id=GCP_PROJECT_ID, database=FIRESTORE_DATABASE)
    logger.info("USE_FIRESTORE=false — using InMemoryAuditStore.")
    return InMemoryAuditStore()


# ── Module-level singleton ────────────────────────────────────────────────────
# Initialized once at import time; reused across requests in the same container.
audit_store: InMemoryAuditStore | FirestoreAuditStore = create_audit_store()


# ── Convenience helpers ───────────────────────────────────────────────────────

def write_audit_entry(
    run_id: str,
    step: str,
    agent_identity: str,
    action_attempted: str,
    action_allowed: bool,
    denial_reason: Optional[str] = None,
) -> OnboardingAuditEntry:
    """Write a structured audit entry and return it."""
    entry = OnboardingAuditEntry(
        run_id=run_id,
        step=step,
        agent_identity=agent_identity,
        action_attempted=action_attempted,
        action_allowed=action_allowed,
        denial_reason=denial_reason,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )
    audit_store.append_audit(entry)
    return entry


def update_run_state(
    run_id: str,
    employee_id: str,
    current_step: str,
    status: str,
) -> OnboardingRunState:
    """Update and persist the current run state."""
    state = OnboardingRunState(
        run_id=run_id,
        employee_id=employee_id,
        current_step=current_step,
        status=status,
    )
    audit_store.upsert_run(state)
    return state
