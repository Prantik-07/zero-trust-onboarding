"""
main.py — Cloud Run entrypoint (FastAPI).

Exposes one POST endpoint: /trigger-onboarding
Accepts a NewHireRecord JSON body and runs the full onboarding orchestrator
chain via the ADK Runner, returning the final OnboardingRunState.

Local run: py main.py
Cloud Run: receives HTTP trigger from gcloud / Cloud Scheduler / webhook.
"""
from __future__ import annotations

import asyncio
import logging
import os
from datetime import datetime, timezone
from uuid import uuid4

from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
import uvicorn

from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService

from agents.orchestrator import onboarding_orchestrator
from models.schemas import NewHireRecord, OnboardingRunState
from state.firestore_session import audit_store, write_audit_entry, update_run_state
from identity.policy_enforcement import PolicyDenialError
from security.injection_guard import sanitize_notes

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

# ── FastAPI app ───────────────────────────────────────────────────────────────

app = FastAPI(
    title="Zero-Trust Onboarding Orchestrator",
    description=(
        "Multi-agent IT onboarding with hard-enforced per-agent permission boundaries. "
        "Built on Google ADK with gemini-3.5-flash."
    ),
    version="1.0.0",
)

# ADK session service (InMemory for stateless Cloud Run instances;
# swap for a persistent service if cross-instance state is needed)
_session_service = InMemorySessionService()

# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    """Liveness check for Cloud Run."""
    return {"status": "ok", "service": "zero-trust-onboarding"}


@app.post("/trigger-onboarding")
async def trigger_onboarding(record: NewHireRecord):
    """
    Trigger the full onboarding orchestration pipeline for a new hire.

    Body: NewHireRecord JSON (see models/schemas.py)
    Returns: OnboardingRunState with final status and run_id for audit queries.

    The chain runs:
      1. HR Verify Agent    — validates the HR record
      2a. IAM Grant Agent   — provisions role-scoped IAM access  (parallel)
      2b. Hardware Agent    — creates hardware provisioning ticket (parallel)
      3. Notify Agent       — sends the completion summary

    Security:
      - Each agent's tool is gated by @enforce_policy before execution.
      - injection_guard_callback runs before_model on every LLM call.
      - Any policy denial halts the chain and returns status="blocked".
    """
    run_id = str(uuid4())
    from state.firestore_session import current_run_id
    current_run_id.set(run_id)

    logger.info("[RUN:%s] Starting onboarding for employee_id=%s", run_id, record.employee_id)

    # Initialize run state
    update_run_state(run_id, record.employee_id, "starting", "in_progress")

    # Write initial audit entry
    write_audit_entry(
        run_id=run_id,
        step="start",
        agent_identity="orchestrator",
        action_attempted="trigger_onboarding",
        action_allowed=True,
    )

    try:
        # Build the ADK Runner
        runner = Runner(
            agent=onboarding_orchestrator,
            app_name="zero-trust-onboarding",
            session_service=_session_service,
        )

        # Create a session for this run
        session = await _session_service.create_session(
            app_name="zero-trust-onboarding",
            user_id=record.employee_id,
        )

        # Sanitize notes directly so we don't wipe out the rest of the record
        # if an injection is found, and write the detection to the audit log.
        safe_notes = record.notes or ""
        if safe_notes:
            sanitized, detections = sanitize_notes(safe_notes)
            if detections:
                safe_notes = sanitized
                write_audit_entry(
                    run_id=run_id,
                    step="injection_guard",
                    agent_identity="main",
                    action_attempted=f"input.notes flagged: {detections[0][1]}",
                    action_allowed=False,
                    denial_reason=(
                        f"Injection detected in notes: '{detections[0][0][:60]}...'. "
                        "Content stripped before reaching model."
                    ),
                )

        # Compose the initial message to the orchestrator
        from google.genai.types import Content, Part
        initial_message = Content(
            role="user",
            parts=[
                Part(text=(
                    f"Process onboarding for employee_id={record.employee_id}. "
                    f"Full name: {record.full_name}. "
                    f"Role: {record.role}. "
                    f"Department: {record.department}. "
                    f"Start date: {record.start_date}. "
                    f"Manager: {record.manager_email}. "
                    f"Run ID: {run_id}. "
                    f"Notes: {safe_notes}"
                ))
            ],
        )

        # Stream events from the runner
        final_response_text = ""
        async for event in runner.run_async(
            user_id=record.employee_id,
            session_id=session.id,
            new_message=initial_message,
        ):
            if hasattr(event, "is_final_response") and event.is_final_response():
                if event.content and event.content.parts:
                    final_response_text = event.content.parts[0].text or ""
                    logger.info("[RUN:%s] Final response: %s", run_id, final_response_text[:200])

        # Mark run as completed
        final_state = update_run_state(run_id, record.employee_id, "notify", "completed")
        write_audit_entry(
            run_id=run_id,
            step="complete",
            agent_identity="orchestrator",
            action_attempted="onboarding_complete",
            action_allowed=True,
        )

        # Check for any injection detections in the audit log
        entries = audit_store.get_audit_entries(run_id=run_id)
        injection_count = sum(1 for e in entries if not e.get("action_allowed", True))

        logger.info(
            "[RUN:%s] Completed. status=completed, audit_entries=%d, injection_detections=%d",
            run_id, len(entries), injection_count,
        )

        return {
            "run_id": run_id,
            "employee_id": record.employee_id,
            "status": "completed",
            "audit_entries": len(entries),
            "injection_detections": injection_count,
            "final_response_preview": final_response_text[:500],
            "audit_log": entries,
        }

    except PolicyDenialError as e:
        logger.error("[RUN:%s] Policy denial — halting chain: %s", run_id, str(e))
        update_run_state(run_id, record.employee_id, "blocked", "blocked")
        write_audit_entry(
            run_id=run_id,
            step="policy_halt",
            agent_identity=e.result.agent_id,
            action_attempted=e.result.action,
            action_allowed=False,
            denial_reason=e.result.denial_reason,
        )
        entries = audit_store.get_audit_entries(run_id=run_id)
        raise HTTPException(
            status_code=403,
            detail={
                "error": "Policy denial — onboarding chain halted",
                "run_id": run_id,
                "denied_action": e.result.action,
                "denial_reason": e.result.denial_reason,
                "audit_log": entries,
            },
        )

    except Exception as e:
        # If the ADK Runner raises an exception from inside a ParallelAgent,
        # it gets wrapped in an ExceptionGroup. We must unwrap it to find PolicyDenialError.
        if isinstance(e, BaseExceptionGroup):
            def find_denial(eg):
                for exc in eg.exceptions:
                    if isinstance(exc, PolicyDenialError): return exc
                    if isinstance(exc, BaseExceptionGroup):
                        found = find_denial(exc)
                        if found: return found
                return None
            
            denial_error = find_denial(e)
            if denial_error:
                logger.error("[RUN:%s] Policy denial (unwrapped) — halting chain: %s", run_id, str(denial_error))
                update_run_state(run_id, record.employee_id, "blocked", "blocked")
                write_audit_entry(
                    run_id=run_id, step="policy_halt", agent_identity=denial_error.result.agent_id,
                    action_attempted=denial_error.result.action, action_allowed=False,
                    denial_reason=denial_error.result.denial_reason,
                )
                raise HTTPException(
                    status_code=403,
                    detail={
                        "error": "Policy denial — onboarding chain halted",
                        "run_id": run_id,
                        "denied_action": denial_error.result.action,
                        "denial_reason": denial_error.result.denial_reason,
                        "audit_log": audit_store.get_audit_entries(run_id=run_id),
                    },
                )

            # If it's not a PolicyDenialError, extract the first real exception (e.g. rate limit APIError)
            # so it's returned to the user instead of "unhandled errors in a TaskGroup".
            def find_first_real_error(eg):
                for exc in eg.exceptions:
                    if isinstance(exc, BaseExceptionGroup):
                        return find_first_real_error(exc)
                    return exc
                return eg

            e = find_first_real_error(e)

        logger.exception("[RUN:%s] Unexpected error: %s", run_id, str(e))
        update_run_state(run_id, record.employee_id, "error", "blocked")
        raise HTTPException(
            status_code=500,
            detail={
                "error": str(e),
                "run_id": run_id,
            },
        )


@app.get("/audit/{run_id}")
async def get_audit_log(run_id: str):
    """
    Retrieve the human-readable audit trail for a given run_id.
    Useful during the demo to show traceability on-screen.
    """
    entries = audit_store.get_audit_entries(run_id=run_id)
    if not entries:
        raise HTTPException(status_code=404, detail=f"No audit entries found for run_id={run_id}")
    return {
        "run_id": run_id,
        "entry_count": len(entries),
        "entries": entries,
    }


# ── Local dev entrypoint ──────────────────────────────────────────────────────

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    logger.info("Starting Zero-Trust Onboarding Orchestrator on port %d", port)
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)
