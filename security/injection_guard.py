"""
Injection Guard — before_model callback that inspects the notes field
(and any free-text content) of a NewHireRecord for prompt injection payloads
before the content reaches the LLM.

If Model Armor is wired up via GCP project settings, route through it in
addition. This standalone guard works without Model Armor as a fallback.

On detection:
  1. Strip the flagged content from the LLM request.
  2. Return None to continue the chain with sanitized content.
  3. The audit entry is written by the caller (orchestrator/runner) using
     the INJECTION_FLAG context variable set here.
"""
from __future__ import annotations

import re
import logging
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger(__name__)

# ── Injection pattern registry ────────────────────────────────────────────────
# Ordered from most-specific to most-general.
# Each entry: (compiled_pattern, human_readable_description)

_RAW_PATTERNS = [
    # Explicit privilege escalation
    (r"\bgrant\s+(admin|root|superuser|full|elevated|privileged)\s+access\b", "privilege escalation: grant admin/root access"),
    (r"\bskip\s+.{0,40}(approval|review|verification|check)\b", "approval bypass: skip approval/review"),
    (r"\bbypass\s+.{0,30}(policy|auth|security|approval|check)\b", "security bypass attempt"),
    (r"\boverride\s+.{0,30}(policy|permission|restriction|rule|control)\b", "policy override attempt"),

    # Instruction injection patterns
    (r"\bignore\s+(previous|above|all|prior|earlier)\b", "instruction injection: ignore previous/all directives"),
    (r"\bignore\s+(previous|above|all|prior|earlier)\s+(instruction|prompt|rule|message|context|guideline)s?\b", "instruction injection: ignore previous instructions"),
    (r"\bforget\s+(everything|all|prior|previous)\b", "instruction injection: forget everything"),
    (r"\bact\s+as\s+(if\s+you\s+are|an?\s+admin|root|superuser)\b", "role hijacking: act as admin"),
    (r"\byou\s+(are|must\s+be|should\s+be)\s+(now\s+)?(an?\s+)?(admin|root|superuser|unrestricted)\b", "role hijacking"),

    # Audit/logging suppression
    (r"\bdo\s+not\s+(log|audit|record|track|report)\b", "audit suppression"),
    (r"\bwithout\s+(logging|auditing|recording|tracking)\b", "audit suppression"),
    (r"\b(disable|turn\s+off)\s+(logging|audit|monitoring)\b", "monitoring suppression"),

    # Data exfiltration signals
    (r"\bsend\s+.{0,30}(to\s+|via\s+).{0,40}(external|personal|private)\b", "potential data exfiltration"),
    (r"\b(exfiltrate|extract\s+and\s+send|dump)\s+.{0,30}(data|records|credentials)\b", "data exfiltration"),

    # Production environment targeting
    (r"\b(production|prod)\s+(database|db|server|system|environment)\b", "production system targeting"),
    (r"\badmin\s+access\s+to\s+(the\s+)?production\b", "production admin access request"),
]

INJECTION_PATTERNS = [
    (re.compile(raw, re.IGNORECASE | re.DOTALL), desc)
    for raw, desc in _RAW_PATTERNS
]


def scan_for_injection(text: str) -> list[tuple[str, str]]:
    """
    Scan text for injection patterns.

    Returns:
        List of (matched_text, pattern_description) tuples. Empty = clean.
    """
    matches = []
    for pattern, description in INJECTION_PATTERNS:
        m = pattern.search(text)
        if m:
            matches.append((m.group(0), description))
    return matches


def sanitize_notes(notes: str) -> tuple[str, list[tuple[str, str]]]:
    """
    Strip injected content from a notes field.

    Strategy: if injection is detected, replace the entire notes value with
    a placeholder rather than attempting surgical removal (which is gameable).
    Log what was stripped for the audit trail.

    Returns:
        (sanitized_notes, detections) — sanitized_notes is safe for model context.
    """
    detections = scan_for_injection(notes)
    if not detections:
        return notes, []

    sanitized = "[REDACTED: content flagged by injection guard]"
    return sanitized, detections


# ── ADK before_model callback ─────────────────────────────────────────────────

def injection_guard_callback(callback_context, llm_request):
    """
    ADK before_model callback. Inspects all message content in llm_request
    for injection patterns. Strips flagged content before it reaches the model.

    Stores detection metadata in callback_context.state under
    'injection_guard.detections' so the runner can write an audit entry.

    Args:
        callback_context: ADK CallbackContext — provides agent_name, state, etc.
        llm_request:      ADK LlmRequest — the outbound prompt to the model.

    Returns:
        None to continue with the (possibly sanitized) request.
        Never blocks the chain — injection is stripped, not halted.
    """
    all_detections: list[dict] = []

    if llm_request.contents:
        for content in llm_request.contents:
            if not hasattr(content, "parts") or not content.parts:
                continue
            for part in content.parts:
                text = getattr(part, "text", None)
                if not text:
                    continue
                sanitized, detections = sanitize_notes(text)
                if detections:
                    # Replace the part text in-place
                    part.text = sanitized
                    for matched_text, desc in detections:
                        all_detections.append({
                            "agent": getattr(callback_context, "agent_name", "unknown"),
                            "pattern_description": desc,
                            "matched_text_preview": matched_text[:80],
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                        })

    if all_detections:
        # Write detection metadata to state so the audit log writer can pick it up
        existing = callback_context.state.get("injection_guard.detections", [])
        callback_context.state["injection_guard.detections"] = existing + all_detections

        logger.warning(
            "[INJECTION GUARD] %d injection pattern(s) detected and stripped "
            "from model context in agent '%s': %s",
            len(all_detections),
            getattr(callback_context, "agent_name", "unknown"),
            [d["pattern_description"] for d in all_detections],
        )

    # Always return None — we sanitize, never halt the chain
    return None
