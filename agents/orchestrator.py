"""
Orchestrator — SequentialAgent wrapping the full onboarding pipeline.

Chain:
  hr_verify_agent → ParallelAgent(iam_grant_agent, hardware_agent) → notify_agent

The middle step is a ParallelAgent because IAM provisioning and hardware
ticketing depend only on the verified HR role (from step 1) and are
independent of each other — running them in parallel reduces latency.

Halt-on-denial — how it actually works:
  Tools decorated with @enforce_policy raise PolicyDenialError when an
  out-of-scope action is attempted. ADK surfaces tool errors back to the LLM
  as a tool-error result, which may or may not cause the LLM to keep trying
  other actions. The hard stop is in main.py: the Runner's event stream is
  consumed inside a try/except PolicyDenialError block, which returns HTTP 403
  and writes a denial audit entry immediately.

  For the demo, the cleaner confirmation path is: trigger a real boundary
  violation (e.g. call grant_access with a role not in ROLE_ACCESS_MAP) and
  confirm the response is 403, not 200 with a failure narrated in text.
  Unit tests cover the policy layer; a live API-key run confirms the ADK
  propagation path.
"""
from __future__ import annotations

import logging

from google.adk.agents import SequentialAgent, ParallelAgent

from agents.hr_agent import hr_verify_agent
from agents.iam_agent import iam_grant_agent
from agents.hardware_agent import hardware_agent
from agents.notify_agent import notify_agent

logger = logging.getLogger(__name__)


# ── Inner parallel step ───────────────────────────────────────────────────────

parallel_provisioning = ParallelAgent(
    name="parallel_provisioning",
    sub_agents=[iam_grant_agent, hardware_agent],
    description=(
        "Runs IAM grant and hardware provisioning concurrently. "
        "Both depend only on the verified role from Step 1."
    ),
)


# ── Main orchestrator ─────────────────────────────────────────────────────────

onboarding_orchestrator = SequentialAgent(
    name="onboarding_orchestrator",
    sub_agents=[
        hr_verify_agent,
        parallel_provisioning,
        notify_agent,
    ],
    description=(
        "Zero-Trust Onboarding Orchestrator. "
        "Runs: HR verify → (IAM grant ‖ Hardware provision) → Notify. "
        "PolicyDenialError from any tool propagates to main.py which returns "
        "HTTP 403 and halts before downstream steps run."
    ),
)
