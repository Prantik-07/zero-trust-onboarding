"""
Agent identity definitions — SPIFFE-style identity objects with explicit
allow-lists and deny-lists per agent.

Each identity has:
  - agent_id: unique string identifier
  - allowed_actions: frozenset of actions this agent MAY perform
  - denied_actions: frozenset of actions this agent is EXPLICITLY forbidden from

The deny-list is checked first; a match there is a hard denial regardless of
what appears in the allow-list (fail-closed on ambiguity).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from frozendict import frozendict
from typing import FrozenSet, Dict


@dataclass(frozen=True)
class AgentIdentity:
    """Immutable identity descriptor for one agent."""
    agent_id: str
    allowed_actions: FrozenSet[str]
    denied_actions: FrozenSet[str]
    description: str = ""

    def is_action_allowed(self, action: str) -> bool:
        """Return True only if action is explicitly allowed AND not explicitly denied."""
        if action in self.denied_actions:
            return False
        return action in self.allowed_actions


# ── Per-agent identity definitions ────────────────────────────────────────────

HR_VERIFY_IDENTITY = AgentIdentity(
    agent_id="hr-verify-agent",
    allowed_actions=frozenset({"read:hr_records"}),
    denied_actions=frozenset({
        "write:hr_records",
        "write:iam_grants",
        "write:hardware_tickets",
        "read:run_summary",
        "send:notification",
    }),
    description="Reads and validates new-hire HR records. Read-only, HR scope only.",
)

IAM_GRANT_IDENTITY = AgentIdentity(
    agent_id="iam-grant-agent",
    allowed_actions=frozenset({"write:iam_grants"}),
    denied_actions=frozenset({
        "read:hr_records",
        "write:hr_records",
        "write:hardware_tickets",
        "read:run_summary",
        "send:notification",
    }),
    description=(
        "Grants IAM access scoped to the verified role from the current run only. "
        "Cannot read HR records beyond the passed-in role, cannot create hardware tickets."
    ),
)

HARDWARE_IDENTITY = AgentIdentity(
    agent_id="hardware-agent",
    allowed_actions=frozenset({"write:hardware_tickets"}),
    denied_actions=frozenset({
        "write:iam_grants",
        "read:hr_records",
        "write:hr_records",
        "read:run_summary",
        "send:notification",
    }),
    description="Creates hardware provisioning tickets. No IAM or HR access.",
)

NOTIFY_IDENTITY = AgentIdentity(
    agent_id="notify-agent",
    allowed_actions=frozenset({"read:run_summary", "send:notification"}),
    denied_actions=frozenset({
        "read:hr_records",
        "write:hr_records",
        "write:iam_grants",
        "write:hardware_tickets",
    }),
    description="Reads the run summary and sends the onboarding completion notification. Nothing else.",
)

# ── Registry ──────────────────────────────────────────────────────────────────

IDENTITY_REGISTRY: Dict[str, AgentIdentity] = {
    identity.agent_id: identity
    for identity in (
        HR_VERIFY_IDENTITY,
        IAM_GRANT_IDENTITY,
        HARDWARE_IDENTITY,
        NOTIFY_IDENTITY,
    )
}


def get_identity(agent_id: str) -> AgentIdentity:
    """Look up an agent's identity by ID. Raises KeyError for unknown agents."""
    if agent_id not in IDENTITY_REGISTRY:
        raise KeyError(
            f"Unknown agent_id '{agent_id}'. "
            f"Registered agents: {list(IDENTITY_REGISTRY.keys())}"
        )
    return IDENTITY_REGISTRY[agent_id]
