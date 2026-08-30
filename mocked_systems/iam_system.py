"""
Mock IAM System — in-memory dict backing a simple grant store.
Exists only to make the demo concrete; do not over-engineer.
"""
from __future__ import annotations

from typing import Dict, List
from models.schemas import AccessGrant

# ── In-memory store ───────────────────────────────────────────────────────────
_grants: Dict[str, List[AccessGrant]] = {}  # employee_id → list of grants


# ── Public API ────────────────────────────────────────────────────────────────

def grant_access(
    employee_id: str,
    system: str,
    permission_level: str,
    granted_by_agent_id: str,
) -> AccessGrant:
    """Record an IAM grant for the given employee."""
    grant = AccessGrant(
        employee_id=employee_id,
        system=system,
        permission_level=permission_level,
        granted_by_agent_id=granted_by_agent_id,
    )
    _grants.setdefault(employee_id, []).append(grant)
    return grant


def get_grants(employee_id: str) -> List[AccessGrant]:
    """Return all grants for an employee (used in tests and notify)."""
    return _grants.get(employee_id, [])


def reset_for_testing() -> None:
    """Clear the in-memory store (test isolation)."""
    _grants.clear()
