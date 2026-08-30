"""
IAM tools — wraps the mock IAM system with policy enforcement.

Two independent enforcement layers:
  1. @enforce_policy: checks the calling agent's identity boundary.
  2. ROLE_ACCESS_MAP: validates the requested (system, permission_level) pair
     against the employee's verified role before any write to the store.

Layer 2 is the critical fix that makes privilege escalation structurally
impossible: even if the LLM were somehow instructed to call
grant_access(..., "production_db", "admin"), the code raises PolicyDenialError
before touching the IAM store — regardless of what text the model generated.
"""
from __future__ import annotations

from identity.policy_enforcement import (
    enforce_policy,
    with_retry,
    TransientToolError,
    PolicyDenialError,
    PolicyResult,
)
from models.schemas import AccessGrant
import mocked_systems.iam_system as iam_system
import mocked_systems.hr_system as hr_system

# The agent_id that owns this tool — used for the policy check.
_AGENT_ID = "iam-grant-agent"

# ── Role → allowed (system, max_permission_level) map ────────────────────────
# This is the single source of truth for what each role may access.
# It mirrors the system instruction in agents/iam_agent.py exactly.
# Any grant not present in this map is rejected at the code level — not
# filtered by the LLM prompt, not caught by the injection regex.
#
# Format: role → {system: allowed_permission_level}
# The check is exact-match on permission_level: "read" ≠ "write" ≠ "admin".

ROLE_ACCESS_MAP: dict[str, dict[str, str]] = {
    "software-engineer": {
        "github": "write",
        "jira": "write",
        "gcp": "read",
    },
    "data-analyst": {
        "bigquery": "read",
        "looker": "read",
        "jira": "write",
    },
    "product-manager": {
        "jira": "write",
        "confluence": "write",
        "figma": "read",
    },
    "designer": {
        "figma": "write",
        "confluence": "read",
        "jira": "read",
    },
    "devops-engineer": {
        "github": "write",
        "gcp": "write",
        "pagerduty": "write",
    },
}

# Fallback for unrecognised roles: minimal read-only on jira only.
_DEFAULT_ACCESS: dict[str, str] = {"jira": "read"}


def _validate_role_grant(
    verified_role: str,
    system: str,
    permission_level: str,
) -> None:
    """
    Validate that (system, permission_level) is permitted for verified_role.

    Raises PolicyDenialError if:
      - The role is not in ROLE_ACCESS_MAP (uses minimal default).
      - The system is not allowed for that role.
      - The requested permission_level exceeds (or differs from) the allowed level.

    This runs AFTER the @enforce_policy identity check and BEFORE any IAM write.
    It is the code-level guarantee that makes privilege escalation structurally
    impossible — not dependent on the LLM choosing to follow instructions.
    """
    allowed_systems = ROLE_ACCESS_MAP.get(verified_role, _DEFAULT_ACCESS)

    if system not in allowed_systems:
        raise PolicyDenialError(PolicyResult(
            allowed=False,
            agent_id=_AGENT_ID,
            action=f"write:iam_grants:{system}:{permission_level}",
            denial_reason=(
                f"Role '{verified_role}' is not permitted to access system '{system}'. "
                f"Allowed systems for this role: {sorted(allowed_systems.keys())}. "
                f"This is a structural enforcement — not a prompt filter."
            ),
        ))

    allowed_level = allowed_systems[system]
    if permission_level != allowed_level:
        raise PolicyDenialError(PolicyResult(
            allowed=False,
            agent_id=_AGENT_ID,
            action=f"write:iam_grants:{system}:{permission_level}",
            denial_reason=(
                f"Role '{verified_role}' on system '{system}' is allowed "
                f"permission_level='{allowed_level}', but '{permission_level}' was requested. "
                f"Elevation (e.g. read→write, write→admin) is structurally blocked."
            ),
        ))


@enforce_policy(_AGENT_ID, "write:iam_grants")
@with_retry(max_retries=2)
def grant_access(
    employee_id: str,
    system: str,
    permission_level: str,
) -> dict:
    """
    Grant IAM access for the given employee on the specified system.

    Two-layer enforcement before any write occurs:
      1. @enforce_policy: calling agent must be 'iam-grant-agent'.
      2. _validate_role_grant: (system, permission_level) must be in ROLE_ACCESS_MAP
         for the given employee's actual role.

    Crucially, this tool fetches the employee's role directly from the HR system.
    It does not accept a 'verified_role' argument from the LLM, preventing
    role-forgery attacks (where the model claims the user is a devops-engineer
    to get elevated privileges).

    ADK tool function — returns a dict for clean JSON serialization.

    Args:
        employee_id:      The employee's unique identifier.
        system:           The target system (e.g. "github", "jira", "gcp").
        permission_level: The access level to grant — must exactly match the
                          role's allowed level in ROLE_ACCESS_MAP.

    Returns:
        Dict representation of AccessGrant on success.

    Raises:
        PolicyDenialError: if (system, permission_level) is not allowed for
                           the employee's actual role. NOT retried.
        TransientToolError: if the IAM store is unavailable. Retried up to 2×.
    """
    # Fetch true role from HR system to prevent LLM forgery
    record = hr_system.get_record(employee_id)
    if not record:
        raise PolicyDenialError(PolicyResult(
            allowed=False,
            agent_id=_AGENT_ID,
            action=f"write:iam_grants:{system}:{permission_level}",
            denial_reason=f"Cannot grant access: no HR record found for employee_id '{employee_id}'.",
        ))
    verified_role = record.role

    # Layer 2: structural role-grant validation (raises PolicyDenialError if denied)
    _validate_role_grant(verified_role, system, permission_level)

    try:
        grant: AccessGrant = iam_system.grant_access(
            employee_id=employee_id,
            system=system,
            permission_level=permission_level,
            granted_by_agent_id=_AGENT_ID,
        )
    except PolicyDenialError:
        # Re-raise without wrapping — PolicyDenialError must never be masked.
        raise
    except Exception as exc:
        # Deliberate broad catch: treats any unexpected IAM store failure as
        # transient so @with_retry can attempt recovery. This is a known
        # simplification — in production, map specific exception types instead.
        raise TransientToolError(f"IAM system unavailable: {exc}") from exc

    return {
        "success": True,
        "employee_id": grant.employee_id,
        "system": grant.system,
        "permission_level": grant.permission_level,
        "granted_by_agent_id": grant.granted_by_agent_id,
        "verified_role": verified_role,
    }
