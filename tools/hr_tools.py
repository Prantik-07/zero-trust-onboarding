"""
HR tools — wraps the mock HR system with policy enforcement.

The @enforce_policy decorator runs the permission check BEFORE the function
body executes. The @with_retry decorator retries on TransientToolError only
(never on PolicyDenialError — fail-closed).
"""
from __future__ import annotations

from typing import Optional

from identity.policy_enforcement import enforce_policy, with_retry, TransientToolError, PolicyDenialError
from models.schemas import NewHireRecord
import mocked_systems.hr_system as hr_system


@enforce_policy("hr-verify-agent", "read:hr_records")
@with_retry(max_retries=2)
def get_new_hire_record(employee_id: str) -> dict:
    """
    Retrieve a verified new-hire record from the HR system.

    ADK tool function — returns a dict for clean JSON serialization.
    Raises TransientToolError on system unavailability (retried up to 2×).
    Raises PolicyDenialError if called by wrong agent (never retried).

    Args:
        employee_id: The employee's unique identifier (e.g. "EMP001").

    Returns:
        Dict representation of NewHireRecord, or error dict if not found.
    """
    try:
        record: Optional[NewHireRecord] = hr_system.get_record(employee_id)
    except PolicyDenialError:
        raise  # Never mask a policy denial as a transient failure.
    except Exception as exc:
        # Deliberate broad catch: any unexpected HR store failure is treated as
        # transient so @with_retry can attempt recovery. Known simplification —
        # in production, map specific exception types (ConnectionError, etc.).
        raise TransientToolError(f"HR system unavailable: {exc}") from exc

    if record is None:
        return {
            "found": False,
            "employee_id": employee_id,
            "error": f"No HR record found for employee_id '{employee_id}'.",
        }

    return {
        "found": True,
        "employee_id": record.employee_id,
        "full_name": record.full_name,
        "role": record.role,
        "department": record.department,
        "start_date": record.start_date,
        "manager_email": record.manager_email,
        # notes field intentionally excluded from model context for security;
        # injection_guard has already sanitized it before this point.
    }
