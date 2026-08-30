"""
Hardware tools — wraps the mock ticketing system with policy enforcement.

The @enforce_policy decorator runs the permission check BEFORE the function
body executes. The @with_retry decorator retries on TransientToolError only
(never on PolicyDenialError — fail-closed).
"""
from __future__ import annotations

from identity.policy_enforcement import enforce_policy, with_retry, TransientToolError, PolicyDenialError
from models.schemas import HardwareTicket
import mocked_systems.ticketing_system as ticketing_system

_AGENT_ID = "hardware-agent"


@enforce_policy(_AGENT_ID, "write:hardware_tickets")
@with_retry(max_retries=2)
def create_hardware_ticket(employee_id: str, item: str) -> dict:
    """
    Create a hardware provisioning ticket for the given employee.

    ADK tool function — returns a dict for clean JSON serialization.

    Args:
        employee_id: The employee's unique identifier.
        item:        The hardware item to provision (e.g. "MacBook Pro 16-inch").

    Returns:
        Dict representation of HardwareTicket with generated ticket_id.
    """
    try:
        ticket: HardwareTicket = ticketing_system.create_ticket(
            employee_id=employee_id,
            item=item,
        )
    except PolicyDenialError:
        raise  # Never mask a policy denial as a transient failure.
    except Exception as exc:
        # Deliberate broad catch: treats any unexpected ticketing store failure as
        # transient. Known simplification — map specific exception types in production.
        raise TransientToolError(f"Ticketing system unavailable: {exc}") from exc

    return {
        "success": True,
        "ticket_id": ticket.ticket_id,
        "employee_id": ticket.employee_id,
        "item": ticket.item,
        "status": ticket.status,
    }
