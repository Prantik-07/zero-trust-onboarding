"""
Mock Hardware Ticketing System — in-memory dict backing a simple ticket store.
Exists only to make the demo concrete; do not over-engineer.
"""
from __future__ import annotations

import uuid
from typing import Dict, List
from models.schemas import HardwareTicket

# ── In-memory store ───────────────────────────────────────────────────────────
_tickets: Dict[str, HardwareTicket] = {}  # ticket_id → HardwareTicket


# ── Public API ────────────────────────────────────────────────────────────────

def create_ticket(employee_id: str, item: str) -> HardwareTicket:
    """Create a hardware provisioning ticket for the given employee."""
    ticket_id = f"TKT-{uuid.uuid4().hex[:8].upper()}"
    ticket = HardwareTicket(
        employee_id=employee_id,
        item=item,
        status="pending",
        ticket_id=ticket_id,
    )
    _tickets[ticket_id] = ticket
    return ticket


def get_ticket(ticket_id: str) -> HardwareTicket | None:
    """Retrieve a ticket by ID (used in tests)."""
    return _tickets.get(ticket_id)


def get_tickets_for_employee(employee_id: str) -> List[HardwareTicket]:
    """Return all tickets for an employee (used in notify)."""
    return [t for t in _tickets.values() if t.employee_id == employee_id]


def reset_for_testing() -> None:
    """Clear the in-memory store (test isolation)."""
    _tickets.clear()
