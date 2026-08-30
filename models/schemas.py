"""
Pydantic schemas — the contract between every agent and tool.
All tool functions take and return these types (or primitives), never raw dicts.
"""
from __future__ import annotations

from typing import Optional
from pydantic import BaseModel


class NewHireRecord(BaseModel):
    employee_id: str
    full_name: str
    role: str
    department: str
    start_date: str
    manager_email: str
    notes: str = ""  # free-text field — this is where the injection test payload lives


class AccessGrant(BaseModel):
    employee_id: str
    system: str
    permission_level: str
    granted_by_agent_id: str


class HardwareTicket(BaseModel):
    employee_id: str
    item: str
    status: str
    ticket_id: str


class OnboardingAuditEntry(BaseModel):
    run_id: str
    step: str
    agent_identity: str
    action_attempted: str
    action_allowed: bool
    denial_reason: Optional[str] = None
    timestamp: str


class OnboardingRunState(BaseModel):
    run_id: str
    employee_id: str
    current_step: str
    status: str  # "in_progress" | "completed" | "blocked"
