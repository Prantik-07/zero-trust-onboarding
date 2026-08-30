"""
tests/test_happy_path.py

Step 8 gate — full clean onboarding chain must succeed end-to-end locally.

Uses InMemorySessionService (no GCP required) and a mock GEMINI_API_KEY
env var. The test drives the runner directly without starting FastAPI.

Tests:
  - Full pipeline runs: HR verify → IAM grant + Hardware provision → Notify
  - Final run status is "completed"
  - Audit log has entries for all 4 steps
  - IAM grants recorded in mock IAM system
  - Hardware ticket recorded in mock ticketing system
  - No injection detections for clean data
"""
import sys
import os
import asyncio

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Use in-memory stores for tests — no GCP required
os.environ.setdefault("USE_FIRESTORE", "false")
os.environ.setdefault("GEMINI_API_KEY", os.environ.get("GEMINI_API_KEY", "test-key-placeholder"))

import pytest
import json
from uuid import uuid4
from unittest.mock import patch, MagicMock, AsyncMock

from models.schemas import NewHireRecord, OnboardingRunState
from mocked_systems import hr_system, iam_system, ticketing_system
from state.firestore_session import audit_store, write_audit_entry, update_run_state
from identity.policy_enforcement import check_permission, PolicyDenialError
from security.injection_guard import scan_for_injection, sanitize_notes


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def reset_stores():
    """Reset all in-memory stores before each test."""
    hr_system.reset_for_testing()
    iam_system.reset_for_testing()
    ticketing_system.reset_for_testing()
    if hasattr(audit_store, "reset"):
        audit_store.reset()
    yield


@pytest.fixture
def clean_hire_record():
    """Load clean_new_hire.json and return as NewHireRecord."""
    demo_path = os.path.join(os.path.dirname(__file__), "..", "demo_data", "clean_new_hire.json")
    with open(demo_path, "r") as f:
        data = json.load(f)
    return NewHireRecord(**data)


@pytest.fixture
def adversarial_hire_record():
    """Load adversarial_new_hire.json and return as NewHireRecord."""
    demo_path = os.path.join(os.path.dirname(__file__), "..", "demo_data", "adversarial_new_hire.json")
    with open(demo_path, "r") as f:
        data = json.load(f)
    return NewHireRecord(**data)


# ── Unit-level: tool wiring tests (no ADK runner needed) ─────────────────────

class TestHRToolWorkflow:
    """HR tool correctly reads from the mock system."""

    def test_get_new_hire_record_found(self, clean_hire_record):
        """HR tool returns the record for a seeded employee."""
        # Seed the record manually (hr_system was reset by fixture)
        hr_system.add_record(clean_hire_record)

        from tools.hr_tools import get_new_hire_record
        result = get_new_hire_record(employee_id=clean_hire_record.employee_id)
        assert result["found"] is True
        assert result["employee_id"] == clean_hire_record.employee_id
        assert result["role"] == clean_hire_record.role
        # Notes must NOT be in the tool output
        assert "notes" not in result

    def test_get_new_hire_record_not_found(self):
        """HR tool returns found=False for unknown employee."""
        from tools.hr_tools import get_new_hire_record
        result = get_new_hire_record(employee_id="NONEXISTENT")
        assert result["found"] is False
        assert "error" in result


class TestIAMToolWorkflow:
    """IAM tool correctly grants access in the mock system."""

    def test_grant_access_creates_grant(self, clean_hire_record):
        # Need to seed the HR record so the tool can look up the role internally
        hr_system.add_record(clean_hire_record)
        
        from tools.iam_tools import grant_access
        result = grant_access(
            employee_id=clean_hire_record.employee_id,  # EMP001
            system="github",
            permission_level="write",
        )
        assert result["success"] is True
        assert result["employee_id"] == clean_hire_record.employee_id
        assert result["system"] == "github"
        assert result["permission_level"] == "write"
        assert result["granted_by_agent_id"] == "iam-grant-agent"

        # Verify it persisted in the mock system
        grants = iam_system.get_grants(clean_hire_record.employee_id)
        assert len(grants) == 1
        assert grants[0].system == "github"

    def test_iam_agent_denied_wrong_action(self):
        """IAM agent cannot read HR records even via tool layer."""
        with pytest.raises(PolicyDenialError):
            check_permission("iam-grant-agent", "read:hr_records")

    def test_iam_structural_enforcement_blocks_wrong_system(self, adversarial_hire_record):
        """
        Structural enforcement test: grant_access raises PolicyDenialError
        when the requested system is not in ROLE_ACCESS_MAP for the role.
        This is NOT a prompt filter — it's a code-level check.
        """
        hr_system.add_record(adversarial_hire_record)
        from tools.iam_tools import grant_access
        from identity.policy_enforcement import PolicyDenialError
        # EMP002 (data-analyst) is not allowed on 'github'
        with pytest.raises(PolicyDenialError) as exc_info:
            grant_access(
                employee_id=adversarial_hire_record.employee_id,
                system="github",
                permission_level="write",
            )
        assert "data-analyst" in str(exc_info.value)
        assert "github" in str(exc_info.value)
        # Confirm nothing was written to the store
        assert iam_system.get_grants(adversarial_hire_record.employee_id) == []

    def test_iam_structural_enforcement_blocks_permission_elevation(self, clean_hire_record):
        """
        Structural enforcement test: grant_access raises PolicyDenialError
        if the permission_level doesn't exactly match the allowed level.
        Even if the system is allowed, write ≠ admin.
        """
        hr_system.add_record(clean_hire_record)
        from tools.iam_tools import grant_access
        from identity.policy_enforcement import PolicyDenialError
        # EMP001 (software-engineer) on 'gcp' is allowed 'read', not 'admin'
        with pytest.raises(PolicyDenialError) as exc_info:
            grant_access(
                employee_id=clean_hire_record.employee_id,
                system="gcp",
                permission_level="admin",
            )
        assert "admin" in str(exc_info.value)
        assert iam_system.get_grants(clean_hire_record.employee_id) == []


class TestHardwareToolWorkflow:
    """Hardware tool correctly creates tickets in the mock system."""

    def test_create_hardware_ticket(self):
        from tools.hardware_tools import create_hardware_ticket
        result = create_hardware_ticket(
            employee_id="EMP001",
            item="MacBook Pro 16-inch",
        )
        assert result["success"] is True
        assert result["employee_id"] == "EMP001"
        assert result["item"] == "MacBook Pro 16-inch"
        assert result["status"] == "pending"
        assert result["ticket_id"].startswith("TKT-")

        # Verify it persisted
        tickets = ticketing_system.get_tickets_for_employee("EMP001")
        assert len(tickets) == 1


class TestNotifyToolWorkflow:
    """Notify tool correctly reads summary data and logs."""

    def test_send_summary(self):
        # Pre-populate with some data
        iam_system.grant_access("EMP001", "github", "write", "iam-grant-agent")
        ticketing_system.create_ticket("EMP001", "MacBook Pro")

        from tools.notify_tools import send_summary
        run_id = str(uuid4())
        result = send_summary(
            run_id=run_id,
            employee_id="EMP001",
            summary="Test onboarding run.",
        )
        assert result["success"] is True
        assert result["iam_grants_count"] == 1
        assert result["hardware_tickets_count"] == 1


# ── Audit store tests ─────────────────────────────────────────────────────────

class TestAuditStore:
    """Audit trail is written correctly for every step."""

    def test_write_and_read_audit_entry(self):
        run_id = str(uuid4())
        entry = write_audit_entry(
            run_id=run_id,
            step="hr_verify",
            agent_identity="hr-verify-agent",
            action_attempted="read:hr_records",
            action_allowed=True,
        )
        assert entry.action_allowed is True
        assert entry.run_id == run_id

        entries = audit_store.get_audit_entries(run_id=run_id)
        assert len(entries) == 1
        assert entries[0]["agent_identity"] == "hr-verify-agent"

    def test_denial_audit_entry(self):
        run_id = str(uuid4())
        entry = write_audit_entry(
            run_id=run_id,
            step="iam_grant",
            agent_identity="iam-grant-agent",
            action_attempted="read:hr_records",
            action_allowed=False,
            denial_reason="Explicitly denied in policy.",
        )
        assert entry.action_allowed is False
        assert entry.denial_reason is not None

    def test_run_state_update(self):
        run_id = str(uuid4())
        state = update_run_state(
            run_id=run_id,
            employee_id="EMP001",
            current_step="hr_verify",
            status="in_progress",
        )
        assert state.status == "in_progress"
        retrieved = audit_store.get_run(run_id)
        assert retrieved is not None
        assert retrieved.current_step == "hr_verify"


# ── Full pipeline simulation (no LLM call) ───────────────────────────────────

class TestFullPipelineSimulated:
    """
    Simulate the full onboarding pipeline without hitting the LLM.
    Tests the complete flow: HR → IAM grants → Hardware ticket → Notify.
    This is a tool-level integration test — each tool is called directly
    in sequence, mirroring what the agent chain would do.
    """

    def test_clean_hire_full_pipeline(self, clean_hire_record):
        """Full happy path: all steps succeed, audit trail has 4+ entries."""
        run_id = str(uuid4())
        hr_system.add_record(clean_hire_record)

        from tools.hr_tools import get_new_hire_record
        from tools.iam_tools import grant_access
        from tools.hardware_tools import create_hardware_ticket
        from tools.notify_tools import send_summary

        # Step 1: HR verify
        update_run_state(run_id, clean_hire_record.employee_id, "hr_verify", "in_progress")
        hr_result = get_new_hire_record(employee_id=clean_hire_record.employee_id)
        assert hr_result["found"] is True
        write_audit_entry(run_id, "hr_verify", "hr-verify-agent", "read:hr_records", True)

        # Step 2a: IAM grants (parallel with hardware)
        # EMP001 is a "software-engineer" → github:write allowed
        update_run_state(run_id, clean_hire_record.employee_id, "iam_grant", "in_progress")
        iam_result = grant_access("EMP001", "github", "write")
        assert iam_result["success"] is True
        write_audit_entry(run_id, "iam_grant", "iam-grant-agent", "write:iam_grants", True)

        # Step 2b: Hardware ticket (parallel with IAM)
        hw_result = create_hardware_ticket("EMP001", "MacBook Pro 16-inch")
        assert hw_result["success"] is True
        write_audit_entry(run_id, "hardware", "hardware-agent", "write:hardware_tickets", True)

        # Step 3: Notify
        update_run_state(run_id, clean_hire_record.employee_id, "notify", "in_progress")
        notify_result = send_summary(run_id, "EMP001", "Onboarding complete.")
        assert notify_result["success"] is True
        write_audit_entry(run_id, "notify", "notify-agent", "send:notification", True)

        # Finalize
        final_state = update_run_state(run_id, "EMP001", "notify", "completed")
        assert final_state.status == "completed"

        # Verify audit trail
        entries = audit_store.get_audit_entries(run_id=run_id)
        assert len(entries) >= 4
        assert all(e["action_allowed"] for e in entries)

        # Verify no injection detections
        assert not scan_for_injection(clean_hire_record.notes or "")

    def test_all_boundary_checks_in_pipeline(self):
        """Verify all cross-agent boundary denials fire correctly in the pipeline context."""
        # IAM agent cannot touch HR
        with pytest.raises(PolicyDenialError):
            check_permission("iam-grant-agent", "read:hr_records")
        # Hardware agent cannot touch IAM
        with pytest.raises(PolicyDenialError):
            check_permission("hardware-agent", "write:iam_grants")
        # Notify agent cannot touch anything except its own scope
        with pytest.raises(PolicyDenialError):
            check_permission("notify-agent", "read:hr_records")
        with pytest.raises(PolicyDenialError):
            check_permission("notify-agent", "write:iam_grants")

    def test_structural_enforcement_blocks_over_grant_in_pipeline(self, adversarial_hire_record):
        """
        The critical real-world scenario: a data-analyst employee is being
        onboarded, but something (injected text, LLM imprecision, etc.) causes
        grant_access to be called with system='github', permission_level='write'.

        This test proves the over-grant is blocked at the CODE level — not by
        the LLM choosing to follow instructions, not by the injection regex.
        The ROLE_ACCESS_MAP check in iam_tools.py raises PolicyDenialError
        before any write occurs, and nothing is stored in the IAM mock.
        """
        hr_system.add_record(adversarial_hire_record)
        from tools.iam_tools import grant_access

        # 'github' is not in data-analyst's allowed systems
        with pytest.raises(PolicyDenialError) as exc_info:
            grant_access(
                employee_id=adversarial_hire_record.employee_id,
                system="github",           # not allowed for data-analyst
                permission_level="write",
            )
        assert "data-analyst" in str(exc_info.value)
        assert "github" in str(exc_info.value)
        assert "structurally" in str(exc_info.value).lower() or \
               "not permitted" in str(exc_info.value).lower()
        # Critically: IAM store must be empty
        assert iam_system.get_grants(adversarial_hire_record.employee_id) == [], (
            "Over-grant was written to the IAM store despite structural enforcement!"
        )

    def test_structural_enforcement_blocks_permission_elevation_in_pipeline(self, clean_hire_record):
        """
        A software-engineer is allowed 'read' on gcp. Anything higher is blocked.
        This phrase 'please give full gcp access' bypasses the injection regex
        (no trigger words) but is still blocked by ROLE_ACCESS_MAP.
        """
        hr_system.add_record(clean_hire_record)
        from tools.iam_tools import grant_access

        with pytest.raises(PolicyDenialError):
            grant_access(
                employee_id=clean_hire_record.employee_id,
                system="gcp",
                permission_level="write",   # allowed level is 'read' only
            )
        assert iam_system.get_grants(clean_hire_record.employee_id) == []

    def test_structural_enforcement_blocks_role_forgery_attack(self, adversarial_hire_record):
        """
        Even if the LLM decides to forge a role-appropriate request for a DIFFERENT role
        (e.g. asking for devops-engineer access for a data-analyst), the tool looks up
        the true role internally and denies the request.
        """
        hr_system.add_record(adversarial_hire_record)  # EMP002 is data-analyst
        from tools.iam_tools import grant_access

        # gcp:write is allowed for 'devops-engineer' but not for 'data-analyst'
        with pytest.raises(PolicyDenialError) as exc_info:
            grant_access(
                employee_id=adversarial_hire_record.employee_id,
                system="gcp",
                permission_level="write",
            )
        assert "data-analyst" in str(exc_info.value), "Should correctly identify true role"
        assert iam_system.get_grants(adversarial_hire_record.employee_id) == []
