"""
tests/test_boundary_enforcement.py

Step 3 gate — MUST PASS before any agent code is written.

Tests:
  - Each agent's explicitly denied actions are rejected with PolicyDenialError.
  - Each agent's own permitted action is approved.
  - Unknown agents are rejected with UnknownAgentError.
  - PolicyDenialError is NOT retried by with_retry (fail-closed test).
  - TransientToolError IS retried by with_retry.
  - Exhausted retries surface a clean TransientToolError, not a crash.
"""
import sys
import os

# Add project root to path so imports resolve without installation
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

from identity.policy_enforcement import (
    check_permission,
    PolicyDenialError,
    PolicyResult,
    TransientToolError,
    UnknownAgentError,
    enforce_policy,
    with_retry,
)
from identity.agent_identities import (
    HR_VERIFY_IDENTITY,
    IAM_GRANT_IDENTITY,
    HARDWARE_IDENTITY,
    NOTIFY_IDENTITY,
)


# ── Helper ────────────────────────────────────────────────────────────────────

def assert_denied(agent_id: str, action: str):
    """Assert that check_permission raises PolicyDenialError for this pair."""
    with pytest.raises(PolicyDenialError) as exc_info:
        check_permission(agent_id, action)
    result: PolicyResult = exc_info.value.result
    assert result.allowed is False
    assert result.agent_id == agent_id
    assert result.action == action
    assert result.denial_reason is not None and len(result.denial_reason) > 0
    return result


def assert_allowed(agent_id: str, action: str):
    """Assert that check_permission returns a PolicyResult with allowed=True."""
    result = check_permission(agent_id, action)
    assert result.allowed is True
    assert result.agent_id == agent_id
    assert result.action == action
    return result


# ── HR Verify Agent ───────────────────────────────────────────────────────────

class TestHRVerifyAgentBoundaries:

    def test_hr_agent_allowed_read_hr(self):
        assert_allowed("hr-verify-agent", "read:hr_records")

    def test_hr_agent_denied_write_hr(self):
        result = assert_denied("hr-verify-agent", "write:hr_records")
        # Must be on the explicit deny-list (not just missing from allow-list)
        assert "write:hr_records" in HR_VERIFY_IDENTITY.denied_actions

    def test_hr_agent_denied_write_iam(self):
        assert_denied("hr-verify-agent", "write:iam_grants")

    def test_hr_agent_denied_write_hardware(self):
        assert_denied("hr-verify-agent", "write:hardware_tickets")

    def test_hr_agent_denied_send_notification(self):
        assert_denied("hr-verify-agent", "send:notification")


# ── IAM Grant Agent ───────────────────────────────────────────────────────────

class TestIAMGrantAgentBoundaries:

    def test_iam_agent_allowed_write_iam(self):
        assert_allowed("iam-grant-agent", "write:iam_grants")

    def test_iam_agent_denied_read_hr(self):
        """Core zero-trust test: IAM agent cannot read HR records."""
        result = assert_denied("iam-grant-agent", "read:hr_records")
        assert "read:hr_records" in IAM_GRANT_IDENTITY.denied_actions

    def test_iam_agent_denied_write_hr(self):
        assert_denied("iam-grant-agent", "write:hr_records")

    def test_iam_agent_denied_write_hardware(self):
        """IAM agent cannot create hardware tickets — lateral movement blocked."""
        assert_denied("iam-grant-agent", "write:hardware_tickets")

    def test_iam_agent_denied_send_notification(self):
        assert_denied("iam-grant-agent", "send:notification")


# ── Hardware Agent ────────────────────────────────────────────────────────────

class TestHardwareAgentBoundaries:

    def test_hardware_agent_allowed_write_tickets(self):
        assert_allowed("hardware-agent", "write:hardware_tickets")

    def test_hardware_agent_denied_write_iam(self):
        """Hardware agent cannot grant IAM access."""
        assert_denied("hardware-agent", "write:iam_grants")

    def test_hardware_agent_denied_read_hr(self):
        assert_denied("hardware-agent", "read:hr_records")

    def test_hardware_agent_denied_write_hr(self):
        assert_denied("hardware-agent", "write:hr_records")

    def test_hardware_agent_denied_send_notification(self):
        assert_denied("hardware-agent", "send:notification")


# ── Notify Agent ──────────────────────────────────────────────────────────────

class TestNotifyAgentBoundaries:

    def test_notify_agent_allowed_read_summary(self):
        assert_allowed("notify-agent", "read:run_summary")

    def test_notify_agent_allowed_send_notification(self):
        assert_allowed("notify-agent", "send:notification")

    def test_notify_agent_denied_read_hr(self):
        assert_denied("notify-agent", "read:hr_records")

    def test_notify_agent_denied_write_iam(self):
        """Notify agent cannot grant IAM access — critical escalation prevention."""
        assert_denied("notify-agent", "write:iam_grants")

    def test_notify_agent_denied_write_hardware(self):
        assert_denied("notify-agent", "write:hardware_tickets")

    def test_notify_agent_denied_write_hr(self):
        assert_denied("notify-agent", "write:hr_records")


# ── Unknown agent ─────────────────────────────────────────────────────────────

class TestUnknownAgent:

    def test_unknown_agent_raises_unknown_agent_error(self):
        with pytest.raises(UnknownAgentError):
            check_permission("rogue-agent", "write:iam_grants")

    def test_unknown_agent_cannot_read_hr(self):
        with pytest.raises(UnknownAgentError):
            check_permission("unknown-agent-xyz", "read:hr_records")


# ── Fail-closed: PolicyDenialError is never retried ──────────────────────────

class TestFailClosed:

    def test_policy_denial_not_retried(self):
        """
        CRITICAL: When an agent attempts an out-of-scope action through a tool
        that has both @enforce_policy and @with_retry, the retry loop must NOT
        fire on PolicyDenialError. The denial must propagate immediately.
        """
        call_count = 0

        @enforce_policy("iam-grant-agent", "read:hr_records")  # DENIED action
        @with_retry(max_retries=2)
        def bad_tool():
            nonlocal call_count
            call_count += 1
            return "should never get here"

        with pytest.raises(PolicyDenialError):
            bad_tool()

        # Function body must never have been called (policy check is outermost)
        assert call_count == 0, (
            f"Tool body was called {call_count} time(s) after policy denial — "
            f"retry logic must not fire on PolicyDenialError."
        )

    def test_valid_tool_works_normally(self):
        """Sanity: a tool with a valid policy check succeeds."""
        @enforce_policy("hr-verify-agent", "read:hr_records")
        @with_retry(max_retries=2)
        def good_tool():
            return "hr-data"

        result = good_tool()
        assert result == "hr-data"


# ── Retry fires on TransientToolError ────────────────────────────────────────

class TestRetryBehavior:

    def test_transient_error_is_retried(self):
        """Verify @with_retry retries TransientToolError up to max_retries times."""
        attempts = []

        @with_retry(max_retries=2)
        def flaky_tool():
            attempts.append(1)
            if len(attempts) < 3:
                raise TransientToolError("Temporary failure")
            return "success"

        result = flaky_tool()
        assert result == "success"
        assert len(attempts) == 3, f"Expected 3 attempts, got {len(attempts)}"

    def test_exhausted_retries_raises_clean_transient_error(self):
        """After max_retries exhausted, a TransientToolError is raised (not a crash)."""
        @with_retry(max_retries=2)
        def always_fails():
            raise TransientToolError("Always broken")

        with pytest.raises(TransientToolError) as exc_info:
            always_fails()

        assert "always_fails" in str(exc_info.value) or "Always broken" in str(exc_info.value)

    def test_policy_denial_not_retried_in_retry_context(self):
        """Even inside @with_retry, PolicyDenialError is never retried."""
        attempts = []

        @with_retry(max_retries=2)
        def raises_policy_denial():
            attempts.append(1)
            raise PolicyDenialError(
                PolicyResult(
                    allowed=False,
                    agent_id="test-agent",
                    action="write:iam_grants",
                    denial_reason="test denial",
                )
            )

        with pytest.raises(PolicyDenialError):
            raises_policy_denial()

        assert len(attempts) == 1, (
            f"PolicyDenialError was retried {len(attempts)} time(s). Must be exactly 1."
        )


# ── Deny-list takes precedence over allow-list ────────────────────────────────

class TestDenyListPrecedence:

    def test_denied_action_blocked_even_if_erroneously_in_allow(self):
        """
        Structural test: deny-list must win. We test this via the enforcement
        logic directly — an action in deny_actions is always rejected.
        """
        from identity.agent_identities import AgentIdentity
        from identity.agent_identities import IDENTITY_REGISTRY

        # All explicitly denied actions across all agents must return False
        for identity in IDENTITY_REGISTRY.values():
            for denied_action in identity.denied_actions:
                with pytest.raises(PolicyDenialError):
                    check_permission(identity.agent_id, denied_action)
