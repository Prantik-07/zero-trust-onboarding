"""
Policy enforcement — the critical file.

check_permission() runs BEFORE any tool executes. It looks up the calling
agent's identity from the registry, checks the requested action against its
allow-list and deny-list, and raises PolicyDenialError if the action is
out of scope.

This check runs regardless of what the model was told to do by any upstream
text, including injected instructions in employee notes fields.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

from identity.agent_identities import get_identity, AgentIdentity


# ── Typed result and exception ────────────────────────────────────────────────

@dataclass
class PolicyResult:
    """Structured result of a policy check."""
    allowed: bool
    agent_id: str
    action: str
    denial_reason: Optional[str] = None


class PolicyDenialError(Exception):
    """
    Raised when an agent attempts an action outside its permission boundary.

    Critically: this is NOT a transient error and must NOT be retried.
    The @with_retry decorator in tools/ explicitly ignores this class.
    """
    def __init__(self, result: PolicyResult):
        self.result = result
        super().__init__(
            f"[POLICY DENIAL] Agent '{result.agent_id}' attempted '{result.action}': "
            f"{result.denial_reason}"
        )


class TransientToolError(Exception):
    """
    Raised when a mocked-system call fails transiently (network, timeout, etc.).
    This IS retryable — the @with_retry decorator will catch it.
    """
    pass


class UnknownAgentError(Exception):
    """Raised when an unknown agent_id attempts to invoke a tool."""
    pass


# ── Core enforcement function ─────────────────────────────────────────────────

def check_permission(
    agent_id: str,
    action: str,
    context: Optional[Dict[str, Any]] = None,
) -> PolicyResult:
    """
    Check whether agent_id is permitted to perform action.

    Algorithm (fail-closed):
      1. Look up agent identity. Unknown agent → denial.
      2. Check deny-list first. Match → denial regardless of allow-list.
      3. Check allow-list. Not present → denial.
      4. Allow.

    Args:
        agent_id: The identity of the calling agent.
        action:   The action string (e.g. "write:iam_grants").
        context:  Optional dict for future role-scoping (e.g. verified_role).

    Returns:
        PolicyResult with allowed=True if permitted.

    Raises:
        PolicyDenialError: if the action is denied.
        UnknownAgentError: if agent_id is not in the registry.
    """
    # Step 1 — identity lookup
    try:
        identity: AgentIdentity = get_identity(agent_id)
    except KeyError as e:
        result = PolicyResult(
            allowed=False,
            agent_id=agent_id,
            action=action,
            denial_reason=f"Agent '{agent_id}' is not registered in the identity registry.",
        )
        raise UnknownAgentError(str(result.denial_reason)) from e

    # Step 2 — deny-list check (fail-closed)
    if action in identity.denied_actions:
        result = PolicyResult(
            allowed=False,
            agent_id=agent_id,
            action=action,
            denial_reason=(
                f"Action '{action}' is explicitly denied for agent '{agent_id}'. "
                f"This agent's scope: {sorted(identity.allowed_actions)}."
            ),
        )
        raise PolicyDenialError(result)

    # Step 3 — allow-list check
    if action not in identity.allowed_actions:
        result = PolicyResult(
            allowed=False,
            agent_id=agent_id,
            action=action,
            denial_reason=(
                f"Action '{action}' is not in the allow-list for agent '{agent_id}'. "
                f"Allowed actions: {sorted(identity.allowed_actions)}."
            ),
        )
        raise PolicyDenialError(result)

    # Step 4 — permitted
    return PolicyResult(allowed=True, agent_id=agent_id, action=action)


def enforce_policy(agent_id: str, action: str):
    """
    Decorator factory: wrap a tool function with a policy check.

    Usage:
        @enforce_policy("hr-verify-agent", "read:hr_records")
        def get_new_hire_record(employee_id: str) -> NewHireRecord:
            ...

    The check runs synchronously before the wrapped function body.
    PolicyDenialError propagates up — it is NOT caught here and NOT retried.
    """
    import functools

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            from state.firestore_session import write_audit_entry, current_run_id
            run_id = current_run_id.get()

            try:
                check_permission(agent_id, action)
                result = fn(*args, **kwargs)
            except PolicyDenialError as e:
                if run_id != "UNKNOWN_RUN":
                    write_audit_entry(
                        run_id=run_id,
                        step=fn.__name__,
                        agent_identity=agent_id,
                        action_attempted=e.result.action if hasattr(e, 'result') else action,
                        action_allowed=False,
                        denial_reason=e.result.denial_reason if hasattr(e, 'result') else str(e),
                    )
                raise
            
            if run_id != "UNKNOWN_RUN":
                write_audit_entry(
                    run_id=run_id,
                    step=fn.__name__,
                    agent_identity=agent_id,
                    action_attempted=action,
                    action_allowed=True,
                )
            
            return result
        return wrapper
    return decorator


def with_retry(max_retries: int = 2, on: type = TransientToolError):
    """
    Decorator factory: retry a tool function up to max_retries times on
    transient failures. NEVER retries PolicyDenialError.

    Usage:
        @enforce_policy("iam-grant-agent", "write:iam_grants")
        @with_retry(max_retries=2)
        def grant_access(...):
            ...

    Decorator ordering matters: enforce_policy is outermost so the policy
    check runs first. If denied, with_retry never sees the call.
    """
    import functools
    import time

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            last_exc: Exception | None = None
            for attempt in range(1, max_retries + 2):  # max_retries + 1 total tries
                try:
                    return fn(*args, **kwargs)
                except PolicyDenialError:
                    # Hard policy denial — NEVER retry. Re-raise immediately.
                    raise
                except on as exc:
                    last_exc = exc
                    if attempt <= max_retries:
                        # Brief back-off before retry
                        time.sleep(0.1 * attempt)
                        continue
                    # Exhausted retries — raise a clean error
                    raise TransientToolError(
                        f"Tool '{fn.__name__}' failed after {max_retries + 1} attempts. "
                        f"Last error: {exc}"
                    ) from exc
            raise last_exc  # type: ignore[misc]
        return wrapper
    return decorator
