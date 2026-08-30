"""
Notify tools — wraps the notification delivery with policy enforcement.

The @enforce_policy decorator runs the permission check BEFORE the function
body executes. The @with_retry decorator retries on TransientToolError only.
"""
from __future__ import annotations

from identity.policy_enforcement import enforce_policy, with_retry, TransientToolError, PolicyDenialError
import mocked_systems.iam_system as iam_system
import mocked_systems.ticketing_system as ticketing_system

_AGENT_ID = "notify-agent"


@enforce_policy(_AGENT_ID, "send:notification")
@with_retry(max_retries=2)
def send_summary(run_id: str, employee_id: str, summary: str) -> dict:
    """
    Send the onboarding completion summary notification.

    In the mocked system, this logs the summary and returns a receipt.
    In production this would POST to an email/Slack/ticketing webhook.

    ADK tool function — returns a dict for clean JSON serialization.

    Args:
        run_id:      The unique ID of the current onboarding run.
        employee_id: The employee's unique identifier.
        summary:     Human-readable summary of completed onboarding steps.

    Returns:
        Dict with notification receipt.
    """
    try:
        # Collect all grants and tickets for a full summary
        grants = iam_system.get_grants(employee_id)
        tickets = ticketing_system.get_tickets_for_employee(employee_id)

        grant_lines = [
            f"  • {g.system}: {g.permission_level} access" for g in grants
        ] or ["  • (none)"]

        ticket_lines = [
            f"  • {t.ticket_id}: {t.item} [{t.status}]" for t in tickets
        ] or ["  • (none)"]

        notification_body = (
            f"[Onboarding Complete — Run {run_id}]\n"
            f"Employee: {employee_id}\n\n"
            f"IAM Grants:\n" + "\n".join(grant_lines) + "\n\n"
            f"Hardware Tickets:\n" + "\n".join(ticket_lines) + "\n\n"
            f"Additional context:\n{summary}"
        )

        # Mocked delivery — print to stdout (observable in Cloud Run logs)
        print(f"\n{'='*60}")
        print(notification_body)
        print(f"{'='*60}\n")

        return {
            "success": True,
            "run_id": run_id,
            "employee_id": employee_id,
            "notification_delivered": True,
            "iam_grants_count": len(grants),
            "hardware_tickets_count": len(tickets),
            "body_preview": notification_body[:200],
        }
    except PolicyDenialError:
        raise  # Never mask a policy denial as a transient failure.
    except Exception as exc:
        # Deliberate broad catch: treats any notification delivery failure as
        # transient. Known simplification — map specific exception types in production.
        raise TransientToolError(f"Notification delivery failed: {exc}") from exc
