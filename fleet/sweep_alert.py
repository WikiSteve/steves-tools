"""Classify failed scheduled sweeps for a watchdog's existing alert channel."""


def terminal_failure_alert(state, messages, observed_at):
    """Return a deduplicated alert from newest-first native session messages."""
    if not messages:
        return None
    dispatch = state.get("dispatch")
    latest = messages[0]
    message_id = latest.get("id")
    if (
        not dispatch
        or not message_id
        or latest.get("outcome") != "failed"
        or state.get("alerted_terminal_message") == message_id
        or not any(item.get("id") == dispatch for item in messages[1:])
    ):
        return None

    error = latest.get("error")
    error_type = error.get("type") if isinstance(error, dict) else None
    http_status = error.get("status") if isinstance(error, dict) else None
    return {
        "status": "sweep_terminal_failure",
        "session": state["id"],
        "dispatch": dispatch,
        "message": message_id,
        "error_type": error_type,
        "http_status": http_status,
        "observed_at": observed_at,
    }
