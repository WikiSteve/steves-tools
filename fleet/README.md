# Fleet sweep reporting

A scheduled health sweep returned HTTP 429 during provider cooldown. The watchdog detected stalls only while the coordinator was active. When the failed turn went idle, the previous report stayed in the outbox and no alert was generated. A subsequent live check detected the exact failed dispatch and delivered its alert through the existing native inbox.

`sweep_alert.py` contains the reusable classifier for that check. Call it on the idle path before checking the next dispatch interval. Atomically publish the returned alert, then persist its message ID in `alerted_terminal_message`. The classifier requires the current dispatch to appear in the same recent native history as the failure. Raw provider error bodies are excluded.

The handset audit also found that a fresh snapshot can include all configured workers without proving that a report was written or acted on. Track these independently:

- Snapshot freshness, expected roster, and any missing workers.
- Dispatch outcome and publication of a fresh report for that sweep.
- Delivery to the exact recipient, verified uptake, and final per-seat disposition.
- Operator holds. Report held idle workers and suppress automated refill for them.

A successful model turn with no fresh report is a separate missing-report case. The terminal-failure classifier does not detect it.
