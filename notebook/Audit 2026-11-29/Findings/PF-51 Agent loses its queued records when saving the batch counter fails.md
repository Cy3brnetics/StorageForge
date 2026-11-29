---
severity: medium
effort: S
status: open
verified: proven
---
# PF-51 Agent loses its queued records when saving the batch counter fails

## What exists

Batch preparation drains the outbox before it persists the next counter. The caller retains a pending batch only on success.

## Evidence

agent/src/tunnel.rs:140–147,423–425. A Rust fixture queued three heartbeat records, temporarily prevented the counter write and retried after recovery. The outbox had zero records, its dropped counter stayed zero and the retry sent zero records.

## Why it matters

A local storage error can silently erase up to one batch of monitoring data.

## Suggested approach

Keep the drained records available for retry until the counter is durable. Preserve order and drop accounting.

## Done when

A failed counter write followed by recovery sends the original records once in the correct order.
