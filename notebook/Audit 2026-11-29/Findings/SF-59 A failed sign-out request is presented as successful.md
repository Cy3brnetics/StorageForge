---
severity: medium
effort: S
status: open
verified: proven
---
# SF-59 A failed sign-out request is presented as successful

## What exists

The shared sign-out handler ignores HTTP and transport failures and redirects to the login page. The server redirects an authenticated session on that page back into the application.

## Evidence

static/session.js:27–30 and server.py, login page and logout handlers. An ordinary simulated HTTP 503 on logout still redirected the client to the login URL with out=1. The session ends only when the server processes a successful logout.

## Why it matters

A user can leave a shared workstation believing the session has ended.

## Suggested approach

Require server confirmation before reporting sign-out and offer a clear retry on a network or server error.

## Done when

Test a rejected fetch, an HTTP 503, and a successful logout. The first two must show a retryable failure and the last must end the server session.
