---
severity: medium
effort: S
status: open
verified: proven
---
# PF-54 Change plan save can discard edits made while the request is pending

## What exists

Saving reloads the stored plan and resets the dirty state when the server responds. The editor still accepts edits during the request.

## Evidence

static/changes.js:315–322,437–445. A Node fixture exercised the application JavaScript, started a save with one folder, added another folder before the response, then completed the request. Only the first remained and the draft was marked clean.

## Why it matters

A delayed response can overwrite later edits and report the entire plan as saved.

## Suggested approach

Track the draft revision and current selection across saves. Apply the response only where it still corresponds to the editable draft.

## Done when

Edits made during a save must remain visible and dirty, including when the user switches plans before the response.
