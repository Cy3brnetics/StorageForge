---
severity: medium
effort: S
status: open
verified: proven
---
# EQ-11 The controller cannot start on the documented Python 3.10 minimum

## What exists

Package metadata and the installation guide advertise Python 3.10. The server imports jobs at startup.

## Evidence

pyproject.toml:10, docs/install.md:305, server.py:204 and jobs.py:796,842,905,929. A Python 3.10 grammar scan failed on jobs.py and tests/test_cloudinit.py:209. Ruff also identified the nested quotes at all four production locations. tunnels.py:17 imports tomllib, absent from the Python 3.10 standard library.

## Why it matters

The package can be installed on its documented minimum interpreter but the controller cannot start there.

## Suggested approach

Make the installed controller and tests work on the declared floor, or deliberately revise the package and documentation together and test the new floor in CI.

## Done when

Install on the advertised minimum interpreter, import the web server and run a startup smoke test there.
