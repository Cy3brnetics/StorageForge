#!/usr/bin/env python3
"""Print one release's section of CHANGELOG.md, for the notes of a GitHub or Forgejo release.

    python tools/release_notes.py 0.6.12 [path/to/CHANGELOG.md]

The section is everything under the heading `## VERSION — DATE` (or `## VERSION`) up to the next `## ` heading. Exits 1 with a
reason when the changelog has no such heading, so a release is never made with empty notes.
"""
import pathlib
import re
import sys


def section(text: str, version: str) -> str | None:
    head = re.compile(r'^## ' + re.escape(version) + r'(?: [—-] .*)?$', re.M)
    m = head.search(text)
    if not m:
        return None
    rest = text[m.end():]
    nxt = re.search(r'^## ', rest, re.M)
    body = rest[:nxt.start()] if nxt else rest
    return body.strip() + '\n'


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    version = argv[1].removeprefix('v')
    path = pathlib.Path(argv[2]) if len(argv) == 3 else pathlib.Path(__file__).resolve().parents[2] / 'CHANGELOG.md'
    body = section(path.read_text(encoding='utf-8'), version)
    if body is None:
        print(f'{path} has no "## {version}" heading: add the release to the changelog first', file=sys.stderr)
        return 1
    sys.stdout.write(body)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
