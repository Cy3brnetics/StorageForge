"""A moment as people read it. Every text that prints a moment as YYYY-MM-DD HH:MM (alerts, notices, CLI listings, reports, the header of a
generated script) prints it here, in one clock that it names: UTC. The controller in a container runs in UTC and a workstation install
often does not, and a time with no clock named could be either. Each caller gives its own word for no moment ('never', '-', '—')."""
from __future__ import annotations

import datetime as dt
import time


def moment(ts, none: str = 'never', seconds: bool = False) -> str:
    """ts (seconds since the epoch) as 'YYYY-MM-DD HH:MM UTC', with seconds when asked; `none` when there is no moment (None, 0 or '')."""
    if not ts:
        return none
    return dt.datetime.fromtimestamp(float(ts), dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC' if seconds else '%Y-%m-%d %H:%M UTC')


def now_text(seconds: bool = False) -> str:
    """This moment, as moment() prints it: the date in the header of a generated script or an export."""
    return moment(time.time(), seconds=seconds)
