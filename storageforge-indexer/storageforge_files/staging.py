"""Staging and quarantine in the SF Files container (the owner's answers 10 and 11; the design's *Staging and virus scanning*).

A file from outside is received into <staging>/parts/<id>.part under a name of SF Files' own (never one a person chose), counted
against the limits while it comes, hashed, and scanned (scanner.py). Clean: it is copied to its host through the guarded write path
and deleted here. Flagged or unscannable: it moves to <staging>/quarantine/<id>/file with verdict.json beside it, and never reaches a
host. Nothing in a part or the quarantine is ever served from here.

Limits (the design's defaults, each an environment variable): one file at most FILE_MOST, which is never more than what the scanner
itself scans (SCAN_MOST, 2000 MiB, STORAGEFORGE_FILES_SCAN_MOST_MB, the scanner container's StreamMaxLength); a person's staged and
quarantined files at most USER_MOST together (10 GiB), all of them at most TOTAL_MOST (100 GiB), and never past FS_MOST (90 %) of
the staging filesystem. sweep() tells on_remove what it deletes, for the audit. A part no upload owns any more is removed after PART_KEEP (24 h), a quarantined file after
QUARANTINE_KEEP (30 days), by sweep() at start and every hour.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import threading
import time
from pathlib import Path

GiB = 1 << 30
_scan_mb = os.environ.get('STORAGEFORGE_FILES_SCAN_MOST_MB') or '2000'
if not re.fullmatch(r'[1-9][0-9]{0,3}', _scan_mb) or int(_scan_mb) > 2000:
    raise ValueError('STORAGEFORGE_FILES_SCAN_MOST_MB must be 1 to 2000 MiB')
SCAN_MOST = int(_scan_mb) << 20
FILE_MOST = min(int(os.environ.get('STORAGEFORGE_FILES_UPLOAD_MOST') or SCAN_MOST), SCAN_MOST)
USER_MOST = int(os.environ.get('STORAGEFORGE_FILES_STAGED_PER_USER') or 10 * GiB)
TOTAL_MOST = int(os.environ.get('STORAGEFORGE_FILES_STAGED_MOST') or 100 * GiB)
FS_MOST = 0.90
PART_KEEP = 24 * 3600
QUARANTINE_KEEP = 30 * 86400
CHUNK = 1 << 20
ID = re.compile(r'[0-9a-f]{24}')


class StagingError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class Staging:
    def __init__(self, folder, file_most: int = FILE_MOST, user_most: int = USER_MOST, total_most: int = TOTAL_MOST, fs_most: float = FS_MOST):
        self.folder = Path(folder)
        self.parts, self.quarantine = self.folder / 'parts', self.folder / 'quarantine'
        for d in (self.folder, self.parts, self.quarantine):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.file_most, self.user_most, self.total_most, self.fs_most = file_most, user_most, total_most, fs_most
        self._lock = threading.Lock()
        # A part counts in full against quotas, but only unwritten bytes are missing from disk_usage.
        self._owner: dict[str, tuple[str, int, int]] = {}  # part id → (user, reserved, pending)

    # ── receiving ───────────────────────────────────────────────────
    def _reserve(self, pid: str, user: str, more: int):
        """Check the limits and reserve more bytes for part pid, in one step under the lock: two uploads at once cannot both pass a
        check the other is about to use up."""
        with self._lock:
            held = self._quarantine_sizes()
            mine = sum(n for u, n, _ in self._owner.values() if u == user) + held.get(user, 0)
            total = sum(n for _, n, _ in self._owner.values()) + sum(held.values())
            if mine + more > self.user_most:
                raise StagingError(507, f'you have {self.user_most} bytes staged at most at once')
            if total + more > self.total_most:
                raise StagingError(507, 'the staging area is full: try again later')
            st = shutil.disk_usage(self.folder)
            needed = more + sum(pending for _, _, pending in self._owner.values())
            if needed > st.free or st.used + needed > st.total * self.fs_most:
                raise StagingError(507, 'the staging disk is nearly full: try again later')
            _, had, pending = self._owner.get(pid, (user, 0, 0))
            self._owner[pid] = (user, had + more, pending + more)

    def receive(self, user: str, stream, length: int | None) -> dict:
        """Read stream into a new part. {id, path, size, sha256}. StagingError when a limit is passed (the part is removed)."""
        if length is not None and length < 0:
            raise StagingError(400, 'negative upload length')
        if length is not None and length > self.file_most:
            raise StagingError(413, f'a file is at most {self.file_most} bytes here')
        pid = secrets.token_hex(12)
        path = self.parts / f'{pid}.part'
        h, size = hashlib.sha256(), 0
        self._reserve(pid, user, length or 0)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as f:
                while block := stream.read(CHUNK):
                    size += len(block)
                    if size > self.file_most:
                        raise StagingError(413, f'a file is at most {self.file_most} bytes here')
                    if length is None:
                        self._reserve(pid, user, len(block))
                    elif size > length:
                        raise StagingError(400, 'the upload is longer than its length')
                    h.update(block)
                    f.write(block)
                    f.flush()
                    with self._lock:
                        _, reserved, pending = self._owner[pid]
                        self._owner[pid] = (user, reserved, pending - len(block))
                os.fsync(f.fileno())
            if length is not None and size != length:
                raise StagingError(400, 'the upload ended before its length')
        except BaseException:
            self.drop(pid)
            raise
        return {'id': pid, 'path': path, 'size': size, 'sha256': h.hexdigest()}

    def drop(self, pid: str) -> None:
        with self._lock:
            (self.parts / f'{pid}.part').unlink(missing_ok=True)
            self._owner.pop(pid, None)

    # ── quarantine ──────────────────────────────────────────────────
    def quarantine_part(self, part: dict, user: str, verdict: dict, about: dict) -> str:
        qid = part['id']
        where = self.quarantine / qid
        meta = {**about, 'id': qid, 'user': user, 'at': int(time.time()), 'size': part['size'], 'sha256': part['sha256'], 'verdict': verdict}
        # Publish the verdict and retire the live reservation in the same quota snapshot.
        with self._lock:
            where.mkdir(mode=0o700)
            try:
                fd = os.open(where / 'verdict.tmp', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, 'w') as f:
                    json.dump(meta, f, sort_keys=True)
                os.replace(part['path'], where / 'file')
                os.replace(where / 'verdict.tmp', where / 'verdict.json')
            except BaseException:
                shutil.rmtree(where)
                part['path'].unlink(missing_ok=True)
                self._owner.pop(qid, None)
                raise
            self._owner.pop(qid, None)
        return qid

    def _quarantine_sizes(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for meta in self.quarantined():
            out[meta.get('user', '')] = out.get(meta.get('user', ''), 0) + int(meta.get('size') or 0)
        return out

    def quarantined(self, user: str | None = None) -> list[dict]:
        """What is in quarantine, newest first; only user's when a user is given (an admin sees all)."""
        out = []
        for d in self.quarantine.iterdir():
            try:
                meta = json.loads((d / 'verdict.json').read_text())
            except (OSError, ValueError):
                continue
            if user is None or meta.get('user') == user:
                out.append(meta)
        return sorted(out, key=lambda m: -m.get('at', 0))

    def remove_quarantined(self, qid: str) -> dict | None:
        if not ID.fullmatch(qid or ''):
            return None
        where = self.quarantine / qid
        with self._lock:
            try:
                meta = json.loads((where / 'verdict.json').read_text())
            except (FileNotFoundError, ValueError):
                return None
            self._remove_directory(where)
            return meta

    @staticmethod
    def _remove_directory(where: Path):
        # Keep the verdict (and its quota charge) if the payload cannot be deleted.
        (where / 'file').unlink(missing_ok=True)
        shutil.rmtree(where)

    # ── cleanup ─────────────────────────────────────────────────────
    def sweep(self, now: float | None = None, on_remove=None) -> dict:
        now = now or time.time()
        gone = {'parts': 0, 'quarantine': 0}
        for p in self.parts.iterdir():
            pid = p.name.removesuffix('.part')
            with self._lock:
                try:
                    if pid in self._owner or now - p.stat().st_mtime <= PART_KEEP:
                        continue
                    p.unlink()
                except FileNotFoundError:
                    continue
            gone['parts'] += 1
            if on_remove:
                on_remove({'kind': 'part', 'id': pid, 'user': None})
        for q in self.quarantine.iterdir():
            with self._lock:
                try:
                    meta = json.loads((q / 'verdict.json').read_text())
                except (FileNotFoundError, ValueError):
                    try:
                        meta = {'at': q.stat().st_mtime}
                    except FileNotFoundError:  # dismissed since iterdir
                        continue
                if now - meta.get('at', 0) <= QUARANTINE_KEEP:
                    continue
                self._remove_directory(q)
            gone['quarantine'] += 1
            if on_remove:
                on_remove({'kind': 'quarantine', 'id': q.name, 'user': meta.get('user'), 'sha256': meta.get('sha256'),
                           'verdict': (meta.get('verdict') or {}).get('state')})
        return gone
