"""The named-plan store: move plans, change plans and storage tasks are each a named JSON body in a table of the same
shape (an id column, name, body_json, created_at, updated_at, updated_by). save() is the one write for all three.

Each kind keeps its own normalising, its own reads and its own error texts: the caller passes the texts in.
"""
from __future__ import annotations

import json
import time

from .db import Conn

# table -> its id column; the table and column names go into SQL, so only these are accepted
TABLES = {'move_plans': 'plan_id', 'change_plans': 'plan_id', 'storage_tasks': 'task_id'}


def save(conn: Conn, table: str, body: dict, actor: str, row_id: int | None, *, exists: str, missing: str) -> int:
    """Store body (already normalised, with a 'name') in table as row row_id, or as a new row when row_id is None;
    returns the id. Another row with the same name in any case raises ValueError(exists.format(name=...)), a row_id
    that is not there raises LookupError(missing.format(id=...)). The name check runs under the write lock, so two
    saves of one new name at once can't both pass it."""
    id_col = TABLES[table]
    now = int(time.time())
    p = {'n': body['name'], 'b': json.dumps(body), 't': now, 'a': actor}
    with conn.tx():
        clash = conn.scalar(f'SELECT {id_col} FROM {table} WHERE lower(name) = lower(:n)', {'n': body['name']})
        if clash and clash != row_id:
            raise ValueError(exists.format(name=body['name']))
        if row_id:
            if not conn.scalar(f'SELECT 1 FROM {table} WHERE {id_col} = :i', {'i': row_id}):
                raise LookupError(missing.format(id=row_id))
            conn.execute(f'UPDATE {table} SET name = :n, body_json = :b, updated_at = :t, updated_by = :a WHERE {id_col} = :i',
                         {**p, 'i': row_id})
            return row_id
        return conn.scalar(f"""INSERT INTO {table} (name, body_json, created_at, updated_at, updated_by)
                               VALUES (:n, :b, :t, :t, :a) RETURNING {id_col}""", p)
