# SPDX-License-Identifier: Apache-2.0
"""A separate private WSGI admin listener. Never mount this on public HTTP."""
import json
import os
import sqlite3
from urllib.parse import parse_qs

from boxmunge_admin import SQLiteReplay, VerificationError, listen_wsgi, load_project_keys, verify_request

DATABASE = os.environ.get("ADMIN_DATABASE", "/data/admin.sqlite")
replay = SQLiteReplay(DATABASE)
with sqlite3.connect(DATABASE) as db:
    db.execute("CREATE TABLE IF NOT EXISTS counters (id INTEGER PRIMARY KEY, value INTEGER NOT NULL)")
    db.execute("INSERT OR IGNORE INTO counters VALUES (1, 0)")
    db.execute("CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY, value INTEGER NOT NULL)")


def app(environ, start_response):
    status, result = "200 OK", {}
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
        if not 0 <= length <= 16384:
            raise ValueError("Body is too large")
        body = environ["wsgi.input"].read(length)
        method, path = environ["REQUEST_METHOD"], environ["PATH_INFO"]
        target = environ["boxmunge.raw_target"]
        headers = environ["boxmunge.headers"]
        verify_request(method, target, body, headers, **load_project_keys(), claim_nonce=replay)
        with sqlite3.connect(DATABASE) as db:
            if method == "POST" and path == "/admin/increment":
                args = json.loads(body)
                if set(args) != {"amount"} or type(args["amount"]) is not int or not 1 <= args["amount"] <= 10:
                    raise ValueError("amount must be an integer from 1 to 10")
                db.execute("UPDATE counters SET value = value + ? WHERE id = 1", (args["amount"],))
                db.execute("INSERT INTO history(value) SELECT value FROM counters WHERE id = 1")
            elif method == "GET" and path == "/admin/history":
                query = parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True, max_num_fields=1)
                cursor = query.get("cursor", ["0"])[0]
                if set(query) - {"cursor"} or not cursor.isascii() or not cursor.isdecimal():
                    raise ValueError("Invalid history cursor")
                after = int(cursor)
                if after > 2**63 - 1:
                    raise ValueError("Invalid history cursor")
                rows = db.execute("SELECT id, value FROM history WHERE id > ? ORDER BY id LIMIT 3", (after,)).fetchall()
                result = {"items": [{"id": row[0], "value": row[1]} for row in rows[:2]]}
                if len(rows) > 2:
                    result["next_cursor"] = str(rows[1][0])
            elif method != "GET" or path != "/admin/stats":
                raise ValueError("Unknown admin endpoint")
            if path != "/admin/history":
                result = {"count": db.execute("SELECT value FROM counters WHERE id = 1").fetchone()[0]}
    except VerificationError:
        status, result = "403 Forbidden", {"error": "Request signature or replay claim was refused"}
    except (ValueError, sqlite3.Error):
        status, result = "400 Bad Request", {"error": "Invalid request or unavailable database"}
    raw = json.dumps(result).encode()
    start_response(status, [("Content-Type", "application/json"), ("Content-Length", str(len(raw)))])
    return [raw]


if __name__ == "__main__":
    listen_wsgi(app)
