# SPDX-License-Identifier: Apache-2.0
"""Explicitly granted security views and browser-bound current-session reads."""
import os
from urllib.parse import parse_qs, urlsplit

from boxmunge.api.admission import canonical, parse
from boxmunge.api.passkeys import PasskeyStore
from boxmunge.api.plugin_permissions import enforce
from boxmunge.api.security_ceremony import SECURITY_VIEWS, consume
from boxmunge.api.principal import Principal, PrincipalKind
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.webauthn import VerificationError, decode, encode
from boxmunge.fs_nofollow import open_regular_nofollow


NOT_FOUND = "Choose sessions, passkeys, signins, audit log or shield; only log views take pagination fields."


def shield_view(host):
    """Who is banned and who set off what in the last day (addresses, countries, networks)."""
    from boxmunge.host_metrics.sampler import SamplerFailed
    try:
        return host.shield(detail=True)
    except SamplerFailed as exc:
        raise ActionError(ErrorCode.FAILED, "The traffic watcher stopped; it restarts within 30 seconds. "
                                            "Inspect the operational log if this repeats.") from exc


def log_page(path, cursor=None, limit=50, *, signins=False):
    """Bound each scan, pin one log inode and return an opaque byte cursor."""
    fd = open_regular_nofollow(path, os.O_RDONLY)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        offset = 0
        if cursor is not None:
            try:
                value = parse(decode(cursor, maximum=256).decode())
                if (not isinstance(value, list) or len(value) != 3 or any(type(v) is not int or v < 0 for v in value)
                        or value[:2] != [st.st_dev, st.st_ino] or value[2] > st.st_size):
                    raise ValueError("log changed")
                offset = value[2]
                if offset:
                    stream.seek(offset - 1)
                    if stream.read(1) != b"\n":
                        raise ValueError("cursor is not at a record boundary")
            except (ValueError, UnicodeError, TypeError) as exc:
                raise ActionError(ErrorCode.INVALID_PARAMS, "Log cursor is invalid or the log rotated. Start again without cursor.") from exc
        stream.seek(offset)
        entries, scanned = [], 0
        while scanned < limit and stream.tell() - offset < 512 * 1024:
            start = stream.tell()
            raw = stream.readline(256 * 1024 + 1)
            if len(raw) > 256 * 1024:
                raise ActionError(ErrorCode.UNAVAILABLE, "A log entry exceeds 256 KiB. Inspect the apid log over SSH.")
            if not raw or not raw.endswith(b"\n"):
                stream.seek(start)  # retry an append still in progress on the next page
                break
            try:
                entry = parse(raw.decode())
                if not isinstance(entry, dict):
                    raise ValueError("expected a record")
            except (ValueError, UnicodeError) as exc:
                raise ActionError(ErrorCode.UNAVAILABLE, "The apid log contains an unreadable entry. Inspect audit-seal over SSH.") from exc
            scanned += 1
            if signins:
                if entry.get("action") != "ui.login_complete" or entry.get("outcome") not in {"succeeded", "failed"}:
                    continue
                entry = {"ts": entry.get("ts"), "outcome": entry["outcome"],
                         "host": (entry.get("params") or {}).get("host")}
            entries.append(entry)
        cursor = encode(canonical([st.st_dev, st.st_ino, stream.tell()]).encode())
        return {"entries": entries, "cursor": cursor,
                "next_cursor": cursor if stream.tell() < os.fstat(stream.fileno()).st_size else None}


def route(app, method, target, body):
    parsed = urlsplit(target)
    own = parsed.path == "/v1/session"
    if not own and not parsed.path.startswith("/v1/security/"):
        return None
    auth = app._invoker._authorization
    if auth is None or app._principal.kind is not PrincipalKind.PLUGIN:
        raise ActionError(ErrorCode.FORBIDDEN, "Security views need an installed plugin and its gate.")
    grant = auth.grants.authorize(app._principal, {})
    if own:
        if method != "POST" or parsed.query:
            raise ActionError(ErrorCode.INVALID_PARAMS, "POST one fresh session_proof to /v1/session.")
        try:
            doc = parse(body.decode()) if body else {}
            if not isinstance(doc, dict) or set(doc) != {"session_proof"}:
                raise VerificationError("Send only a fresh gate session_proof.")
            sid = auth.sessions.consume(doc["session_proof"], app._principal.name, host=grant.host)["session"]
            result = auth.sessions.info(sid, host=grant.host)
        except (ValueError, UnicodeError, VerificationError) as exc:
            raise ActionError(ErrorCode.APPROVAL_INVALID, str(exc)) from exc
    else:
        enforce(auth.paths, grant, "security.summary", {})
        if method != "GET":
            raise ActionError(ErrorCode.FORBIDDEN, "Security views are read-only. Session endings need sessions.end approval; passkeys remain SSH-only.")
        try:
            query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=3)
            if set(query) - {"cursor", "limit", "approval_id"} or any(len(v) != 1 for v in query.values()):
                raise ValueError("unknown or repeated field")
            limit = int(query.get("limit", ["50"])[0])
            if not 1 <= limit <= 200:
                raise ValueError("limit")
        except ValueError as exc:
            raise ActionError(ErrorCode.INVALID_PARAMS, "Use cursor and limit (1–200) at most once.") from exc
        approval_id = query.pop("approval_id", [None])[0]
        view = parsed.path.removeprefix("/v1/security/")
        if view not in SECURITY_VIEWS or (query and view in {"sessions", "passkeys", "shield"}):
            raise ActionError(ErrorCode.NOT_FOUND, NOT_FOUND)
        consume(auth, app._principal, "security.summary", {"view": view},
                {"approval_id": approval_id} if approval_id else None)
        operator = Principal.operator("ssh")
        if parsed.path == "/v1/security/sessions" and not query:
            result = {"sessions": [{**auth.sessions.info(s["id"], host=s["host"]), "credential": s["credential"]}
                                   for s in auth.sessions.listing(operator)]}
            from boxmunge.api.wall_sessions import WallSessions
            result['sessions'].extend(WallSessions.live(auth.paths).listing())
        elif parsed.path == "/v1/security/passkeys" and not query:
            result = {"passkeys": PasskeyStore(auth.paths).listing(operator)}
        elif parsed.path == "/v1/security/shield" and not query:
            result = shield_view(app._invoker._host)
        elif parsed.path in {"/v1/security/audit", "/v1/security/signins"}:
            result = log_page(auth.paths.audit_log, query.get("cursor", [None])[0], limit,
                              signins=parsed.path.endswith("/signins"))
        else:
            raise ActionError(ErrorCode.NOT_FOUND, NOT_FOUND)
    if not own:
        enforce(auth.paths, grant, "security.summary", {})
    if auth.grants.authorize(app._principal, {}) != grant:
        raise ActionError(ErrorCode.FORBIDDEN, "Plugin permission changed. Reconnect and retry.")
    from boxmunge.api.server import ok_body
    return 200, ok_body(result)
