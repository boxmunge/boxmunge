# SPDX-License-Identifier: Apache-2.0
"""project.certs_retry: the `certs retry` core (certs_retry) as an operate
job under the project lock. A retry that leaves a host without a valid
certificate fails the job (`certs retry` exits 1); its output says why."""
from __future__ import annotations

from typing import Any

from boxmunge.api.actions._operate import operate_job, run_core
from boxmunge.api.context import ActionContext
from boxmunge.api.schema import (
    BOOLEAN, NULLABLE_INTEGER, NULLABLE_STRING, STRING, arr, enum, nullable, obj,
)
from boxmunge.cert_probe import STATES
from boxmunge.certs_retry import retry_locked
from boxmunge.dns_preflight import dns_pending

PROBE = obj({"host": STRING, "state": enum(*STATES), "detail": STRING,
             "issuer": NULLABLE_STRING, "not_after": NULLABLE_STRING,
             "days_left": NULLABLE_INTEGER})
HOST = obj({"host": STRING, "issued": BOOLEAN, "probe": PROBE,
            "last_error": nullable(obj({"ts": STRING, "message": STRING}))})
RESULT = obj({"hosts": arr(HOST), "all_issued": BOOLEAN})


def _retry(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    with dns_pending(params.get("dns_pending", False)):
        outcome = retry_locked(params["project"], ctx.paths)
    run_core("certs retry", lambda: outcome.rc)
    return outcome.result()


ACTIONS = (
    operate_job(
        "project.certs_retry",
        "Ask Caddy again now for the project's missing certificates: DNS preflight, "
        "at most once per 15 minutes on this box, a forced Caddy reload, then up to 2 minutes of "
        "watching (certs retry).",
        params={"dns_pending": {
            **BOOLEAN,
            "description": "Retry although the hosts do not all point at this box yet "
                           "(--dns-pending)."}},
        result=RESULT, handler=_retry, cli="certs",
    ),
)
