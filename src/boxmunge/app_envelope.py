# SPDX-License-Identifier: Apache-2.0
"""The exact signed request sent by apid to a project's private admin socket."""
import base64
import hashlib
import secrets
import time


def encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def message(method, path, body, headers):
    fields = ["boxmunge-app-v1", headers["Boxmunge-Key-Id"], method, path,
        hashlib.sha256(body).hexdigest(), headers["Boxmunge-Project"], headers["Boxmunge-Principal"],
        headers["Boxmunge-Approval"], headers["Boxmunge-Timestamp"], headers["Boxmunge-Expires"], headers["Boxmunge-Nonce"]]
    return ("\n".join(fields) + "\n").encode("utf-8")


def sign(key, method, path, body, project_id, principal, approval=None, *, now=None, nonce=None):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    timestamp = int(time.time() if now is None else now)
    headers = {"Boxmunge-Key-Id": hashlib.sha256(public).hexdigest(), "Boxmunge-Project": project_id,
        "Boxmunge-Principal": principal, "Boxmunge-Approval": approval or "-",
        "Boxmunge-Timestamp": str(timestamp), "Boxmunge-Expires": str(timestamp + 60),
        "Boxmunge-Nonce": encode(secrets.token_bytes(32) if nonce is None else nonce)}
    headers["Boxmunge-Signature"] = encode(key.sign(message(method, path, body, headers)))
    return headers
