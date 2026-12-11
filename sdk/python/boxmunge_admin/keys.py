# SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import os
import stat
import uuid

from .verify import decode


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate public key document fields are refused.")
        result[key] = value
    return result


def load_project_keys(path=None):
    path = path or os.environ.get("BOXMUNGE_ADMIN_KEYS")
    if not path:
        raise ValueError("Set BOXMUNGE_ADMIN_KEYS to the platform public key file.")
    for attempt in range(3):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            entry = os.fstat(stream.fileno())
            if stat.S_ISREG(entry.st_mode) and entry.st_nlink == 0 and attempt < 2:
                continue  # atomic publication retired the inode after open; reload its name
            if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1 or entry.st_size > 16384:
                raise ValueError("Public key file is not a small regular file.")
            doc = json.loads(stream.read(16385), object_pairs_hook=_unique_object)
            break
    if not isinstance(doc, dict) or set(doc) != {"version", "project", "keys"} or type(doc["version"]) is not int or doc["version"] != 1 or not isinstance(doc["keys"], list) or not 1 <= len(doc["keys"]) <= 8 or not isinstance(doc["project"], str) or str(uuid.UUID(doc["project"])) != doc["project"]:
        raise ValueError("Platform public key file is invalid.")
    keys = {}
    for key in doc["keys"]:
        if not isinstance(key, dict) or set(key) != {"id", "public"}:
            raise ValueError("Platform public key entry is invalid.")
        raw = decode(key["public"], 32)
        if hashlib.sha256(raw).hexdigest() != key["id"]:
            raise ValueError("Public key id does not match its bytes.")
        if key["id"] in keys:
            raise ValueError("Duplicate public key ids are refused.")
        keys[key["id"]] = raw
    return {"audience": doc["project"], "keys": keys}
