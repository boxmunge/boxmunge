# SPDX-License-Identifier: Apache-2.0
"""The gate can reach only its own apid Unix socket."""
import hashlib
import http.client
import json
import re
import socket

APID_TIMEOUT = 5.0
# A decision on a request for access can wait for a lock (15 s), for the SSH keys to
# be written (10 s) and for two notices (10 s each) before apid answers.
ACCESS_TIMEOUT = 50.0
REPLY_MAX = 128 * 1024
# The list of requests for access says in full what each one allows.
ACCESS_REPLY_MAX = 512 * 1024


class ApidRefused(OSError):
    """Apid answered with its own message (for example during a reinstall); show it as is."""


class ChallengeExpired(ValueError):
    """The login challenge ran out before the passkey answered; the page may start another."""


class ScreenNetworkRefused(ValueError):
    """A status screen limited to other networks: keep the display's pairing and say why."""


class AppearanceUnreadable(OSError):
    """Apid explicitly reports unreadable cosmetic state, not an RPC failure."""


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("apid", timeout=APID_TIMEOUT)
        self.path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self.path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


class Apid:
    def __init__(self, path):
        self.path = path

    def __call__(self, operation, params):
        if operation == 'themes.asset':
            return self.theme_asset(params['id'], params['asset'])
        connection, reply_max = UnixConnection(self.path), REPLY_MAX
        if operation.startswith('access.'):
            connection.timeout, reply_max = ACCESS_TIMEOUT, ACCESS_REPLY_MAX
        try:
            body = json.dumps(params).encode()
            if operation == 'themes.list':
                connection.request('GET', '/v1/themes')
            else:
                connection.request("POST", "/v1/gate/" + operation, body,
                                   {"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(reply_max + 1)
            if len(raw) > reply_max:
                raise ValueError("Apid response is too large. Inspect the apid log over SSH.")
            try:
                doc = json.loads(raw)
            except (ValueError, UnicodeError) as exc:
                raise OSError("Apid response is not valid JSON. Inspect its service log over SSH.") from exc
            if not isinstance(doc, dict) or type(doc.get('ok')) is not bool:
                raise OSError("Apid response has an unexpected shape. Inspect its service log over SSH.")
            if response.status != 200 or not doc.get("ok"):
                error = doc.get("error", {})
                if not isinstance(error, dict):
                    raise OSError("Apid response has an unexpected error. Inspect its service log over SSH.")
                message = error.get("message", "Apid refused the request. Start again.")
                if (operation == "appearance.get" and error.get("code") == "failed"
                        and error.get("details") == {"reason": "appearance_unreadable"}):
                    raise AppearanceUnreadable(message)
                if error.get("details") == {"reason": "challenge_expired"}:
                    raise ChallengeExpired(message)
                if error.get("code") == "forbidden" and error.get("details") == {"reason": "screen_network"}:
                    raise ScreenNetworkRefused(message)
                if error.get("code") in ("approval_invalid", "forbidden", "invalid_params"):
                    raise ValueError(message)
                if error.get("code") == "unavailable":
                    raise ApidRefused(message)  # apid's own text, for example during a reinstall
                raise OSError(message)
            if 'data' not in doc:
                raise OSError("Apid response is missing its data. Inspect its service log over SSH.")
            return doc["data"]
        except http.client.HTTPException as exc:
            raise OSError("Cannot read the apid response. Inspect the apid service over SSH.") from exc
        finally:
            connection.close()

    def theme_asset(self, identity, asset):
        if (not re.fullmatch(r"[a-z][a-z0-9-]{1,31}", identity)
                or not (asset in {"tokens.css", "fonts.css"}
                        or re.fullmatch(r"fonts/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.woff2", asset))):
            raise ValueError("The gate loads only compiled tokens and fonts.")
        connection = UnixConnection(self.path)
        try:
            connection.request("GET", "/v1/themes/" + identity + "/" + asset)
            response = connection.getresponse()
            data = response.read(1024 * 1024 + 1)
            expected = "font/woff2" if asset.endswith(".woff2") else "text/css"
            if response.status == 404:
                raise ValueError("Selected theme asset is missing or broken.")
            if response.status != 200:
                raise OSError("Cannot fetch the selected theme's compiled tokens or fonts.")
            if (len(data) > 1024 * 1024 or response.getheader("Content-Type") != expected
                    or response.getheader("ETag") != '"' + hashlib.sha256(data).hexdigest() + '"'):
                raise ValueError("Selected theme asset has an invalid size, type or sha256.")
            return data, expected
        except http.client.HTTPException as exc:
            raise OSError("Cannot read the apid response. Inspect the apid service over SSH.") from exc
        finally:
            connection.close()
