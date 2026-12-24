# SPDX-License-Identifier: Apache-2.0
"""Usage text of `access`."""

ACCESS_USAGE: dict[str, str] = {
    "access": """\
Usage: boxmunge access whoami [--json]
       boxmunge access import-keys
       boxmunge access render

whoami: the key you are using, its projects and what it may do on each.

deploy's SSH keys, as root: sudo boxmunge-server access <verb>. sshd reads them
from files rendered from the access file, not from ~deploy/.ssh/authorized_keys.
import-keys enrols each key in ~deploy/.ssh/authorized_keys that is not enrolled
yet as the owner's, then renders. render writes sshd's files again, for when
health says they are out of date.""",
}
