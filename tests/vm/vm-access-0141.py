#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""VM rehearsal of project keys, access requests, the self-test and restore
rehearsals (0.14.1). See tests/vm/README.md, "Project keys, 0.14.1".

    vm-access-0141.py boot                 a raw Debian VM, snapshot "raw"
    vm-access-0141.py prepare BASE         build a base from its parent, snapshot it
    vm-access-0141.py rows GROUP|ID...     run rows on the VM as it is
    vm-access-0141.py restore BASE | snapshot NAME | off | list | report
    vm-access-0141.py sh USER [KEY] -- COMMAND
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import access0141_bases as bases  # noqa: E402
import access0141_box as box  # noqa: E402
import access0141_report as report  # noqa: E402

for module in report.ROW_MODULES:
    __import__(module)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("verb", choices=("boot", "prepare", "rows", "restore", "snapshot", "start",
                                         "off", "cut", "list", "report", "sh", "root"))
    parser.add_argument("args", nargs="*")
    options = parser.parse_args()
    box.prepare()
    args = options.args
    if options.verb == "boot":
        bases.boot_raw()
    elif options.verb == "prepare":
        for name in args:
            bases.prepare(name)
    elif options.verb == "rows":
        chosen = [ident for want in args for ident in box.ROWS
                  if ident == want or ident.split(".")[0] == want]
        if not chosen:
            parser.error("no such row")
        return 1 if [i for i in chosen if box.run_row(i) == "FAIL"] else 0
    elif options.verb in ("restore", "snapshot"):
        getattr(box, options.verb)(*args)
    elif options.verb == "start":
        box.start()
    elif options.verb in ("off", "cut"):
        box.power_off(cut=options.verb == "cut")
    elif options.verb == "list":
        for ident, entry in box.ROWS.items():
            print(f"{ident:10} {entry['base']:10} {entry['title']}")
    elif options.verb == "report":
        report.write()
    elif options.verb == "root":
        done = box.ssh("supervisor", box.root_command(" ".join(args)), timeout=3000)
        print(done.stdout + done.stderr, end="")
        return done.returncode
    else:
        done = box.ssh(args[0], " ".join(args[2:]), identity=args[1], timeout=3000)
        print(done.stdout + done.stderr, end="")
        return done.returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())
