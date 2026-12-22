"""boxmunge test-alert — send a test alert to every alert channel."""

import sys
from datetime import datetime, timezone

from boxmunge.alert_channels import channels
from boxmunge.alert_channels.send import Alert, deliver
from boxmunge.config import load_config, ConfigError
from boxmunge.paths import BoxPaths


def cmd_test_alert(args: list[str]) -> None:
    """Send a test alert to every configured channel and say what each did."""
    from boxmunge.commands.argv import parse_args
    parse_args("test-alert", args)
    paths = BoxPaths()

    try:
        config = load_config(paths, strict=True)
    except ConfigError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)

    usable, broken = channels(config)
    for label, problem in broken:
        print(f"  {label}: not used: {problem}", file=sys.stderr)
    if not usable:
        print("ERROR: no alert channel is configured in boxmunge.yml", file=sys.stderr)
        print("Set pushover.user_key and pushover.app_token, or add an entry under "
              "alerts.channels")
        sys.exit(1)

    print(f"Sending a test alert to {len(usable)} channel(s)...")
    # Through deliver, as notify sends, so each channel's health row records it.
    alert = Alert(box=str(config["hostname"]), title="test alert",
                  message="If you see this, alerting from this box works.", priority=0,
                  component="test-alert", time=datetime.now(timezone.utc))
    outcomes = deliver(paths, usable, alert)
    for o in outcomes:
        print(f"  {o.name} ({o.type}): " + ("delivered" if o.delivered else o.reason))
    failed = sum(not o.delivered for o in outcomes)
    if failed:
        print(f"ERROR: {failed} of {len(outcomes)} channel(s) did not deliver the test alert.",
              file=sys.stderr)
        sys.exit(1)
    print("Test alert delivered to every channel.")
    sys.exit(0)
