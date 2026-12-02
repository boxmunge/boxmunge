"""The canary keeps its data where a migration can carry it, as postgres."""
from pathlib import Path

import yaml

CANARY = Path(__file__).resolve().parents[1] / "canary" / "compose.yml"


def test_canary_db_keeps_its_data_in_a_named_volume_as_postgres() -> None:
    doc = yaml.safe_load(CANARY.read_text())
    db = doc["services"]["db"]
    assert db["user"] == "70:70"
    assert "pgdata:/var/lib/postgresql" in db["volumes"]
    assert doc["volumes"] == {"pgdata": {}}


def test_canary_publishes_its_port_on_loopback_only() -> None:
    doc = yaml.safe_load(CANARY.read_text())
    ports = doc["services"]["web"]["ports"]
    assert ports and all(str(p).startswith("127.0.0.1:") for p in ports)
