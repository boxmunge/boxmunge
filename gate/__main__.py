# SPDX-License-Identifier: Apache-2.0
import argparse
import json
import threading
from pathlib import Path

from gate.app import Gate, Server
from gate.client import Apid


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=Path("/config/gate.json"))
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    key = Path(config["proof_key_file"]).read_bytes()
    proxy_token = Path(config["proxy_token_file"]).read_text().strip()
    if len(key) != 32 or len(proxy_token) < 32:
        raise ValueError("Gate proof key or proxy token is invalid. Re-run gate provisioning over SSH.")
    gate = Gate(config, Apid(config["api_socket"]), key, proxy_token)
    with Server(("0.0.0.0", 8000), gate) as server, Server(("0.0.0.0", 8001), gate, forward_only=True) as forward:
        thread = threading.Thread(target=forward.serve_forever, daemon=True)
        thread.start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            forward.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
