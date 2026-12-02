"""A tiny app run under real gunicorn by test_body_deadline: it reads a body
the way the service's routes do, with a short deadline."""

import sys
from pathlib import Path

from flask import Flask, jsonify, request

sys.path.insert(0, str(Path(__file__).parent.parent))

import request_limits  # noqa: E402

request_limits.BODY_READ_SECONDS = 2


def create_app() -> Flask:
    app = Flask(__name__)
    app.teardown_request(request_limits.cancel_body_deadline)

    @app.route("/body", methods=["POST"])
    def body():
        request_limits.bound_body_read()
        data = request.get_data()
        if len(data) != request.content_length:
            return jsonify({"error": "short body"}), 400
        return jsonify({"length": len(data)})

    return app
