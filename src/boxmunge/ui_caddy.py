# SPDX-License-Identifier: Apache-2.0
"""Gate routes are separate from ordinary project routes and plugin assets."""
import re

from boxmunge.caddy import _access_log_lines
from boxmunge.paths import validate_project_name
from boxmunge.plugin_overlay import GATE_NETWORK, ingress_network

# Upstreams are network-qualified: Docker's DNS then answers them from that
# internal network alone. A bare name such as boxmunge-gate would also be
# looked up on boxmunge-proxy, where any project's routed service could
# answer as the gate and receive session cookies and the proxy token.
GATE_UPSTREAM = f"boxmunge-gate.{GATE_NETWORK}:8000"


def plugin_upstream(name: str) -> str:
    return f"boxmunge-plugin-{name}.{ingress_network(name)}:8000"
from boxmunge.ui_config import validate_host


def generate(auth_host: str, plugins: dict[str, str], proxy_token: str) -> str:
    validate_host(auth_host)
    if not re.fullmatch(r"[0-9a-f]{64}", proxy_token):
        raise ValueError("Gate proxy token must be 32 random bytes encoded as lowercase hex.")
    if auth_host in plugins or len(plugins) != len(set(plugins.values())):
        raise ValueError("Each UI host and plugin needs its own route, separate from the auth host.")
    sites = []
    for host in [auth_host, *sorted(plugins)]:
        validate_host(host)
        lines = [f"{host} {{", *_access_log_lines()]
        # Login exchange codes must not reach Caddy's persistent access logs.
        lines = ['                request>uri regexp "^([^?]{0,1000}).*$" "${1}"'
                 if "request>uri regexp" in line else line for line in lines]
        if host == auth_host:
            lines += ["    @gate path /login /enroll/* /approve/* /api/* /gate.js /gate.css",
                      "    handle @gate {", "        request_body {", "            max_size 16KB", "        }", "        reverse_proxy " + GATE_UPSTREAM + " {"]
            lines += _proxy_headers(proxy_token, 12)
            lines += ["        }", "    }", '    respond "Open /login to sign in." 404']
        else:
            name = plugins[host]
            validate_project_name(name)
            lines += ["    route {", "        request_header -X-Boxmunge-Session-Proof",
                "        request_header -X-Gate-Proxy",
                "        handle /__boxmunge/* {", "            request_body {", "                max_size 16KB", "            }", "            reverse_proxy " + GATE_UPSTREAM + " {"]
            lines += _proxy_headers(proxy_token, 16)
            lines += ["            }", "        }", "        handle {",
                "            forward_auth " + GATE_UPSTREAM.replace(":8000", ":8001") + " {", "                uri /forward-auth",
                "                copy_headers X-Boxmunge-Session-Proof"]
            lines += _proxy_headers(proxy_token, 16)
            lines += ["            }", "            @service_worker header Service-Worker script",
                '            respond @service_worker "Service workers are unavailable on this dashboard." 403',
                f"            reverse_proxy {plugin_upstream(name)} {{",
                "                flush_interval -1", "                stream_timeout 0",
                "                transport http {", "                    read_timeout 0", "                }",
                "                header_up -Cookie", "                header_up -Authorization",
                "                header_up -X-Gate-Proxy", "                header_down -Set-Cookie",
                "                header_down -Service-Worker-Allowed", "            }", "        }", "    }"]
        sites.append("\n".join([*lines, "}", ""]))
    return "\n".join(sites)


def _proxy_headers(token, spaces):
    pad = " " * spaces
    return [pad + "request_buffers 16KB", pad + "header_up Host {host}", pad + "header_up X-Real-IP {client_ip}",
            pad + "header_up X-Gate-Proxy " + token]
