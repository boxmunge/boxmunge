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

# Exactly the files the gate serves (gate/app.py: its script, styles and
# appearance script, and every name in gate/static/assets.json): the pages and
# their scripts load some only at run time. tests/test_gate_assets_routed.py
# fails when the two lists differ.
GATE_ASSET_PATHS = (
    "/theme/tokens.css /theme/fonts.css /theme/fonts/*.woff2 "
    "/gate.js /gate.css /appearance.js /Geist.woff2 /GeistMono.woff2 "
    "/IBMPlexMono-Medium.woff2 /IBMPlexMono-Regular.woff2 /IBMPlexMono-SemiBold.woff2 "
    "/OFL-Geist.txt /OFL-IBMPlexMono.txt /fonts.css /icon-archive.svg /icon-auto.svg "
    "/icon-bolt.svg /icon-box.svg /icon-cancel.svg /icon-chart.svg /icon-check.svg "
    "/icon-chev.svg /icon-chevr.svg /icon-copy.svg /icon-cpu.svg /icon-down.svg "
    "/icon-download.svg /icon-edit.svg /icon-fail.svg /icon-finger.svg /icon-flame.svg "
    "/icon-grip.svg /icon-heading.svg /icon-held.svg /icon-info.svg /icon-key.svg "
    "/icon-laptop.svg /icon-list.svg /icon-lock.svg /icon-moon.svg /icon-more.svg "
    "/icon-ok.svg /icon-pause.svg /icon-phone.svg /icon-plus.svg /icon-prompt.svg "
    "/icon-quar.svg /icon-refresh.svg /icon-resize.svg /icon-restore.svg /icon-revert.svg /icon-shield.svg "
    "/icon-signout.svg /icon-sliders.svg /icon-sort.svg /icon-stale.svg /icon-stat.svg "
    "/icon-sun.svg /icon-table.svg /icon-tiles.svg /icon-timeline.svg /icon-unknown.svg "
    "/icon-unplug.svg /icon-up.svg /icon-upgrade.svg /icon-warn.svg /icon-x.svg "
    "/manifest.json /noise.svg /themes.json /tokens.css"
)


def plugin_upstream(name: str) -> str:
    return f"boxmunge-plugin-{name}.{ingress_network(name)}:8000"
from boxmunge.ui_config import validate_host


HELD_RESPONSE = "This dashboard is unavailable: its plugin failed to install or is being removed."


def generate(auth_host: str, plugins: dict[str, str], proxy_token: str,
             held: dict[str, str]) -> str:
    """Caddy sites for the auth host and each routed plugin's UI host
    (`plugins`, host -> name), and a static 503 site for each registered
    plugin that is not routed (`held`: failed or removing; required, so no
    caller can leave a reserved host without its site). Every host the
    platform reserves keeps an exact site, so no project's wildcard site
    can answer for it and receive the gate's host-only session cookie."""
    validate_host(auth_host)
    if not re.fullmatch(r"[0-9a-f]{64}", proxy_token):
        raise ValueError("Gate proxy token must be 32 random bytes encoded as lowercase hex.")
    names = [*plugins.values(), *held.values()]
    if (auth_host in plugins or auth_host in held or set(plugins) & set(held)
            or len(names) != len(set(names))):
        raise ValueError("Each UI host and plugin needs its own route, separate from the auth host.")
    sites = []
    for host in [auth_host, *sorted({*plugins, *held})]:
        validate_host(host)
        lines = [f"{host} {{", *_access_log_lines()]
        # Login exchange codes must not reach Caddy's persistent access logs.
        lines = ['                request>uri regexp "^([^?]{0,1000}).*$" "${1}"'
                 if "request>uri regexp" in line else line for line in lines]
        if host == auth_host:
            lines += ["    @gate path /login /approvals /enroll/* /approve/* /api/* " + GATE_ASSET_PATHS,
                      "    handle @gate {", "        request_body {", "            max_size 16KB", "        }", "        reverse_proxy " + GATE_UPSTREAM + " {"]
            lines += _proxy_headers(proxy_token, 12)
            lines += ["        }", "    }", '    respond "Open your dashboard to sign in." 404']
        elif host in held:
            validate_project_name(held[host])
            lines += [f'    respond "{HELD_RESPONSE}" 503']
        else:
            name = plugins[host]
            validate_project_name(name)
            lines += ["    route {", "        request_header -X-Boxmunge-Session-Proof",
                "        request_header -X-Boxmunge-Wall",
                "        request_header -X-Boxmunge-Wall-Expires",
                "        request_header -X-Boxmunge-Wall-Cookie",
                "        request_header -X-Forwarded-Uri",
                "        request_header -X-Forwarded-Method",
                "        request_header -X-Gate-Proxy",
                "        handle /__boxmunge/* {", "            request_body {", "                max_size 16KB", "            }", "            reverse_proxy " + GATE_UPSTREAM + " {"]
            lines += _proxy_headers(proxy_token, 16)
            # A literal route, so log_skip runs only once forward_auth has let
            # the request through: a signed-in owner's own requests (whose
            # 4xx are the plugin API's ordinary answers) stay out of the
            # access log CrowdSec reads, and every refused one is logged.
            lines += ["            }", "        }", "        handle {", "            route {",
                "                forward_auth " + GATE_UPSTREAM.replace(":8000", ":8001") + " {", "                    uri /forward-auth",
                "                    copy_headers X-Boxmunge-Session-Proof X-Boxmunge-Wall X-Boxmunge-Wall-Expires Set-Cookie>X-Boxmunge-Wall-Cookie"]
            lines += _proxy_headers(proxy_token, 20)
            lines += ["                }", "                log_skip",
                "                @wall_cookie header X-Boxmunge-Wall-Cookie *",
                "                header @wall_cookie +Set-Cookie {http.request.header.X-Boxmunge-Wall-Cookie}",
                "                @service_worker header Service-Worker script",
                '                respond @service_worker "Service workers are unavailable on this dashboard." 403',
                f"                reverse_proxy {plugin_upstream(name)} {{",
                "                    flush_interval -1", "                    stream_timeout 0",
                "                    transport http {", "                        read_timeout 0", "                    }",
                "                    header_up -Cookie", "                    header_up -Authorization",
                "                    header_up -X-Boxmunge-Wall-Cookie",
                "                    header_up -X-Gate-Proxy", "                    header_down -Set-Cookie",
                "                    header_down -Service-Worker-Allowed", "                }", "            }", "        }", "    }"]
        sites.append("\n".join([*lines, "}", ""]))
    return "\n".join(sites)


def _proxy_headers(token, spaces):
    pad = " " * spaces
    return [pad + "request_buffers 16KB", pad + "header_up Host {host}", pad + "header_up X-Real-IP {client_ip}",
            pad + "header_up X-Gate-Proxy " + token]
