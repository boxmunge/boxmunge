# SPDX-License-Identifier: Apache-2.0
"""box_addresses: the config's public_addresses win; otherwise the global
addresses on the interfaces; none at all is an error naming the setting."""
from __future__ import annotations

import json
import subprocess

import pytest

from boxmunge.box_addresses import BoxAddressError, box_addresses, interface_addresses
from boxmunge.config import load_config

IP_JSON = json.dumps([
    {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "scope": "host"}]},
    {"ifname": "eth0", "addr_info": [
        {"family": "inet", "local": "8.8.4.4", "scope": "global"},
        {"family": "inet6", "local": "2606:4700:4700::1001", "scope": "global"},
        {"family": "inet6", "local": "fe80::1", "scope": "link"}]},
    {"ifname": "docker0", "addr_info": [{"family": "inet", "local": "172.17.0.1",
                                         "scope": "global"}]},
    {"ifname": "wg0", "addr_info": [{"family": "inet6", "local": "fd00::2", "scope": "global"}]},
])


def _ip(stdout: str = IP_JSON, rc: int = 0):
    def run(cmd, **_kwargs):
        assert cmd == ["ip", "-j", "addr", "show"]
        return subprocess.CompletedProcess(cmd, rc, stdout, "boom" if rc else "")
    return run


def _config(paths, extra: str = "") -> None:
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("hostname: box.example.com\n"
                                 + extra)


def test_only_globally_routable_interface_addresses_count() -> None:
    assert interface_addresses(_ip()) == ["2606:4700:4700::1001", "8.8.4.4"]


def test_the_dns_preflights_own_test_is_used() -> None:
    """Site-local fec0::/10 (QEMU's user network hands it out), multicast and
    the 6to4 relay pass Python's is_global on some versions; the DNS
    preflight (dns_view.queryable) never counts them, so neither does this."""
    odd = json.dumps([{"ifname": "ens3", "addr_info": [
        {"family": "inet6", "local": "fec0::5054:ff:fe12:3456", "scope": "site"},
        {"family": "inet", "local": "192.88.99.1", "scope": "global"},
        {"family": "inet6", "local": "2001:db8:1::5", "scope": "global"},
        {"family": "inet6", "local": "2a01:4f8::1", "scope": "global"}]}])
    assert interface_addresses(_ip(odd)) == ["2a01:4f8::1"]


def test_the_configured_addresses_win(paths) -> None:
    _config(paths, 'public_addresses: ["203.0.113.10", "2001:db8::10"]\n')
    found, source = box_addresses(paths, run=_ip())
    assert found == ["203.0.113.10", "2001:db8::10"] and "public_addresses" in source


def test_no_address_anywhere_names_the_setting(paths) -> None:
    _config(paths)
    with pytest.raises(BoxAddressError, match="public_addresses"):
        box_addresses(paths, run=_ip("[]"))


@pytest.mark.parametrize("value", ["203.0.113.10", "[not-an-ip]", "[]"],
                         ids=["not-a-list", "bad-entry", "empty"])
def test_a_wrong_setting_is_refused_without_its_value(paths, value) -> None:
    _config(paths, f"public_addresses: {value}\n")
    with pytest.raises(BoxAddressError) as e:
        box_addresses(paths, run=_ip())
    assert "public_addresses" in str(e.value) and "not-an-ip" not in str(e.value)


def test_the_host_config_check_names_a_wrong_setting(paths) -> None:
    from boxmunge.config import ConfigError
    _config(paths, "public_addresses: [nope]\n")
    with pytest.raises(ConfigError, match="'public_addresses' in .* must be a list of quoted IP"):
        load_config(paths, strict=True)


def test_ip_failing_is_an_error_not_an_empty_answer() -> None:
    with pytest.raises(BoxAddressError, match="exit 1"):
        interface_addresses(_ip("", rc=1))


@pytest.mark.parametrize("value", ['{resolvers: []}', '{resolvers: [nope]}', '[9.9.9.9]',
                                   '{resolvers: ["9.9.9.9"], extra: 1}'],
                         ids=["empty", "bad-entry", "not-a-mapping", "unknown-key"])
def test_a_wrong_dns_setting_is_named(paths, value) -> None:
    from boxmunge.config import ConfigError
    _config(paths, f"dns: {value}\n")
    with pytest.raises(ConfigError, match="'dns' in .* must be"):
        load_config(paths, strict=True)
    _config(paths, 'dns: {resolvers: ["9.9.9.9"]}\n')
    load_config(paths, strict=True)
