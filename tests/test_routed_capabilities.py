# SPDX-License-Identifier: Apache-2.0
import pytest
from boxmunge.proxy_names import Holder, holder, merged_problems

def _model(**services: dict) -> dict:
    return {"networks": {"default": {"name": "shop_default"},
                         "boxmunge-proxy": {"name": "boxmunge-proxy", "external": True}},
            "services": services}


def _routed(*caps: str) -> dict:
    svc: dict[str, object] = {"networks": {"default": {},
                        "boxmunge-proxy": {"aliases": ["shop-web"], "gw_priority": -1}}}
    if caps:
        svc["cap_add"] = list(caps)
    return svc


def _shop() -> Holder:
    manifest = {"project": "shop", "services": {
        "web": {"type": "frontend", "port": 8080, "routes": [{"path": "/"}]},
        "db": {"type": "backend", "port": 5432, "internal": True}}}
    return holder("shop", manifest, staging=False)


@pytest.mark.parametrize("cap", ["NET_RAW", "cap_net_admin", " net_raw ", "ALL"])
def test_routed_services_cannot_hold_spoofing_capabilities(cap: str) -> None:
    problems = merged_problems(_model(web=_routed(cap), db={}), _shop())
    assert len(problems) == 1 and "service web adds" in problems[0]
    assert "shares boxmunge-proxy" in problems[0]


def test_internal_services_keep_network_capabilities() -> None:
    db = {"cap_add": ["NET_ADMIN"]}
    assert merged_problems(_model(web=_routed("CHOWN"), db=db), _shop()) == []


@pytest.mark.parametrize('field,value', [
    ('cap_add', ['NET_ADMIN']), ('cap_add', ['cap_net_raw']), ('cap_add', ['ALL']),
    ('privileged', True),
])
def test_namespace_sidecars_cannot_gain_shared_network_capabilities(field, value):
    model = _model(web=_routed(), side={'network_mode': 'service:web'},
                   nested={'network_mode': 'service:side', field: value})
    problems = merged_problems(model, _shop())
    assert any('service nested' in p for p in problems)


def test_privileged_routed_service_is_refused_even_with_cap_drop_all():
    model = _model(web={**_routed(), 'privileged': True, 'cap_drop': ['ALL']})
    assert any('privileged' in p for p in merged_problems(model, _shop()))


@pytest.mark.parametrize('staging', [False, True])
@pytest.mark.parametrize('security', [{'profile': 'off', 'reason': 'custom runtime'},
                                     {'cap_drop': []}, {}])
def test_overlay_drops_default_net_raw_for_every_routed_namespace(security, staging, capsys):
    import yaml
    from boxmunge.compose import generate_compose_override, generate_staging_compose_override
    manifest = {'project': 'shop', 'security': security, 'services': {
        'web': {'port': 8080, 'routes': [{'path': '/'}]}}}
    model = {'services': {'web': {'image': 'nginx'},
                          'side': {'network_mode': 'service:web'},
                          'nested': {'network_mode': 'service:side'},
                          'internal': {'image': 'redis'}}}
    render = generate_staging_compose_override if staging else generate_compose_override
    services = yaml.safe_load(render(manifest, user_compose=model))['services']
    for name in ('web', 'side', 'nested'):
        assert 'NET_RAW' in services[name]['cap_drop']
    if security.get('profile') == 'off':
        assert 'internal' not in services
    assert capsys.readouterr().out == ''  # a render prints nothing; the deploy says it


@pytest.mark.parametrize('security, own, named', [
    ({'profile': 'off', 'reason': 'custom runtime'}, None, ['nested', 'side', 'web']),
    ({'cap_drop': []}, None, ['nested', 'side', 'web']),
    ({}, None, []),  # the default profile drops NET_RAW already: nothing to say
    ({'cap_drop': []}, ['ALL'], ['nested', 'side']),
    ({'profile': 'off', 'reason': 'custom runtime'}, [' cap_net_raw '], ['nested', 'side'])])
def test_a_deploy_says_once_which_routed_services_lose_net_raw(paths, monkeypatch, capsys,
                                                               security, own, named):
    from boxmunge import security_warn
    logged = []
    monkeypatch.setattr(security_warn, 'log_operation',
                        lambda component, message, paths, project=None, detail=None: logged.append(detail))
    manifest = {'project': 'shop', 'security': security, 'services': {
        'web': {'port': 8080, 'routes': [{'path': '/'}]}}}
    web = {'image': 'nginx', **({'cap_drop': own} if own else {})}
    model = {'services': {'web': web, 'side': {'network_mode': 'service:web'},
                          'nested': {'network_mode': 'service:side'}, 'internal': {'image': 'redis'}}}
    security_warn.warn_routed_net_raw(paths, manifest, model, component='deploy')
    out = capsys.readouterr().out.splitlines()
    if not named:
        assert out == [] and logged == []
        return
    assert len(out) == 1 and ', '.join(named) in out[0] and 'internal' not in out[0]
    assert logged == [{'event': 'routed_net_raw_dropped', 'services': named}]


@pytest.mark.parametrize('change', [{'cap_add': ['NET_RAW']}, {'cap_add': ['NET_ADMIN']},
                                    {'cap_add': ['ALL']}, {'privileged': True}])
def test_installed_capability_opt_in_starts_logs_and_alerts_but_next_deploy_refuses(
        paths, monkeypatch, change):
    from boxmunge.compose_guard import ComposeRefused, check_start
    from tests.test_proxy_names import _box, _start
    from boxmunge import installed_config_alert
    from unittest.mock import Mock, patch
    _box(paths)
    model = _model(web={**_routed(), **change}, side={})
    errors = Mock()
    monkeypatch.setattr(installed_config_alert, 'log_error', errors)
    calls, sent = _start(paths, model)
    assert calls == 1 and len(sent) == 1
    assert 'service web' in sent[0][1] and 'Remove' in sent[0][1]
    assert 'next deploy' in sent[0][1]
    assert errors.call_count >= 1
    # A second start logs again, but does not send a second episode alert.
    assert _start(paths, model)[1] == []
    with pytest.raises(ComposeRefused, match='service web'):
        _start(paths, model, strict=True)
    # The earlier-check fast path retains the tolerated findings too.
    with patch('boxmunge.compose_resolve.resolve_deployed_config', return_value=model):
        checked = check_start(paths, 'shop', component='upgrade',
                              compose_files=['compose.yml'], record=True)
        before = errors.call_count
        check_start(paths, 'shop', component='resume', compose_files=['compose.yml'], earlier=checked)
        assert errors.call_count > before
