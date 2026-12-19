# SPDX-License-Identifier: Apache-2.0
"""The starter adapter's fixed box-settings routes: reads take {}, writes take declared fields and an approval."""
import pytest

from plugins.routes import POST_ROUTES, post_route

APPROVAL = "01MA5X4ZM59W3EZGQ83DZ2W5M0"


def test_settings_reads_take_an_empty_object():
    assert post_route("/api/settings", {}, fixture=False) == ("/v1/actions/settings.get", {"params": {}})
    assert post_route("/api/settings/test-alerts", {}, fixture=False) == ("/v1/actions/settings.test_alerts", {"params": {}})
    with pytest.raises(ValueError):
        post_route("/api/settings", {"params": {}}, fixture=False)


@pytest.mark.parametrize("path, action, params", [
    ("/api/settings/set-offsite", "settings.set_offsite",
     {"backend": "b2", "bucket": "b", "path": "p", "key_id": "k", "key": "s", "max_age": "35d"}),
    ("/api/settings/set-offsite", "settings.set_offsite",
     {"backend": "s3", "bucket": "b", "path": "p", "key_id": "k", "key": "s", "lifecycle_external": True, "region": "eu"}),
    ("/api/settings/clear-offsite", "settings.clear_offsite", {}),
    ("/api/settings/set-alerts", "settings.set_alerts", {"user_key": "u" * 30, "app_token": "a" * 30}),
    ("/api/settings/clear-alerts", "settings.clear_alerts", {}),
])
def test_settings_writes_forward_params_with_their_approval(path, action, params):
    assert path in POST_ROUTES
    target, document = post_route(path, {"params": params, "approval_id": APPROVAL}, fixture=False)
    assert target == "/v1/actions/" + action
    assert document == {"params": params, "approval": {"approval_id": APPROVAL}}
    assert post_route("/api/approval", {"action": action, "params": params}, fixture=False)[0] == "/v1/approvals"


@pytest.mark.parametrize("path, body", [
    ("/api/settings/set-alerts", {"params": {"user_key": "u"}, "approval_id": APPROVAL}),
    ("/api/settings/set-alerts", {"params": {"user_key": "u", "app_token": "a", "extra": "x"}, "approval_id": APPROVAL}),
    ("/api/settings/set-alerts", {"params": {"user_key": "u", "app_token": "a"}}),
    ("/api/settings/set-alerts", {"params": {"user_key": "u", "app_token": "a"}, "approval_id": "nope"}),
    ("/api/settings/set-offsite", {"params": {"backend": "b2", "bucket": "b", "path": "p", "key_id": "k", "key": "s",
                                              "lifecycle_external": False}, "approval_id": APPROVAL}),
    ("/api/settings/set-offsite", {"params": {"backend": "b2", "bucket": "", "path": "p", "key_id": "k", "key": "s"},
                                   "approval_id": APPROVAL}),
    ("/api/settings/clear-alerts", {"params": {"x": 1}, "approval_id": APPROVAL}),
    ("/api/approval", {"action": "settings.clear_offsite", "params": {"remote": "x"}}),
])
def test_settings_routes_refuse_undeclared_or_malformed_fields(path, body):
    with pytest.raises(ValueError):
        post_route(path, body, fixture=False)
