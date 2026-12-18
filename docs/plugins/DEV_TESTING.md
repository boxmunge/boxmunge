# Browser tests with a local test operator

The dev gate signs you in as **Test operator** without a passkey ceremony.
Every page has a permanent **TEST MODE** banner. An explicit test approval can
change your configured local app data. This is a developer tool for a marked
fixture directory; it grants no access to an installed box.

Start a new fixture and its API from the repository environment as your ordinary
local account (non-root, UID/GID below 65536). No Docker daemon, user-namespace
remapping or root setup is needed. Controls provision signing keys inside the
marked fixture with offset zero, bound to your current UID/GID. Installed boxes
still require verified user-namespace remapping.

```sh
python -m boxmunge.api.apid --make-fixture .cache/dev-box
python -m boxmunge.api.apid --dev --dev-controls --root .cache/dev-box \
  --socket /tmp/bm-dev-api.sock --plugin dashboard
```

In another terminal, start the separate dev gate:

```sh
python -m gate.dev --dev --bind 127.0.0.1 --port 47480 \
  --socket /tmp/bm-dev-api.sock --dashboard-origin http://127.0.0.1:47479
```

Then start the starter dashboard:

```sh
python -m plugins.dev_server --plugin dashboard-starter \
  --fixture-root .cache/dev-box --socket /tmp/bm-dev-api.sock --controls \
  --dev-gate-origin http://127.0.0.1:47480 --port 47479
```

Open `http://127.0.0.1:47479`. A high-risk action opens the test gate, displays
its pinned plan and offers **Approve (test)**. Its result arrives through the
existing dashboard SSE connection. There is no approval-result polling or
popup message channel.

The preview lists its four bundled themes; it has no installed custom themes.
Without `--controls`, it reports that actions are unavailable and explains how
to enable the fixture controls. Layout edits are saved under
`plugins/dashboard-starter/.local-layouts/`, which Git ignores. Delete that
directory to return to the shipped layouts.

The gate refuses to start without `--dev`, refuses non-loopback or DNS-name
binds, and refuses a production or observe-only API. Its source module and
assets are excluded from the production gate image. The production entrypoint
has no dev flag. A local origin must be an exact `http://LOOPBACK:PORT`, with
no path, credentials, query or fragment. POSTs still require the same origin
and a browser-bound CSRF token.

## Real local admin listeners

`--dev-app PROJECT=SOCKET` replaces synthetic calls for just that project with
real signed requests. It also enables the test operator and controls. Other
fixture projects stay synthetic. Choose an existing fixture project, or add
its manifest to the fixture before starting apid. Put the real `admin` contract
in that project's fixture manifest: explicit local mappings preserve it.

Stop the first apid process before restarting it below with the same socket.
Edit `.cache/dev-box/projects/shop/manifest.yml` to declare the real admin
contract and name an existing manifest service. Fixture controls grant operate
on `shop` and observe elsewhere. `--dev-app` selects a listener but does not
widen that grant. To exercise actions with this demo, map the app as `shop`;
other project mappings support reads and events only.

Each `--dev-app` must name one existing fixture project and a distinct absolute
socket path, without `..` segments. Repeat the flag to map other projects. The
listener must create a plain, single-link socket with mode 0600.

Prepare a private socket parent owned by your current UID and primary GID:

```sh
DEV_APP_DIR="$(mktemp -d /tmp/bm-app.XXXXXX)"
chmod 700 "$DEV_APP_DIR"
chgrp "$(id -gn)" "$DEV_APP_DIR"
python -m boxmunge.api.apid --dev --root .cache/dev-box \
  --socket /tmp/bm-dev-api.sock --plugin dashboard \
  --dev-app "shop=$DEV_APP_DIR/admin.sock"
```

The directory needs its group set explicitly on systems where `/tmp` children
inherit another group, including macOS. Apid prints the public key filename.
For this example it is `.cache/dev-box/state/app-public-keys/shop/keys.json`.
Start your app as the same local UID/GID with:

```sh
export BOXMUNGE_ADMIN_SOCKET="$DEV_APP_DIR/admin.sock"
export BOXMUNGE_ADMIN_KEYS="$PWD/.cache/dev-box/state/app-public-keys/shop/keys.json"
# Start your ASGI/WSGI/Node/Go admin listener with its normal SDK helper.
```

Apid generates and keeps a distinct fixture Ed25519 key and project UUID. Only
that public file goes to the app. It signs the actual method, raw target, body,
principal, nonce and approval as specified by the
[request signing contract](APP_REQUEST_SIGNING.md). The listener must still
verify signatures, claim replay IDs durably and validate its business inputs.
Data, approved actions and declared events use the configured local socket.

Linux uses the installed inode/peer-identity checks. The source-only macOS dev
adapter checks the private directory and socket owners/modes, checks peer IDs
where supported, and refuses a changed socket name. This adapter cannot be
selected in installed mode. Do not point a dev mapping at a production app.
The optional [sample admin service](../../sample-project/admin/README.md)
provides signed stats, paged history and a counter increment.

## Playwright example

Add Playwright to your browser-test environment, then run this test against the
three dev processes above. It uses Playwright's
[popup handling](https://playwright.dev/docs/pages#handling-popups) and
[web assertions](https://playwright.dev/docs/test-assertions):

```js
import {test, expect} from "@playwright/test";

test("high-risk fixture action uses the test gate and SSE", async ({page}) => {
  await page.goto("http://127.0.0.1:47479");
  await expect(page.locator("#test-mode-banner")).toContainText("TEST MODE");
  await expect(page.locator("#layout-picker")).toContainText("Project operations");
  await expect(page.locator("#project-picker")).toContainText("shop");
  await page.locator("#project-tab").click();
  await page.locator("#project-picker").selectOption("shop");
  const apps = page.locator('[data-kind="app-panels"]');
  await apps.getByRole("button", {name: /^Reset the fixture counter/}).click();
  await expect(page.locator("#confirm-action")).toBeVisible();
  const popupReady = page.waitForEvent("popup");
  await page.locator("#confirm-continue").click();
  const popup = await popupReady;
  await expect(popup.locator("#test-mode")).toContainText("TEST MODE");
  await expect(popup.locator("#plan")).toContainText("shop");
  await popup.getByRole("button", {name: "Approve (test)", exact: true}).click();
  await expect(page.locator("#events-title")).toContainText("succeeded");
});
```

Keep test fixtures and browser profiles separate from installed box state.
Stop the three dev processes after the test. Production passkey and HTTPS
acceptance still needs its own qualification. This example assumes the synthetic
`shop` admin contract; if you mapped a real `shop` listener, use that app's declared
action label and arguments instead. The preview's `--port` must be 47000–47999.

## Strict custom-backend test gate

`plugins.strict_dev` adds a separate loopback harness for proof forwarding.
It builds a strict fixture API that leaves supplied proofs intact and uses the
installed session verifier. Missing, expired, reused and other-plugin proofs
are refused. The existing `--dev-controls` demo still supplies proofs itself;
its successful actions do not establish that a custom backend forwards proofs.

The strict launcher uses the same fixture-only local signing keys as the
controls demo. Stop other fixture API processes and run:

```sh
python -m plugins.strict_dev --fixture .cache/dev-box \
  --socket /tmp/bm-strict-api.sock --plugin dashboard \
  --backend http://127.0.0.1:47479 --port 47480
```

Point your custom backend's API client at `/tmp/bm-strict-api.sock`. For the
starter backend, start it with `--controls --socket /tmp/bm-strict-api.sock
--dev-gate-origin http://127.0.0.1:47480`; open port **47480** in the browser.
The harness owns the API socket; do not start another apid on that path.
An optional `--dev-app shop=/absolute/path/admin.sock` uses the local listener
contract above. The harness does not change the fixture's project grants.

The selected backend must be an explicit literal loopback HTTP origin with a
port. No browser-selected backend or external URL is accepted. Browser Host,
Origin and fetch-site checks happen before forwarding. A document request
without a test session receives 303 to `/__boxmunge/test-login`; an API request
receives 401. This local entry point creates a test operator session without a
passkey. Backend requests receive their backend Host and Origin and a fresh,
one-use `X-Boxmunge-Session-Proof`. A custom backend must copy that header into
`session_proof` on API actions, approvals and the current-session read. Browser
cookies belonging to the test gate and forwarding headers are removed before
proxying; other backend cookies and response headers are retained. Response
redirects to the selected backend origin are mapped back to the test origin.
HTML receives a visible TEST MODE marker; every response has
`X-Boxmunge-Test-Mode: strict-loopback`. SSE streams are relayed incrementally.

On the plugin origin, `GET /__boxmunge/csrf` returns `{csrf, test_mode: true}`
and a cookie. The token lasts 60 seconds and is single-use.
`POST /__boxmunge/logout`, with that cookie, the exact Origin and
`X-CSRF-Token`, revokes the actual test session, clears its cookie and returns
200 `{}`. Failure does not imply logout. The browser chooses its next page;
the starter navigates to its current destination through `/` after success.

The ordinary starter `--controls` preview also serves these two plugin-origin
paths as an explicitly marked **fake** for sign-out UI testing. That fake
consumes its token and clears its CSRF cookie, but does not revoke the legacy
demo's synthetic login. It is not a strict proof or session test.
