# Browser tests with a local test operator

The dev gate signs you in as **Test operator** without a passkey ceremony.
Every page has a permanent **TEST MODE** banner. An explicit test approval can
change your configured local app data. This is a developer tool for a marked
fixture directory; it grants no access to an installed box.

Start a new fixture and its API from the repository environment:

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
