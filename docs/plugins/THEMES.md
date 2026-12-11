# Themes for the boxmunge dashboard and gate

This guide is for people, and the coding agents they work with, who want to make a custom theme for the boxmunge dashboard and the sign-in gate.

Status markers used below:

- **0.13.0**: ships with the first 0.13 release.
- **0.13.x**: ships in a later 0.13 point release. Marked wherever it applies.
- **TBD**: not decided yet. Nothing here is invented to fill the gap.

0.13.0 ships the four built-ins only. Custom theme packages, installation,
token grammar validation, contrast enforcement and dashboard CSS checking are
planned for 0.13.x. The rules for those features below are authoring guidance,
not an available installation interface.

## 1. What a theme is

The approach is the same as CSS Zen Garden. The HTML structure and the JavaScript are fixed. A theme changes how that fixed page looks and nothing else.

A theme consists of:

- **Token values (required).** A value for each `--bm-*` custom property listed in section 3, for a dark variant and a light variant.
- **Extra CSS for the dashboard (optional).** Additional rules that style the existing `.bm-*` classes. The gate never loads this CSS (section 5).
- **Local fonts and textures (optional).** Files shipped inside the theme package. Nothing is fetched from the network.

A theme can never add markup or scripts. Icons are part of the fixed structure: a theme recolours them through tokens and never swaps them. Custom icon sets are not supported in 0.13.x.

The four built-in themes are themselves only sets of token values. Their component CSS is shared, and no built-in theme has theme-specific component rules. A custom theme should start from the same position: change tokens first, and add CSS only for things tokens cannot express.

## 2. Built-in themes

Each built-in theme has a dark and a light variant. The theme ids are the values of `data-theme`.

| Id | Description |
|---|---|
| `graphite` (default) | Cool grey glass on a near-black ground, with a pale ice accent and soft light in two corners. Glows are used only for live and needs-attention states. Light variant: frosted white panels on cool grey, deep blue accent. |
| `fathom` | Deep teal ground with an aurora-green accent. Same glass, layout, density and motion as Graphite, but colder and more saturated. Light variant: pale sea-glass panels on a mint-grey ground, dark green accent. |
| `sodium` | Warm charcoal with an amber accent, brown-black gradients, cream text and a lemon warning colour that stays distinct from the accent. Light variant: warm paper tones, burnt-orange accent. |
| `phosphor` | A green-screen terminal on the same markup: one monospace family, square corners, no glass, tighter spacing (density 0.8). Under reduced motion, only the animation (flicker) stops; the scanline overlay and text glow stay. Light variant: green-bar line-printer paper. |

Modes, set with `data-mode`:

| Value | Behaviour |
|---|---|
| `dark` | Dark values. Default. |
| `light` | Light values. |
| `auto` | Dark values, and the light values when the browser reports `prefers-color-scheme: light`. |

## 3. Token reference

Every token is the CSS custom property `--bm-<name>` set on `.bm[data-theme][data-mode]`. Write values for both variants. The token format identifier is `boxmunge.theme-tokens/1`. There are 82 tokens.

Value types are defined in section 5. Compound types (shadow list, gradient) have constrained forms.

### 3.1 Colour

| Token | Controls | Type |
|---|---|---|
| `--bm-bg` | Base page colour behind the gradient and texture. | colour |
| `--bm-bg-stop-1` | First colour stop; `bg-image` and `overlay` can reference it. | colour |
| `--bm-bg-stop-2` | Second colour stop. | colour |
| `--bm-bg-stop-3` | Third colour stop. | colour |
| `--bm-surface` | Panel, header and dialog fill; usually translucent so glass shows through. | colour (alpha allowed) |
| `--bm-surface-solid` | Opaque fallback for `--bm-surface`, used when glass is off or unsupported. | colour (opaque) |
| `--bm-surface-border` | Border colour of panels and dividers. | colour (alpha allowed) |
| `--bm-surface-highlight` | Faint top-edge highlight on glass surfaces. | colour (alpha allowed) |
| `--bm-raised` | Fill for controls, hover states and inset areas above the surface. | colour (alpha allowed) |
| `--bm-text` | Primary text. | colour |
| `--bm-text-2` | Secondary text. | colour |
| `--bm-text-3` | Tertiary text: units, axis labels, captions. Still subject to AA. | colour |
| `--bm-on-accent` | Text and icons drawn on an `--bm-accent` fill (primary buttons). | colour |
| `--bm-accent` | Accent: primary buttons, selection, active tab, live indicator. | colour |
| `--bm-accent-glow` | Glow colour for accent elements. | colour (alpha allowed) |
| `--bm-ok` | Healthy and succeeded states. | colour |
| `--bm-ok-glow` | Glow for ok. | colour (alpha allowed) |
| `--bm-warn` | Warnings, degraded, needs attention. | colour |
| `--bm-warn-glow` | Glow for warn. | colour (alpha allowed) |
| `--bm-danger` | Failures, destructive actions, danger risk box. | colour |
| `--bm-danger-glow` | Glow for danger. | colour (alpha allowed) |
| `--bm-info` | Informational states. | colour |
| `--bm-info-glow` | Glow for info. | colour (alpha allowed) |
| `--bm-stale` | Stale, unknown and disconnected data. | colour |
| `--bm-stale-glow` | Glow for stale. | colour (alpha allowed) |
| `--bm-risk-session` | Risk badge for actions that need only the session. | colour |
| `--bm-risk-passkey` | Risk badge and prompt for actions that need a passkey. | colour |
| `--bm-focus` | Focus ring colour. | colour |
| `--bm-series-1` to `--bm-series-6` | Chart series colours (six tokens). Series 2 and 3 are also drawn dashed and dotted, so colour is never the only difference. | colour |
| `--bm-code-bg` | Background of code blocks and inline code. | colour (alpha allowed) |

### 3.2 Background

| Token | Controls | Type |
|---|---|---|
| `--bm-bg-image` | Page background gradient, drawn over `--bm-bg`. May reference `--bm-bg-stop-1..3`. | gradient |
| `--bm-noise` | Opacity of the built-in noise texture. | number, 0 to 1 |
| `--bm-noise-blend` | Blend mode of the noise texture. | blend mode |
| `--bm-overlay` | Full-page decorative layer above content that does not capture input (phosphor uses scanlines). May reference `--bm-bg-stop-1..3`. `none` disables it. | gradient or `none` |
| `--bm-overlay-anim` | Animation applied to the overlay. `none` disables it. | animation name and timing, or `none` |

### 3.3 Type

| Token | Controls | Type |
|---|---|---|
| `--bm-font-sans` | Interface font stack. | font family list |
| `--bm-font-mono` | Monospace font stack for code, numbers and identifiers. | font family list |
| `--bm-size-1` to `--bm-size-7` | Type scale, smallest to largest (seven tokens). Size 1 is captions and axis labels; size 7 is the largest headline. | length (px) |
| `--bm-w-regular` | Regular weight. | font weight |
| `--bm-w-medium` | Medium weight. | font weight |
| `--bm-w-strong` | Strong weight. | font weight |
| `--bm-lh` | Body line height. | number |
| `--bm-lh-tight` | Line height for headings and large numbers. | number |
| `--bm-label-track` | Letter spacing of small labels. | length (em) |
| `--bm-label-case` | Case transform of small labels. | enum: `none`, `uppercase` |
| `--bm-ui-case` | Case transform of buttons, tabs and badges. | enum: `none`, `uppercase` |
| `--bm-ui-track` | Letter spacing of buttons, tabs and badges. | length (em) |
| `--bm-head-track` | Letter spacing of headings. | length (em) |
| `--bm-text-glow` | Text shadow on body text; `none` for no glow. | shadow list or `none` |

Case transforms only restyle text. The underlying characters are unchanged, which is why this is allowed on protected elements.

### 3.4 Space and shape

| Token | Controls | Type |
|---|---|---|
| `--bm-density` | Multiplier for the spacing scale below. 1 is the default; phosphor uses 0.8. | number |
| `--bm-ctl-h` | Minimum height of buttons and inputs. | length (px) |
| `--bm-r-sm` | Small corner radius. | length (px) |
| `--bm-r-md` | Medium corner radius. | length (px) |
| `--bm-r-lg` | Large corner radius (panels, dialogs). | length (px) |
| `--bm-r-pill` | Pill radius for badges and switches. `0px` for square. | length (px) |
| `--bm-bw` | Standard border width. | length (px) |

Derived spacing. Do not set these; they follow from `--bm-density`.

| Token | Value |
|---|---|
| `--bm-s1` | `calc(4px * var(--bm-density))` |
| `--bm-s2` | `calc(8px * var(--bm-density))` |
| `--bm-s3` | `calc(12px * var(--bm-density))` |
| `--bm-s4` | `calc(16px * var(--bm-density))` |
| `--bm-s5` | `calc(20px * var(--bm-density))` |
| `--bm-s6` | `calc(28px * var(--bm-density))` |
| `--bm-s7` | `calc(40px * var(--bm-density))` |

### 3.5 Effects

| Token | Controls | Type |
|---|---|---|
| `--bm-glass-blur` | Backdrop blur behind glass surfaces. `0px` means no glass. | length (px) |
| `--bm-glass-sat` | Backdrop saturation behind glass surfaces. | percentage |
| `--bm-glow-r` | Radius of status glows. | length (px) |
| `--bm-glow-a` | Strength of status glows, 0 to 1. `0` turns glows off (phosphor light does this). | number, 0 to 1 |
| `--bm-elev-1` | Shadow for resting panels. | shadow list or `none` |
| `--bm-elev-2` | Shadow for raised elements such as dropdowns and selected panels. | shadow list or `none` |
| `--bm-elev-3` | Shadow for dialogs and drawers. | shadow list or `none` |

### 3.6 Motion

| Token | Controls | Type |
|---|---|---|
| `--bm-dur-instant` | Shortest transition. Also used under reduced motion. | duration |
| `--bm-dur-quick` | Hover and press transitions. | duration |
| `--bm-dur-standard` | Panel, toast and drawer transitions. | duration |
| `--bm-dur-slow` | Longest transition. | duration |
| `--bm-ease-enter` | Easing for elements entering. | easing |
| `--bm-ease-exit` | Easing for elements leaving. | easing |
| `--bm-ease-emphasis` | Easing with overshoot for small emphasis (switches, buttons). | easing |
| `--bm-pulse` | Period of the live indicator pulse. | duration |

## 4. Markup contract

Dashboard markup lives inside one root element:

```html
<div class="bm" data-theme="graphite" data-mode="dark">
  <div class="bm-app"> ... </div>
</div>
```

The dashboard's `.bm-app` establishes a container named `bm` (`container: bm / inline-size`), and narrow-width rules respond to that container's width, not the viewport. The reference breakpoint is 720px of container width; its exact final value may change. The shipped gate uses a `.bm` root with `.bm-gate` and `.bm-panel`, but does not establish a named container. Full gate adoption of the theme markup contract is planned for a later 0.13.x (section 5).

### 4.1 Component classes

These are the stable class names in the reference stylesheet. Elements named with a double underscore belong to the block before it.

| Area | Classes |
|---|---|
| Layout | `.bm-app`, `.bm-top` (with `__end`), `.bm-brand`, `.bm-host`, `.bm-tabs`, `.bm-tab`, `.bm-main`, `.bm-grid`, `.bm-section`, `.bm-pagehead`, `.bm-crumbs`, `.bm-statusline`, `.bm-strip` (with `__item`, `__value`, `__meta`) |
| Panels | `.bm-panel` (with `__head`, `__title`, `__src`, `__body`, `__end`, and `--flush`), `.bm-empty`, `.bm-error`, `.bm-broken`, `.bm-skel` |
| Data display | `.bm-stat` (with `__main`, `__value`, `__unit`, `__meta`), `.bm-delta`, `.bm-chart` (with `__plot`, `__x`, `__y`, `__pt`, `__cursor`), `.bm-legend`, `.bm-spark`, `.bm-meter`, `.bm-ring`, `.bm-table`, `.bm-tablewrap`, `.bm-kv`, `.bm-rows`, `.bm-diff`, `.bm-code` |
| Feed and jobs | `.bm-feed` (with `__ev`, `__proj`, `__dropped`), `.bm-jobs`, `.bm-job` (with `__name`, `__time`, `__reason`), `.bm-steps`, `.bm-step` (with `__label`, `__bar`), `.bm-timer` |
| Status | `.bm-badge`, `.bm-chip`, `.bm-dot`, `.bm-live`, `.bm-conn`, `.bm-hero`, `.bm-risk`, `.bm-cve` (with `__ticks`), `.bm-tile` (with `__head`, `__name`, `__row`), `.bm-tiles`, `.bm-session`, `.bm-avatar` |
| Controls | `.bm-btn` (with `__risk`), `.bm-btnrow`, `.bm-btnwrap`, `.bm-iconbtn`, `.bm-linkbtn`, `.bm-input`, `.bm-select`, `.bm-field`, `.bm-switch`, `.bm-seg`, `.bm-check`, `.bm-checks` |
| Overlays | `.bm-dialog` (with `__foot`), `.bm-drawer`, `.bm-scrim`, `.bm-toast` (with `__title`, `__line`, `__meta`), `.bm-toasts`, `.bm-tip`, `.bm-testmode` |
| Layout editing | `.bm-editbar`, `.bm-tray` (with `__item`), `.bm-handle`, `.bm-resize`, `.bm-guides`, `.bm-editing` |
| Gate (planned for 0.13.x) | `.bm-gate` with `__card`, `__top`, `__main`, `__foot`, `__stack`, and `.bm-approve` with `__eyebrow`, `__action`, `__summary`, `__desc`, `__params`. Only the `.bm-gate` wrapper ships in 0.13.0; see section 5. |
| Type and utility | `.bm-h1` to `.bm-h4`, `.bm-label`, `.bm-mono`, `.bm-num`, `.bm-small`, `.bm-xs`, `.bm-sr`, `.bm-ico`, `.bm-tone-ok`, `.bm-tone-warn`, `.bm-tone-danger`, `.bm-tone-info`, `.bm-tone-stale`, `.bm-tone-accent` |

The public helpers are `.bm-c3`, `.bm-c4`, `.bm-c5`, `.bm-c6`, `.bm-c7`, `.bm-c8`, `.bm-c12` (column spans), `.bm-r2` (two rows), and `.bm-t2`, `.bm-t3` (secondary and tertiary text). Layout rendering assigns bounded grid positions directly; these helpers are available to fixed component markup. Sheet-only `.bm-spec`, `.bm-sheet-h`, `.bm-swatch*`, `.bm-preview*` and `.bm-designwrap` rules are not shipped. Layout editing components are reserved for 0.13.x; there is no layout editor in 0.13.0.

### 4.2 State attributes

State is carried in `data-*` attributes. Style these rather than inventing classes.

| Attribute | On | Allowed values |
|---|---|---|
| `data-state` | panels | `loading`, `stale`, `error`, `broken`, `ghost` |
| `data-state` | buttons | `inflight`, `done`, `failed`, `denied` |
| `data-state` | steps and jobs | `done`, `running`, `failed`, `cancelled`, `queued` |
| `data-status` | badges, dots, jobs | `ok`, `healthy`, `succeeded`, `running`, `warn`, `degraded`, `held`, `paused`, `quarantined`, `failed`, `cancelled`, `stale`, `unknown`, `info` |
| `data-health` | project tiles | `degraded`, `failed`, `quarantined` (absent when healthy) |
| `data-sev` | CVE severity | `none`, `low`, `medium`, `high`, `critical`, `kev` |
| `data-risk` | risk badges and prompts | `session`, `passkey` |
| `data-conn` | connection indicator | `live`, `reconnecting`, `disconnected`, `snapshot` |
| `data-attn` | panels, tiles | `warn`, `danger` (absent when no attention is needed) |
| `data-tone` | deltas, feed items, hero | `ok`, `warn`, `danger`, `stale`, `neutral` (valid values depend on the component) |
| `data-variant` | buttons | `primary`, `danger`, `ghost` (absent for the default button) |
| `data-size` | buttons, icon buttons, planned gate card (0.13.x) | `sm`, `lg`; planned gate card also `wide` |
| `data-series` | chart elements | `1` to `6` |
| `data-selected` | panels in layout editing | present or absent |
| `data-live` | hero | present or absent |
| `data-block` | buttons | present or absent (full width) |
| `data-i` | `.bm-ico` | icon name; fixed list, see below |
| `data-glass="off"` | root or an individual panel, toast or dialog | Disables backdrop blur and uses `--bm-surface-solid`. |
| `data-motion="reduced"` | root or any element | Disables animation within it; transitions become instant opacity changes. |
| `data-theme`, `data-mode` | root | Section 2. |

`data-kind` on a panel names its renderer: `health-strip`, `status-grid`, `timeline`, `table`, `feed`, `stat`, `heading`, `action`, or `app-panels`. These are structural identifiers, not theme selectors. An unknown name remains visible as a broken panel.

Icons are `.bm-ico` elements with a `data-i` name. The icon is a mask, so it takes the element's `color`. The set is fixed; a theme recolours icons and does not replace them.
The supported names are the `.svg` basenames in the [shipped icon directory](../../ui-assets/icons),
for example `ok`, `warn`, `fail`, `key` and `refresh`.

### 4.3 ARIA attributes that carry state

The dashboard sets these, and the reference stylesheet styles them. Style the attribute so the visual state follows assistive-technology state.

| Attribute | Meaning |
|---|---|
| `aria-pressed="true"` | A toggle or segmented control option is on. |
| `aria-sort` | Sort direction of a table column (`ascending`, `descending`). |
| `aria-current="page"` | The active tab. |
| `aria-disabled="true"` | A control that is shown but cannot be used. |

### 4.4 Protected elements

`data-protected` marks content that carries meaning for an approval decision: action labels, risk badges, project names and parameter values. A theme must never hide, shrink, move or rewrite an element with `data-protected`.

In practice that means no `display:none`, `visibility:hidden`, zero or near-zero opacity, clipping, off-screen positioning, `font-size` reductions, or `content:` replacement on these elements or their descendants. Recolouring within contrast limits and changing the font family are fine.

## 5. How the gate uses a theme

The gate ships generated built-in token CSS and its own fixed component
stylesheet. It never loads a plugin's CSS. The stylesheet uses the tokens in
section 3 alongside fixed component rules.
Custom token delivery is planned for 0.13.x; custom dashboard CSS will not be
loaded by the gate.

The shipped `gate/static/index.html` places a `.bm-panel` inside a centered,
width-limited `.bm-gate`. It uses a heading, paragraphs, a `.bm-code` approval
plan, a `.bm-btn` passkey button and `.bm-appearance` browser controls.
`gate/static/gate.css` styles these directly with tokens; it does not define
a named `bm` container, the `bm-gate__*` components or `.bm-approve` components.
The panel uses `--bm-surface` with backdrop blur. It switches to
`--bm-surface-solid` for root `data-glass="off"` or reduced transparency,
but has no solid fallback for browsers without `backdrop-filter` support.
Full gate adoption of the theme markup contract is planned for a later 0.13.x.

In 0.13.0, the checked-in `src/boxmunge/theme_tokens.json` is the source for all four built-ins. `scripts/generate-ui-assets.py` emits the token CSS, theme metadata, bundled font CSS and stripped icons. Run it with `--check` to verify generated output. Custom token validation and theme installation described below are 0.13.x work, not an install interface in 0.13.0.

Value grammar by type:

| Type | Accepted form | Bounds |
|---|---|---|
| colour | Hex (`#rgb`, `#rrggbb`, `#rrggbbaa`) and the colour syntaxes the reference stylesheet uses. Alpha only where the token allows it. | Exact list of syntaxes: TBD in 0.13.x. |
| length | Number with `px` (`em` for tracking tokens, `%` for saturation). | Per-token min and max: TBD in 0.13.x. |
| number | Plain decimal. | Per-token min and max: TBD in 0.13.x. |
| font weight | Integer, 100 to 900. | |
| duration | Number with `ms` or `s`. | Max duration: TBD in 0.13.x. |
| easing | `cubic-bezier(a, b, c, d)` with four numbers. | Control-point bounds: TBD in 0.13.x. |
| font family list | Comma-separated names. At least one must name a bundled font or a font file shipped in the theme package; the rest may be generic families (`ui-sans-serif`, `system-ui`, `ui-monospace`, `monospace`). | Bundled fonts today: Geist, Geist Mono, IBM Plex Mono. |
| shadow list | Up to 4 shadows. Each: optional `inset`, px offsets, px blur, optional px spread, and a colour or a `var(--bm-*)` reference. | Max lengths: TBD in 0.13.x. |
| gradient | `linear-gradient` or `radial-gradient` (and the repeating forms the built-ins use) with px and % stops only, and colours given as `var(--bm-*)` references or hex. | Max stops: TBD in 0.13.x. |
| animation | Name from the fixed gate keyframe list, plus duration, timing and iteration count. | List below; final list TBD in 0.13.x. |
| blend mode | Enum: `normal`, `multiply`, `soft-light`, and the other standard CSS blend modes. | Exact enum: TBD in 0.13.x. |
| enum | `none` or `uppercase` for case tokens. | |

The reference stylesheet defines these keyframes: `bm-ping`, `bm-breathe`, `bm-spin`, `bm-shimmer`, `bm-sweep`, `bm-sweepbg`, `bm-in`, `bm-fade`, `bm-pop`, `bm-toastin`, `bm-drawerin`, `bm-feedin`, `bm-rowin`, `bm-flicker`. A theme may reference these by name, for example `--bm-overlay-anim: bm-flicker 6s steps(1, end) infinite`. A theme cannot define new keyframes in the gate. Which of these are selectable for `--bm-overlay-anim` is TBD in 0.13.x.

The planned custom-token validator will refuse `url()`, `@import`, free-text
strings, `calc()` outside the forms above, and values that do not match their
type. Today the built-in asset generator checks complete dark/light token
sets and refuses `{`, `}`, `;`, `@`, `url()` and `</` in values. It does not
implement the per-type grammar, contrast checks or bounds above.

**Contrast floor (0.13.x).** Theme installation will check WCAG AA (4.5:1 for text, 3:1 for large text and interface components) on approval text against its surface, danger colours, and passkey prompts (`--bm-risk-passkey`). A failing set will be refused with the failing pairs listed. The delivered built-ins were assessed in the design reference; contrast must also be assessed on actual composited pages.

Token checking when installing a theme (`ui theme install`) is a 0.13.x feature. In 0.13.0 the gate compiles the built-in token sets only.

## 6. Dashboard CSS rules

Dashboard CSS is optional extra CSS for the dashboard. It styles the classes and attributes in section 4. It is checked when the theme is installed, as a best-effort hygiene check (0.13.x). The check is not a security boundary; the structural protection is that the gate ignores CSS entirely.

The check refuses:

- `content:` that carries words. Only `content: ""` is allowed, for decorative pseudo-elements.
- Any rule that hides, shrinks or moves an element marked `data-protected`, or its descendants.
- Remote `url()`, meaning anything other than a file in the theme package.
- `@import`.

Fonts and images referenced by the CSS must be local files in the theme package. The dashboard's content security policy also blocks remote fonts and images, so they would not load anyway.

Rules for writing it:

- Prefer attribute selectors from section 4.2 over structural selectors such as `:nth-child`, which can break when the page changes.
- Use `--bm-*` tokens for colours and sizes so both variants and the gate stay consistent.
- Do not set `position` or `display` on `.bm-app`, `.bm-grid` or panels. Layout is controlled by the layout file, not by themes.
- Scope rules under `.bm[data-theme="<your-id>"]` so they do not affect other themes.

## 7. Accessibility rules

A theme must meet these in both its dark and light variants.

- Text and interface components meet WCAG AA contrast: 4.5:1 for normal text, 3:1 for large text and component boundaries. Measure glass surfaces composited over the actual background, including the gradient.
- Focus is visible on every interactive element, with at least 3:1 contrast against its surroundings (`--bm-focus`).
- Colour is never the only signal. Status, risk and severity always carry an icon, label or shape, and a theme must not hide them.
- Reduced motion (`prefers-reduced-motion: reduce` or `data-motion="reduced"`) makes everything instant or a simple fade. The reference stylesheet turns off all animation and keeps only short opacity transitions; custom CSS must not re-enable animation under these conditions.
- Dashboard glass degrades to a solid tinted surface. When glass is off (`data-glass="off"`, `prefers-reduced-transparency`, or no `backdrop-filter` support), dashboard surfaces use `--bm-surface-solid`, so choose a solid colour that works as a standalone panel colour. The shipped gate handles glass off and reduced transparency, but has no solid fallback for missing `backdrop-filter` support (section 5). Glass is on by default; users can switch it off in the dashboard's Appearance setting.

## 8. Browser baseline

The baseline is browsers from 2023 onward. The dashboard stylesheet uses `color-mix()` and container queries, and passkey sign-in already needs a modern browser. Dashboard layouts respond to the width of the `.bm-app` container, not the viewport, so use `@container bm (...)` rather than `@media (max-width: ...)` for dashboard width rules. The shipped gate has no named container or container queries (section 5). Minimum browser versions will be listed in the release notes (TBD).

## 9. Theme package and installation

Themes are installed per box. The command arrives in 0.13.x:

```
boxmunge ui theme install <dir>
```

It reads the theme directory, validates the tokens, checks the fonts, applies the contrast floor and runs the dashboard CSS check. The gate then uses the stored token set; each dashboard plugin receives the theme CSS read-only. The delivery route for the CSS is still being settled.

**Warning.** Check a theme's CSS before installing anything you did not write. A theme is code that runs in the same page as the dashboard. The checks above catch common mistakes but cannot catch everything. This applies to a theme pack someone sent you, and equally to one your agent downloaded.

**Package layout (provisional, may change before 0.13.x):**

```
my-theme/
  theme.json        # id, name, token values for dark and light
  theme.css         # optional dashboard CSS
  fonts/            # woff2 files, with licence files
  tex/              # optional local textures
```

The proposed `theme.json` structure follows `boxmunge.theme-tokens/1`: for each
theme, a `dark` and a `light` object mapping token names (without the `--bm-`
prefix) to values. The checked-in [theme_tokens.json](../../src/boxmunge/theme_tokens.json)
shows the built-in source shape: `format`, `groups`, `derived` and `themes`.
The installable package schema, including id rules, version and licence, is TBD.

For fonts, use woff2 files you have the licence to redistribute, and include the licence text. The product bundles Geist, Geist Mono and IBM Plex Mono.

## 10. Checklist

Before installing a theme:

1. Every token in section 3 has a value in both variants, and values match the grammar in section 5.
2. Text and component contrast meets AA in dark and light, including glass over the gradient.
3. Focus ring is visible against every surface, at least 3:1.
4. Status, risk and severity are distinguishable without colour.
5. Under reduced motion, nothing animates apart from short fades.
6. With glass off, `--bm-surface-solid` gives readable panels.
7. No element with `data-protected` is hidden, shrunk, moved or rewritten.
8. The CSS contains no `@import`, no remote `url()` and no `content:` other than `""`.
9. Fonts and textures are local files, with licences.
10. A screen at 400px container width is usable, with panels stacked.
11. You read the CSS yourself before installing.

## 11. Common mistakes

- Setting only the dark values. The light variant then inherits nothing useful.
- Forgetting that `--bm-surface` is translucent. A surface colour that works on a solid ground may be unreadable over the gradient.
- Making `--bm-text-3` too dim. It is used for units, axis labels and captions, and AA still applies.
- Using `--bm-glow-a: 0` and relying on glow to signal state. With glow off, only the icon and label remain.
- Using `url()` in a token, or a gradient with a colour that is not a hex value or `var(--bm-*)`. These violate the proposed custom-token grammar; the built-in generator already refuses `url()`.
- Naming a font family that is not bundled or shipped in the package. It can fall back in the browser; package font validation is planned for 0.13.x.
- Reducing `--bm-size-1` to make a denser look. Use `--bm-density` for spacing instead; type size changes can break readability.
- Using `content:` to replace the wording of a protected element. Token case transforms may restyle the existing text as described in section 3.3.
- Using `@media (max-width)` instead of `@container bm`. The dashboard can be narrower than the viewport.
- Hand-editing built-in theme stylesheets. Copy a built-in token set, rename it and change the copy.


## 12. Appearance and layouts in 0.13.0

The starter reads `GET /api/appearance`, its same-origin adapter for `GET /v1/appearance`. It saves `{theme, mode}` with `POST /api/appearance`, which invokes `appearance.set` using the existing gate session proof. Only a UI-role plugin can write; no passkey approval is requested. Reads need observe access and no all-project grant. The theme dropdown comes from generated `themes.json`, derived from the canonical token keys. A selection previews immediately; Save box appearance persists it for the gate and plugins. A browser may choose light or dark independently and disable glass. Those two overrides stay in browser storage. Auto mode follows `prefers-color-scheme`; glass honours `prefers-reduced-transparency`.

The fixed `.bm-app` contains `.bm-top`, a welcome/appearance panel, a layout heading and `.bm-grid`, followed by `.bm-statusline`. The grid is rendered from `layouts/overview.json` or `layouts/project-ops.json`, never from layout HTML. The project layout uses `scope: project` and `@scope`; its picker lists only projects returned by the grant-scoped API and present in its action catalog.

`layout.schema.json` publishes `boxmunge.layout/1`. A file has `format`, `id`, `title`, `grid` (`columns` 1–12, `density` compact or regular), optional project `scope`, and `panels`. Each panel has `id`, `type`, `title`, bounded `at` (`x`, `y`, `w`, `h`), and a source or action. Source forms are `{box: "project.get", project: "@scope"}` and `{app: "shop", data: "summary"}`. Actions are a published platform action name plus `params`, or `{app: "shop", name: "reset"}` plus app arguments in `params`. A heading also has a source binding; its renderer displays only the plain title. Optional `show`, `format`, `live` and object `ext` fields are supported. `ext` is preserved as parsed JSON, including field order; files are never rewritten. No URLs, CSS, scripts or markup belong in a layout, including its metadata.

Backend validation also checks duplicate fields and ids, positions fitting the selected columns, file size and link safety.
A layout has at most 64 panels; each layout directory has at most 64 `.json`
files. Each file must be regular, without symlinks or additional hard links,
and at most 256 KiB. Its `id` must equal the filename without `.json`. Layout,
panel and type ids match `[a-z][a-z0-9_-]{0,62}`. Titles are nonempty plain text
of at most 256 characters. Grid positions are integers: `x` starts at zero,
`y` is 0–255, `w` is 1 through the remaining columns, and `h` is 1–64.

Each panel needs exactly one of `source` or `action`, including headings.
`show` and `live` use 1–128 letters, digits, underscores, dots or hyphens.
`format` is `number`, `bytes`, `duration`, `percent`, `time` or `text`; the
renderer must support any `show` or `format` option used. The complete JSON
document is limited to 12 nesting levels; metadata strings are at most 16384
characters. Metadata keys `html`, `css`, `script`, `url`, `href` and `style`
are refused, case-insensitively.

Installed layouts load from `/data/layouts`; the local preview instead uses
`plugins/dashboard-starter/.local-layouts`.

`/data/layouts/<id>.json` overrides the read-only shipped file with the same id; the UI marks it **Differs from repo**. Invalid overrides remain visible with an error and do not silently fall back to the shipped file. No layout-saving endpoint exists in 0.13.0. Edit or restore the file over SSH; design mode, Download and Revert are 0.13.x work.

Each `panels/*.js` module declares its `name`, `optionsSchema`, accepted `sources` (`box`, `app`, `action`) and fixed renderer. This is the future designer tray's metadata. Unknown modules, unknown apid reads and out-of-grant sources/actions produce a visible `data-state="broken"` panel with a remedy. Titles use `textContent`, including on that error path. App data is read through apid's declared app endpoints; app actions use their catalog risk and existing session/passkey path. Layouts never choose an HTTP URL or their own risk level.
The starter's supported box reads are `status.get`, `health.get`, `jobs.list`,
`project.get`, `security.project`, `backups.list` and `app.catalog`. Platform
actions are the fixed list in the [browser contract](BUILD_A_DASHBOARD.md#browser-contract).
`@scope` is replaced only in source project/app fields, an app action's `app`,
and a platform action's `params.project`; app argument values and metadata
are kept literally.

The dashboard keeps its existing `/api/live` SSE stream. Snapshots refresh built-in panels, approval events update pending actions, and a panel's optional named `live` event refreshes the layout. The same-origin browser adapter preserves provider-named `app.<project>.<event>` frames and also delivers a fixed `app` event carrying the original `stream_event` name and payload; this browser convenience is not a new apid event contract. The generic project feed uses those grant-filtered events. A selected job uses `/api/job-stream`; reconnects preserve event sequence deduplication. These are streams, not polling loops.
