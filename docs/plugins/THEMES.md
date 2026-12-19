# Themes for the boxmunge dashboard and gate

This guide is for people, and the coding agents they work with, who want to make a custom theme for the boxmunge dashboard and the sign-in gate.

This guide describes the theme contract and custom packages shipped in 0.13.1.

0.13.0 ships the four built-ins only. 0.13.1 adds custom theme packages and
their installation (`ui theme install`), with token
grammar validation, contrast enforcement and dashboard CSS checking applied at
install time.

## 1. What a theme is

The approach is the same as CSS Zen Garden. The HTML structure and the JavaScript are fixed. A theme changes how that fixed page looks and nothing else.

A theme consists of:

- **Token values (required).** A value for each `--bm-*` custom property listed in section 3, for a dark variant and a light variant.
- **Extra CSS for the dashboard (optional).** Additional rules that style the existing `.bm-*` classes. The gate never loads this CSS (section 5).
- **Local fonts and textures (optional).** Files shipped inside the theme package. Nothing is fetched from the network.

A theme can never add markup or scripts. Icons are part of the fixed structure: a theme recolours them through tokens and never swaps them. Custom icon sets are not supported.

The four built-in themes are themselves only sets of token values. Their component CSS is shared, and no built-in theme has theme-specific component rules. A custom theme should start from the same position: change tokens first, and add CSS only for things tokens cannot express.

## 2. Built-in themes

Each built-in theme has a dark and a light variant. The theme ids are the values of `data-theme`.

| Id | Description |
|---|---|
| `graphite` (default) | Cool grey glass on a near-black ground, with a pale ice accent and soft light in two corners. Glows are used only for live and needs-attention states. Light variant: frosted white panels on cool grey, deep blue accent. |
| `fathom` | Deep teal ground with an aurora-green accent. Same glass, layout, density and motion as Graphite, but colder and more saturated. Light variant: pale sea-glass panels on a mint-grey ground, dark green accent. |
| `sodium` | Warm charcoal with an amber accent, brown-black gradients, cream text and a lemon warning colour that stays distinct from the accent. Light variant: warm paper tones, burnt-orange accent. |
| `phosphor` | A green-screen terminal on the same markup: one monospace family, square corners, no glass, tighter spacing (density 0.9). Under reduced motion, only the animation (flicker) stops; the scanline overlay and text glow stay. Light variant: green-bar line-printer paper. |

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
| `--bm-density` | Multiplier for the spacing scale below. 1 is the default; phosphor uses 0.9. | number |
| `--bm-ctl-h` | Minimum height of buttons and inputs. The built-ins use 30px; the starter raises it to 40px under 640px of width for touch. | length (px) |
| `--bm-r-sm` | Small corner radius. Graphite, Fathom and Sodium use 3px; Phosphor 0. | length (px) |
| `--bm-r-md` | Medium corner radius. 5px in the three rounded built-ins. | length (px) |
| `--bm-r-lg` | Large corner radius (panels, dialogs). 8px in the three rounded built-ins. | length (px) |
| `--bm-r-pill` | Pill radius for badges and switches. `0px` for square. | length (px) |
| `--bm-bw` | Standard border width. | length (px) |

Derived spacing. Do not set these; they follow from `--bm-density`.

| Token | Value |
|---|---|
| `--bm-s1` | `calc(4px * var(--bm-density))` |
| `--bm-s2` | `calc(6px * var(--bm-density))` |
| `--bm-s3` | `calc(10px * var(--bm-density))` |
| `--bm-s4` | `calc(14px * var(--bm-density))` |
| `--bm-s5` | `calc(18px * var(--bm-density))` |
| `--bm-s6` | `calc(24px * var(--bm-density))` |
| `--bm-s7` | `calc(32px * var(--bm-density))` |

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

The starter's owner screens (Box, Project, Settings and the sheets) are styled by its own `app.css` and related files, using only these tokens; they use none of the `.bm-*` classes below. Those classes, and any extra theme CSS written for them, apply to the layout panels shown in Customise and on status screens. Tokens reach every screen.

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

The public helpers are `.bm-c3`, `.bm-c4`, `.bm-c5`, `.bm-c6`, `.bm-c7`, `.bm-c8`, `.bm-c12` (column spans), `.bm-r2` (two rows), and `.bm-t2`, `.bm-t3` (secondary and tertiary text). Layout rendering assigns bounded grid positions directly; these helpers are available to fixed component markup. Sheet-only `.bm-spec`, `.bm-sheet-h`, `.bm-swatch*`, `.bm-preview*` and `.bm-designwrap` rules are not shipped. Layout editing components are used by the starter's design mode in 0.13.1.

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
section 3 alongside fixed component rules. For a selected custom theme it
also loads that theme's compiled tokens and fonts, never its `theme.css`. It
accepts the theme's `fonts.css` only in the exact `@font-face` shape the
installer writes, naming the package's own `fonts/*.woff2` files; anything else
makes the gate show the default theme and log one line.

The shipped `gate/static/index.html` places a `.bm-panel` inside a centered,
width-limited `.bm-gate`. It uses a heading, paragraphs, a `.bm-code` approval
plan, a `.bm-btn` passkey button and `.bm-appearance` browser controls.
`gate/static/gate.css` styles these directly with tokens; it does not define
a named `bm` container, the `bm-gate__*` components or `.bm-approve` components.
The panel uses `--bm-surface` with backdrop blur. It switches to
`--bm-surface-solid` for root `data-glass="off"` or reduced transparency,
but has no solid fallback for browsers without `backdrop-filter` support.
Full gate adoption of the theme markup contract is planned for a later 0.13.x.

The checked-in `src/boxmunge/theme_tokens.json` is the source for all four
built-ins. `scripts/generate-ui-assets.py` emits token CSS, theme metadata,
bundled font CSS and stripped icons; `--check` verifies generated output.
Installed custom themes are validated, compiled and held by the platform.
The gate receives their compiled tokens and checked local fonts, never their
`theme.css`. That separation protects the sign-in and approval screens.

The exact per-token limits are in
[`src/boxmunge/theme_limits.json`](../../src/boxmunge/theme_limits.json).
They use the envelope of all eight built-in variants plus a 25% margin: for
numeric components, `M = 0.25 * max(abs(min), abs(max), 0.01)`, then
`[min - M, max + M]`, clamped to physical ranges. Compound lengths use maximum
absolute magnitude plus 25%. Tokens with no built-in sample have fixed grammar
caps. Bounds listed under `held` never narrow when the built-ins tighten: 0.13.5
made the built-in radii, control height, display sizes and density smaller, and
those bounds stay at their 0.13.4 values so a custom theme that was valid stays
valid. Use the limits file for the actual bounds; not every token can use the
entire physical range.

Value grammar by type:

| Type | Accepted form | Bounds |
|---|---|---|
| colour | Hex (`#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`), numeric `rgb()`/`rgba()` or `hsl()`/`hsla()`, with comma or space/slash syntax. | Per-token RGBA bounds; opaque tokens keep alpha 1. HSL hue is 0–360, saturation/lightness percentages. |
| length | Decimal with the token's unit: `px`, `em` for tracking, `%` for saturation. | Per-token min/max. |
| number | Plain decimal. | Per-token min/max. |
| font weight | Multiple of 100 within 100–900. | Also within the token's narrower envelope. |
| duration | Number with `ms` or `s`. | One-shot durations ≤ 2000 ms; looping periods ≤ 10 s, with narrower per-token bounds. `pulse` and `overlay-anim` are looping periods. |
| easing | `cubic-bezier(a,b,c,d)`. | x coordinates 0–1, y coordinates −1–2. |
| font family list | Up to 8 plain names, quoted or unquoted. At least one names Geist, Geist Mono, IBM Plex Mono or a packaged font. | No CSS-wide keywords. Each name starts with a letter and uses at most 64 letters, digits, spaces or hyphens. |
| shadow list | `none` or up to 4 shadows: optional `inset`, px offsets and blur, optional px spread, colour. | Per-token length/colour bounds and inset/spread permissions. |
| gradient | `none`, linear/radial gradients and their repeating forms, numeric geometry and px/% stops. | Up to 3 layers and 2–6 stops per layer, within per-token bounds. |
| animation | `none` or a fixed name, duration, timing and iteration count. | Named list below; iteration is `infinite` or an integer 1–99. |
| blend mode | `normal`, `multiply`, `screen`, `overlay`, `darken`, `lighten`, `color-dodge`, `color-burn`, `hard-light`, `soft-light`, `difference`, `exclusion`, `hue`, `saturation`, `color`, `luminosity`. | Listed values only. |
| enum | `none` or `uppercase` for case tokens. | Listed values only. |

The named animations are `bm-ping`, `bm-breathe`, `bm-spin`, `bm-shimmer`,
`bm-sweep`, `bm-sweepbg`, `bm-in`, `bm-fade`, `bm-pop`, `bm-toastin`,
`bm-drawerin`, `bm-feedin`, `bm-rowin` and `bm-flicker`. For example,
`overlay-anim: bm-flicker 6s steps(1, end) infinite`. Animation timing accepts
`linear`, `ease`, `ease-in`, `ease-out`, `ease-in-out`, bounded cubic-bezier,
or `steps(1..99, start|end)`. The gate never takes custom keyframes.

Direct compatible `var(--bm-*)` references are resolved, checked for cycles and
validated against the destination's bounds. Shadow/gradient colour references
are also resolved before checking. Each token value is an ASCII CSS string of at most 4096 characters; expansion
is capped at 16384 characters. Token values cannot contain `url()`, `@import`,
arbitrary strings or `calc()`.

**Contrast floor.** Installation checks both dark and light against WCAG AA gate
pairs. Main approval text needs 4.5:1 against the surface; danger text needs
4.5:1 against its 10% tinted surface; passkey text needs 4.5:1 against its 13%
tint and 3:1 against its 18% tint. Focus needs 3:1 against the surface, and
on-accent text needs 4.5:1 against accent. The checker composites glass over
background/gradient bounds with glass saturation, and also checks the solid
surface. Failing pairs are listed and the whole package is refused. These
checks cover the gate pairs; test the complete dashboard for accessibility too.

## 6. Dashboard CSS rules

Dashboard CSS is optional extra CSS for the classes and attributes in section 4.
The installer refuses unsupported syntax.
This checker does not replace checking the package's CSS yourself. The protection
for sign-in and approval screens is that the gate takes only tokens and fonts,
never `theme.css`.

The checker refuses:

- `@import` and at-rules outside block-form `@media`, `@supports`, `@container`,
  `@layer` and `@font-face`; custom keyframes are refused.
- Malformed or unknown selectors, CSS escapes, control characters, nested
  declarations, unknown properties and unsupported value functions.
- `content:` other than an empty string, including text or attribute content.
- `display`, `visibility`, `opacity`, `clip-path`, `mask`, `transform`,
  `position`, `z-index` and `font-size`. Declarations are treated as potentially
  reaching protected content even through indirect selectors.
- Remote URLs, data URLs and paths other than a present package file directly
  under `fonts/` or `tex/`. Font-face sources must be local WOFF2 files.
- Indirect or unfamiliar `var()` references; only direct known `--bm-*` tokens
  and derived spacing names are accepted.

The supported ordinary properties are `color`, `background-color`,
`background-image`, `background`, `border`, `border-color`, `border-top-color`,
`border-right-color`, `border-bottom-color`, `border-left-color`, `border-style`,
`border-width`, `border-radius`, `outline-color`, `outline-style`, `outline-width`,
`text-decoration-color`, `text-decoration-line`, `text-decoration-style`,
`font-family`, `content`, `box-shadow`, `text-shadow`, `fill`, `stroke`,
`caret-color` and `accent-color`. CSS is capped at 128 KiB, 1024 rules, 32768
lexical tokens and nesting depth 8. Shadows in dashboard CSS have no bounds intended to control overlays.
The checker gives no guarantee about overlays or text substitution.

The supported `@font-face` descriptors are `font-family`, `src`, `font-style`,
`font-weight` and `font-display`. Use a single family name, `normal` or `italic`
style, and weights in multiples of 100 from 100 to 900 (or a two-value range).
The source must name one packaged `fonts/<name>.woff2` file, optionally followed
by `format("woff2")`.
Supported value functions are `rgb()`, `rgba()`, `hsl()`, `hsla()`, `var()`,
`linear-gradient()`, `radial-gradient()`, `repeating-linear-gradient()`,
`repeating-radial-gradient()`, `url()` and `format()`, subject to the restrictions
above.

Each CSS refusal is one line with a line number and, when a declaration can be
read, its selector and property. It says what to change and points here for the
allowed properties and syntax. For example:

```text
Theme refused:
- theme.css: Line 3, selector .card, property width: Unsupported property. Remove this declaration or use an allowed property. See docs/plugins/THEMES.md#6-dashboard-css-rules for allowed properties and syntax.
```

The checker reports the first repair needed for each declaration and continues
with independent declarations. Fix the reported causes and run installation
again. A missing manifest field or token is reported once. A token error takes
the place of a follow-on message that contrast could not be measured for that
variant; an invalid dark variant does not hide a light-variant contrast failure.

`!important` and supported attribute selectors such as `input[value^="a"]`
are accepted. Selector syntax is checked, but the effects of attribute matching
and declaration priority are not checked. Installation also does not check
rendered dashboard contrast, overlays, text substitution, font glyph coverage
or whether a font matches its declared family. Preview both variants and check
the dashboard yourself.

Fonts and images must be local package assets. The starter's content security
policy also restricts their delivery to its own origin.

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

The minimum browsers are Chrome/Edge 111, Safari 16.4 and Firefox 113.
See [Browser support](CUSTOM_DASHBOARDS.md#browser-support) for the features
setting those floors and compatibility sources. Layouts respond to the width
of `.bm-app` or `.bm-gate`, not the viewport; use `@container bm (...)`.

## 9. Theme package and installation

Themes are installed per box, over SSH to the deploy shell (no sudo):

```sh
ssh deploy@<box> ui theme install - --yes < theme.tar
ssh deploy@<box> ui theme install <dir> [--yes]
ssh deploy@<box> ui theme list
ssh deploy@<box> ui theme remove <id>
```

`<dir>` and `<id>` are placeholders. The deploy shell cannot place a directory
on the box, so `install -` reads a tar of the package from stdin, for example
`tar -cf - -C my-theme . | ssh deploy@<box> ui theme install - --yes`. The tar
may hold the package files at its top level or inside one top-level directory;
it is at most 8 MiB and may contain only regular files and directories. Because
stdin carries the package, `install -` needs `--yes` and never prompts; review
the package before sending it. The deploy shell unpacks and validates the
package as deploy, then runs root's fixed helper (`boxmunge-ui theme install`
or `theme remove`), which accepts only an absolute package path or a theme id.
Root validates the package again and reads only files and directories owned by
the account that ran the command; anything else is refused with the owning uid.
Root may also run these commands directly (`sudo boxmunge-server ui theme ...`).

Installation validates and snapshots the
package, prints `Checked:` and `Not checked:` lines describing the checks and
their limits, then reminds you to inspect its CSS and preview both variants.
The checks cover package structure and metadata, token grammar and bounds,
dark/light gate contrast, the supported CSS subset and local asset paths,
font headers and licence files, and texture signatures. The limits are listed
in section 6, including `!important` and attribute selector effects.
It then asks `Proceed? [y/N]`. Only `y` installs.
Declining prints `Aborted.` and exits 1. Without a terminal, it exits 1 before
changing anything and names `--yes`; append `--yes` to install unattended. The warning
still prints, including for packages downloaded by an agent. Check the CSS
before installing a package you did not write.

A package contains only these paths (no symlinks or special files):

```text
my-theme/
  theme.json
  theme.css          # optional UTF-8 dashboard CSS
  fonts/             # optional; no nested directories
    Example.woff2
    Example-LICENCE.txt
  tex/               # optional; no nested directories
    grain.png
    pattern.webp
```

| File or resource | Limit |
|---|---|
| `theme.json` | 256 KiB, UTF-8 JSON, no duplicate keys or non-JSON constants. |
| `theme.css` | 128 KiB. Omission produces an empty stylesheet. |
| Fonts | At most 8 declared WOFF2 files, 1 MiB each; signature/header checks. |
| Font licence text | Required nonempty UTF-8 file per declaration, 128 KiB each; sharing a licence file is allowed. |
| Textures | PNG or WebP extension and signature, 512 KiB per file. |
| Entire input package | 4 MiB, at most 128 entries including directories. |

Filenames are single ASCII segments matching `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`.
Only `theme.json` and optional `theme.css` are allowed at the root. All font
and licence files must be declared; textures need no separate declaration.

The required, closed `theme.json` envelope has `format: "boxmunge.theme/1"`
and exactly these other fields:

| Field | Contract |
|---|---|
| `id` | `[a-z][a-z0-9-]{1,31}` (2–32 characters), excluding built-in IDs. |
| `name` | 1–64 plain text characters, not whitespace-only; no `<`, `>`, `&` or controls. |
| `version` | Semver string, at most 128 characters; prerelease/build suffixes allowed. |
| `licence` | One recognised SPDX licence identifier, using the shipped `theme_spdx.json` list. |
| `fonts` | Array, possibly empty, of the declarations below. |
| `tokens` | Exactly `dark` and `light` objects, each containing all 82 token names without `--bm-`, with string values. |

The package envelope is **`boxmunge.theme/1`**. Its `tokens` field uses the
**`boxmunge.theme-tokens/1`** model; do not put another format envelope inside
`tokens`. Start by copying one built-in's `dark` and `light` objects from
[`theme_tokens.json`](../../src/boxmunge/theme_tokens.json) into that field.
Derived spacing values are computed from `density`, not supplied as extra tokens.

Each font declaration has exactly `family`, `file`, `weight`, `style` and
`licence`, for example:

```json
{"family":"Example Sans","file":"fonts/Example.woff2","weight":"100 900","style":"normal","licence":"fonts/Example-LICENCE.txt"}
```

Use a plain family name starting with a letter, up to 64 letters, digits,
spaces or hyphens. `weight` is an integer multiple of 100 in 100–900, or an
ascending range string such as `"100 900"`; `style` is `normal` or `italic`.
Files must be distinct across declarations. Use fonts you may redistribute
and include their licence text. Generated `fonts.css` sets `font-display: swap`.

Installing an existing ID atomically replaces that package. The command prints
`Installed theme <id> <version>.` after success. Select the installed theme in
the starter's **Settings > Appearance** theme swatches. The choice is saved when you close Settings. It uses the
existing UI-role, live-session `appearance.set`, without a passkey approval.

List prints one row per installed custom theme (built-ins are not CLI rows):

```text
my-theme  My Theme  1.0.0  Apache-2.0
broken-theme  ERROR: <reason>
```

An empty store prints `No installed themes.`. If any record is broken, list
prints all rows and exits 1. Catalog/list reads, health, selection and asset
serving check file structure, sizes and recorded SHA-256 digests, including
same-size content damage. Catalog/list, health and selection reuse cached asset
digests while device, inode, nanosecond modification time and size are unchanged;
asset serving always hashes the bytes returned. The root-owned `.themes.lock`
has mode 0600. Root readers open the existing lock read-only. Non-root readers
skip it, relying on atomic directory publication and indexed digest checks.
Deploy can list readable installed packages; if store permissions prevent this,
the command says that installing or reinstalling any theme with
`ui theme install` resets the store directories to mode 0755.
Installation and removal are root's; the deploy shell reaches them through
root's fixed helper.
Remove prints `Removed theme <id>.`. Removing the selected theme is refused;
select and save another theme first. Removal does not prompt.

### Delivery and failure behaviour

The platform holds installed files read-only to plugins. `GET /v1/themes`
returns the built-ins plus installed theme metadata; admitted plugins can read
it without all-project coverage. Public installed assets at
`GET /v1/themes/<id>/<asset>` are `tokens.css`, `fonts.css`, `theme.css`,
`fonts/<name>.woff2` and `tex/<name>.png` or `.webp`. Only indexed assets are
served, with fixed content types and a 1 MiB response cap. Private metadata and
font licence text are not public assets. Asset bytes are checked against their
recorded size and SHA-256. See [theme delivery](../PLUGIN_API.md#theme-delivery)
for envelopes, digest URLs and caching.

The gate reads only compiled tokens, generated font CSS and font files. It
serves them on its own origin as `/theme/tokens.css`, `/theme/fonts.css` and
`/theme/fonts/<name>.woff2`. The gate's apid socket refuses `theme.css` and
textures. The sign-in and approval screens never take dashboard CSS.

The starter relays `/api/themes` and `/api/themes/<id>/<asset>` through its read
lane. A custom selection loads all three stylesheets: `tokens.css`, `fonts.css`
and `theme.css`. Relative font/texture URLs stay under that theme's same-origin
route; the starter's CSP remains local. Custom plugins can implement the same
read adapter; the platform does not inject styles into an arbitrary frontend.

If the selected theme is missing or broken, the gate and starter show graphite
and keep the stored selection for inspection. Health reports **ERR** (doctor
**FAIL**) with a remedy: run `ui theme list` over SSH, reinstall the
package or select a built-in. The gate logs a broken selection once; sign-in,
enrolment and approval remain available. On a transient upstream failure, it
keeps the last successful theme and assets for the same selection; with no good
copy it uses the default and logs the failure.

The starter shows a warning toast and displays graphite:

```text
The <name> theme could not load. Showing Graphite.
```

Missing/broken selections and failed or timed-out stylesheet loads raise that
toast. Font and texture load failures alone do not: the browser uses the next
font in the stack or leaves the texture absent. If the catalog request fails,
the picker lists the four built-in themes.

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
- Using `url()` in a token, or a gradient colour that is not hex, numeric `rgb()`/`hsl()` or `var(--bm-*)`. The installer refuses both under the custom-token grammar.
- Naming a font family that is not bundled or shipped in the package. The installer refuses a font stack that names neither a bundled font (Geist, Geist Mono, IBM Plex Mono) nor a font declared in the package, and checks each declared WOFF2 file's signature and size. It does not check that a font file contains the glyphs the theme needs or matches its declared family; a missing glyph falls back in the browser.
- Reducing `--bm-size-1` to make a denser look. Use `--bm-density` for spacing instead; type size changes can break readability.
- Using `content:` to replace the wording of a protected element. Token case transforms may restyle the existing text as described in section 3.3.
- Using `@media (max-width)` instead of `@container bm`. The dashboard can be narrower than the viewport.
- Hand-editing built-in theme stylesheets. Copy a built-in token set, rename it and change the copy.


## 12. Appearance and layouts in 0.13.1

The starter reads `GET /api/appearance`, its same-origin adapter for `GET /v1/appearance`. It saves `{theme, mode}` with `POST /api/appearance`, which invokes `appearance.set` using the existing gate session proof. Only a UI-role plugin can write; no passkey approval is requested. Reads need observe access and no all-project grant. The theme swatches come from `/api/themes`, including valid installed packages and disabled broken entries. The four built-ins are listed when the catalog request fails. A selection previews immediately; closing Settings saves it for the gate and plugins. A browser may choose light or dark independently and disable glass. Those two overrides stay in browser storage. Auto mode follows `prefers-color-scheme`; glass honours `prefers-reduced-transparency`.

The owner screens are designed pages. Layouts (`layouts/overview.json`, `layouts/project-ops.json` and local overrides) are rendered into a `.bm-grid` by Customise and by status screens, never from layout HTML. The project layout uses `scope: project` and `@scope`; its picker lists only projects returned by the grant-scoped API and present in its action catalog.

`layout.schema.json` publishes `boxmunge.layout/1`. A file has `format`, `id`, `title`, `grid` (`columns` 1–12, `density` compact or regular), optional project `scope`, and `panels`. Each panel has `id`, `type`, `title`, bounded `at` (`x`, `y`, `w`, `h`), and a source or action. Source forms are `{box: "project.get", project: "@scope"}` and `{app: "shop", data: "summary"}`. Actions are a published platform action name plus `params`, or `{app: "shop", name: "reset"}` plus app arguments in `params`. A heading also has a source binding; its renderer displays only the plain title. Optional `show`, `format`, `live` and object `ext` fields are supported. `ext` is preserved as parsed JSON, including field order; loading never rewrites files. Saving uses the editor ownership rules in the [dashboard guide](CUSTOM_DASHBOARDS.md#design-mode-and-layout-editing). No URLs, CSS, scripts or markup belong in a layout, including its metadata.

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

`/data/layouts/<id>.json` overrides the read-only shipped file with the same id; Invalid overrides remain visible with an error and do not silently fall back to the shipped file. Customise offers Save, Duplicate, Download and Revert. For local-only layouts, Delete permanently removes the file after confirmation. See the [editor routes and conflicts](CUSTOM_DASHBOARDS.md#editor-routes-and-conflicts).

Each `panels/*.js` module declares its `name`, `optionsSchema`, accepted `sources` (`box`, `app`, `action`) and fixed renderer. This supplies the designer tray's metadata. Unknown modules, unknown apid reads and out-of-grant sources/actions produce a visible `data-state="broken"` panel with a remedy. Titles use `textContent`, including on that error path. App data is read through apid's declared app endpoints; app actions use their catalog risk and existing session/passkey path. Layouts never choose an HTTP URL or their own risk level.
The starter's supported box reads are `status.get`, `health.get`, `jobs.list`,
`project.get`, `security.project`, `backups.list` and `app.catalog`. Platform
actions are the fixed list in the [browser contract](BUILD_A_DASHBOARD.md#browser-contract).
`@scope` is replaced only in source project/app fields, an app action's `app`,
and a platform action's `params.project`; app argument values and metadata
are kept literally.

The dashboard keeps its existing `/api/live` SSE stream. Snapshots refresh built-in panels, approval events update pending actions, and a panel's optional named `live` event refreshes the layout. The same-origin browser adapter preserves provider-named `app.<project>.<event>` frames and also delivers a fixed `app` event carrying the original `stream_event` name and payload; this browser convenience is not a new apid event contract. The generic project feed uses those grant-filtered events. A selected job uses `/api/job-stream`; reconnects preserve event sequence deduplication. These are streams, not polling loops.
