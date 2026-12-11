# SPDX-License-Identifier: Apache-2.0
import pytest
from boxmunge.theme_css_check import check_css

HOSTILE = [
    '@IMPORT "evil.css";',
    "@import url(tex/a.png);",
    '@im/**/port "x";',
    r'@\69mport "x";',
    r'.x{c\6f ntent:"Approve"}',
    '.x{con/**/tent:"Approve"}',
    '.x{content:"Approve"}',
    ".x{content:attr(title)}",
    ".x{content:var(--words)}",
    ".x{background:url(https://evil/x)}",
    '.x{background:URL( "//evil/x" )}',
    '.x{background:url ("https://evil/x")}',
    ".x{background:u/**/rl(https://evil/x)}",
    r".x{background:u\72l(https://evil/x)}",
    '.x{background:url("../x")}',
    '.x{background:url("tex/%2e%2e/x")}',
    '.x{background:url("tex/missing.png")}',
    '.x{background:url("data:image/png,x")}',
    '.x{background:image-set("https://evil/x" 1x)}',
    "*{display:none}",
    ":is(.x,[data-protected]){opacity:0}",
    ":where(.bm-gate){position:absolute}",
    ".bm-approval{font-size:0}",
    "[data-protected]{clip-path:inset(100%)}",
    ".other{transform:translateX(-9999px)}",
    ".x{visibility:hidden}",
    ".x{mask:none}",
    ".x{z-index:-1}",
    ".x{all:unset}",
    ".x{margin-left:-9999px}",
    "@media screen{@supports (display:grid){*{display:none}}}",
    '@font-face{font-family:"X";src:url("https://evil/x.woff2")}',
    ".x{color:red",
    '.x{color:"unfinished}',
    "/* unfinished",
    "@unknown foo{.x{color:red}}",
    "@keyframes x{to{opacity:0}}",
    '.x{background:url("/fonts/x.woff2")}',
    '.x{background:url("tex/a.png?x")}',
    ".x{color:red; & .y{color:blue}}",
    ".x{color:red} trailing",
    '.x{--words:"Approve"}',
    ".x{background:var(--remote)}",
]


@pytest.mark.parametrize("css", HOSTILE)
def test_hostile_css(css):
    assert check_css(css, {"tex/a.png", "fonts/x.woff2"})


@pytest.mark.parametrize(
    "css",
    [
        "",
        "/* decorative */ .bm-panel{color:var(--bm-text);border-color:#fff}",
        '.bm-panel::before{content:"";background-image:url( "tex/a.png" )}',
        "@media (prefers-color-scheme:dark){@supports (color:red){.x{color:rgb(1,2,3)}}}",
        '@font-face{font-family:"My Font";src:url("fonts/x.woff2") format("woff2");font-weight:400;font-style:normal;font-display:swap}',
    ],
)
def test_safe_css(css):
    assert check_css(css, {"tex/a.png", "fonts/x.woff2"}) == []


def test_css_caps():
    assert check_css(" " * (128 * 1024 + 1))
    assert check_css("@media screen{" * 10 + ".x{color:red}" + "}" * 10)
    assert check_css(".x{color:red}" * 1025)


def test_collects_independent_refusals():
    reasons = check_css('.x{display:none;content:"lie";background:url(https://evil/x)}')
    assert len(reasons) >= 3


@pytest.mark.parametrize(
    "css",
    [
        ".x..y{color:red}",
        ".{color:red}",
        "#{color:red}",
        "[]{color:red}",
        ".x:unknown(){color:red}",
        ".x:not(){color:red}",
        ",.x{color:red}",
        "[data-x=]{color:red}",
        ".x > > .y{color:red}",
        ".x{color:red ! nonsense}",
        "@media{.x{color:red}}",
        '@font-face{font-family:"X";src:"https://evil/x"}',
        '@font-face{font-family:"X";src:url("tex/a.png")}',
        ".x{fill:var(--bm-unknown)}",
    ],
)
def test_unparsable_and_indirect_sources_refused(css):
    assert check_css(css, {"tex/a.png"})


@pytest.mark.parametrize(
    "selector",
    [
        '.bm[data-theme="custom-theme"] .bm-panel:hover',
        "[data-state=error] > .bm-panel::before",
        ":is(.x, .y):not([hidden])",
        ":where(.x,.y) + #other",
        "*:focus-visible",
    ],
)
def test_supported_selectors(selector):
    assert check_css(selector + "{color:var(--bm-text)}") == []


def test_unknown_vars_refused_and_known_gradient_var_accepted():
    assert check_css(".x{background-image:var(--bm-bg-image)}") == []
    assert check_css(".x{color:var(--bm-nonexistent)}")


def test_css_variable_requires_prefix():
    assert check_css(".x{color:var(text)}")
