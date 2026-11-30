# Operator console: design system

The console (`frontend/console`: `index.html`, `app.css`, `app.js`) is plain HTML, CSS and JavaScript
served by the edge under a strict Content-Security-Policy (`script-src 'self'; style-src 'self'`).
This page records the design decisions so changes stay consistent.

## Design read

| | |
|---|---|
| Artifact | Operational security console: detection overview, evidence log, administration |
| Audience | SOC analysts and tenant administrators, but also owners who are not security specialists |
| Visual language | "Field report": an analyst's report rather than a dashboard (information design after Tufte and Pentagram, on white) |
| Mode | Redesign, overhaul (2026-11-29): new visual language; navigation, routes, element ids and form field names kept as contracts |
| Dials (1-10) | variance 3 · motion 2 · density 6 · asset dependence 1 · brand fidelity 7 |

## Tokens (all in `app.css` `:root`, redefined for dark mode)

* **Paper and ink:** a white page (`--canvas`), near-black ink (`--ink #16171a`), greys for secondary
  text that all meet 4.5:1 even at 11 px (`--muted #5f6068`, `--faint #6e6f77`), hairlines (`--line #ececef`). Dark mode is the same report on `#111214`.
* **Honey** (`--honey`) marks the brand and *where you are* (a dot beside the current page, the busy
  bar, the toast). Nothing else. Links and selection use a deep honey brown (`--accent`) that reads as
  text.
* **One red** (`--crit #b4361c`) says danger: critical severity, destructive actions, the headline's
  critical count.
* **Severity** is one warm scale, not traffic lights: red, burnt orange, sand, grey (`--fill-*` for
  areas; `--crit --high --warn` for text, which keep AA contrast on both themes).
* **Primary action:** ink, not a hue. Row actions read as words until pointed at.
* **Type:** one family throughout. Aptos (Aptos Display for titles) where Windows or Microsoft 365
  installed it; otherwise Figtree, bundled in `frontend/console/fonts` (SIL OFL, about 30 KB,
  served from the console's own origin); then the system face. Titles are 650 with tight tracking,
  the Overview sentence 500, big figures light (300) with tabular numerals. `--mono` (the system
  monospace) only for identifiers, addresses, paths and keys.
* **Spacing:** 4 8 12 16 24 32 48 64. **Radius:** 6 controls, 10 floating surfaces (drawer, toast,
  callouts, form bands), 0 everything else.
* **Structure:** sections are separated by space and a single rule under their title, never boxed.
  Tables have no outer frame and small uppercase column labels.
* **Elevation:** only what floats (event drawer, toast) has a shadow.
* **Motion:** 150 ms ease-out for state changes, a short slide for the drawer, a soft highlight when
  a live event arrives, a slow pulse on the live dot; all off under `prefers-reduced-motion`.

## Patterns

* **The Overview opens with a sentence** built only from the figures below it: how many touches in
  the last two weeks, how many critical, and the most persistent address. With nothing to report it
  says so ("All quiet").
* **Figures:** large, light and unboxed, each with a plain label ("different addresses, last 30
  days").
* **Events chart:** HTML bars sized through the CSSOM (allowed by `style-src 'self'`; no style
  attributes), stacked by severity, day labels like "15 Nov, 16, 17", a full text alternative per
  bar.
* **Times are human:** "2 hours ago", "yesterday", "in 25 minutes" within a week, then
  "24 Nov 2026, 15:49" (a month name, so day and month cannot be confused). The exact local time
  with seconds, the UTC offset and the ISO value are always on hover. The event details show the
  exact time, because that is evidence (`fmtExact`).
* **Words before codes:** event sources read "Seen by HoneyShield", "Reported by your app", "AWS
  CloudTrail", "Entered by hand" (the code on hover; the details explain how far to trust each);
  decoy types by name ("Fake API key"); audit types and chain failures in words.
* **Tables:** numbers right-aligned (`num: true` in `table()`), identifiers monospace and truncated
  with the full value on hover, row actions pinned to the right edge of wide tables.
* **Failure states:** each overview part loads independently; a failed part says what happened and
  that event lists and counts are unaffected.
* **Live feed ("As it happens"):** reconnects with exponential backoff and jitter (5 s doubling to 60 s).
* **Forms** that need explaining sit on a soft band (`.form-grid`) with labelled fields and a hint
  that follows the choice; system administrators pick a tenant from a list. Opaque ids sit under a
  readable name, never alone.
* **Evidence:** a verdict first ("Evidence chain intact"), then the head sequence and hash to
  compare with a checkpoint kept elsewhere (one-click copy), then each failure explained.
* **Decoys:** sorted so the ones that have fired come first, with when each last fired (a link to
  that decoy's events, shown as a removable filter chip that also applies to the CSV export).
* **People and tenants:** adding a user never asks the admin for a password: a one-time set-up link
  is issued. Role changes and deactivation say what happens to sessions and evidence.
* **One-time secrets** always come with a copy button and say they are shown once.
* **Phone width:** the brand moves to a top bar and the navigation becomes a scrolling row with the
  current page underlined in honey; no page scrolls sideways.
* **Theme:** follows the system; the toggle cycles system, light, dark and is remembered per browser.

## Guard rails (automated)

`backend/tests/deployment/test_console_contract.py` fails the build if an element id the script
uses is missing or duplicated, if markup would be blocked by the CSP (inline scripts, style blocks,
style attributes, inline handlers), if anything is loaded from another origin, if `app.js` uses an
HTML sink (`innerHTML`, `insertAdjacentHTML`, `document.write`, `eval`), if the session token could
reach a URL or `localStorage`, or if a colour token lacks a dark-mode value. It also scans the backend: every audit event type it
records must be in the console's audit filter, and every chain-failure kind must have an explanation.

## Accessibility audit (axe-core 4.14.0, 2026-11-29)

WCAG 2.0, 2.1 and 2.2 A and AA plus axe best practices, run in the browser against every signed-in
view in light and dark themes:
* Overview, Events, the event details panel, Projects & decoys with a project's decoys open,
  Integrations, Alerts, Audit log, Evidence (with a verification shown), Users, and Account (with the
  weekly report preview open);
* at 1366 px, and the main views at 375 px;
* and the sign-in page in both themes.

The first run on the redesign found two serious problems, both now fixed:
* **Contrast:** small grey text was below 4.5:1 (the sidebar section names, the chart's day labels
  and counts, table column headers). The small-text grey (`--faint`, `--frame-muted`) is now `#6e6f77`
  (5.0:1 on white, at least 4.59:1 on tinted bands) and `#8a8b94` in dark mode (5.5:1). Hierarchy now
  comes from size, weight and capitals rather than paler text.
* **Keyboard access:** the weekly report preview scrolled without being focusable. It now takes focus
  and has a label.

**Result after the fixes: 0 violations in every view, both themes, desktop and phone, and no sideways
scroll at 375 px.** axe checks only what can be tested automatically; a screen-reader walkthrough by
a person is still worth doing before a public launch.

## Avoided on purpose

Gradients, glows and coloured shadows; emoji; rounded cards with a coloured left border; boxes
around every section; filled pill badges; traffic-light severity; icons as decoration in the
navigation; fonts fetched from another origin; fabricated figures (the chart and the Overview sentence use only
real data and say so when they cannot).
