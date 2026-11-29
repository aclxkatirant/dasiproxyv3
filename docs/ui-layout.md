# Dashboard layout conventions

The dashboard (`dashboard.html`, `public/dashboard.css`, `public/dashboard.js`)
lays out every page with a few shared primitives. Use them for new pages and
new cards; do not add page-specific margins, widths or `!important`. If a
page looks wrong, fix the primitive, so every page gets the fix.

`npm run ui-smoke` checks these rules in a headless browser on every page at
360, 768, 1280, 1440, 1920 and 2560 px (see "Checking" below).

Before and after (1920px, Rotalar and Güvenlik):
[before](img/layout-before-routes-1920.png) /
[after](img/layout-after-routes-1920.png),
[before](img/layout-before-security-1920.png) /
[after](img/layout-after-security-1920.png).

## Colours

The 3.2 "Nightgauge" palette on the 3.3 layout (3.3.0 shipped a blue "Ice
Terminal" palette; later versions went back to green). Colours are only used through
the tokens at the top of `dashboard.css`; components never hard-code a
colour.

| Token | Dark | Use |
| --- | --- | --- |
| `--canvas` / `--panel` | `#08090A` / `#0F1011` | page and panel ground |
| `--heading` / `--muted` | `#F7F8F8` / `#8A8F98` | text |
| `--button` | `#E5E5E6` | primary button |
| `--brand-gradient` | 135deg `#7FD1A8` to `#4CB782` | logo, active page bar, section bar, domain mark, avatar |
| `--brand-1` | `#7FD1A8` | focus ring, chart line, toggles, active icon |
| `--status-ok/-warn/-alert` | `#4CB782` / `#E2A33B` / `#E5645F` | health, chips, meters |
| `--status-ai` / `--tile-lilac` | `#C9B5FF` | memory and AI-related tiles |

The light theme defines the same tokens (darker green for contrast).
Status tints use `color-mix()` on the status token, so a token change is
enough. Host names read as text (sans); addresses, ports, IPs and IDs use
`.data`, which is monospace.

Layout fixes in 3.3: the page keeps the scrollbar's space
(`scrollbar-gutter: stable`), so the panel no longer moves between short and
long pages; on phones the bottom bar shows four pages and "Daha fazla",
which opens every page in a sheet, and stat cards sit two per row.

## Spacing scale

Defined on `:root` in `public/dashboard.css`:

| Token | Value | Typical use |
| --- | --- | --- |
| `--space-1` | 4px | icon to text |
| `--space-2` | 8px | buttons in a row, chips |
| `--space-3` | 12px | header actions, list rows |
| `--space-4` | 16px | card grid gap, section title to content, form grid gap |
| `--space-5` | 20px | card padding |
| `--space-6` | 24px | workspace bar to page |
| `--space-7` | 32px | between sections (`--section-gap`) |
| `--space-8` | 48px | bottom of the page |

`--gutter` is the horizontal padding of the content area:
`clamp(16px, 2.2vw, 32px)`, so 16px on phones and 32px on desktop.
Gaps between cards, sections and grid rows must be one of these values; the
smoke test fails otherwise.

## Content area

`.work` is the main panel; `.work__inner` (`#page`) is the content area. It
fills the panel at every width. Only above 2560px does it stop at 2400px and
center. `.work__inner` is a size container (`container-type: inline-size`),
so grids react to the space they actually get (the sidebar collapses to an
icon rail below 1100px and disappears below 760px).

## Section stack

Direct children of the content area are separated by `--section-gap`
(32px). A `.section-head` sits 16px above the block it introduces. Do not put
margins on top-level blocks; the stack does it. A wrapper whose last child is
a section head (for example a slot that is redrawn) counts as a section head.

## Page header

```js
root.append(pageHead(t('ui.titles.routes'), t('ui.routes.subtitle'), [searchLabel, addButton]));
```

`pageHead(title, subtitle, actions)` renders the title block on the left and
the actions in one row on the right (`.page-head__actions`). Pass a list of
nodes; a form that should submit from the header can carry the class
`page-head__actions` itself. A `.search` in the actions is 320px wide (at
least 200px); buttons keep their natural size. Below 640px the actions take
the full row and the search grows, with the buttons beside or below it.

## Card grid

```js
root.append(h('div', { class: 'grid-2' }, [panel(a), panel(b), panel(c), wide(panel(list))]));
```

- One grid per group of cards, never columns of stacked cards: cards in a
  row then share one height and their tops line up.
- Two equal columns when the container is at least 880px wide, one column
  below that. Gap `--card-gap` (16px).
- The last card spans the full row when it would otherwise stand alone, also
  when other cards are hidden (role or workspace).
- `wide(node)` (class `span-all`) makes a card full width: use it for
  tables, charts and long lists. Put wide cards first or last in the grid so
  the pairing of the others is not disturbed.
- Order cards so that neighbours have similar content height.

## Stat-card row

`.stats` inside `.stats-panel` (Genel Bakış): five across when the panel is
at least 1000px wide, 3 + 2 from 600px, 2 + 2 + 1 (last spans) from 380px,
one column below.

## Form grid

```js
h('div', { class: 'form-grid' }, [field('ui.a', inputA), field('ui.b', inputB, 'ui.bHint'), field('ui.c', inputC)])
```

- One grid per form. Every field is `field(label, control, hint)`: a
  three-row subgrid (label, control, optional help), so controls in one row
  start at the same height whatever the label or help length.
- Column count follows the number of fields, measured on the nearest
  container (card, dialog, drawer): 2 fields in 2 columns from 440px, 3 in 3
  from 600px, 4 in 2 x 2 from 440px and 4 across from 880px; one column
  below. Five or more fields use `auto-fit` columns of at least 200px.
  `.form-grid--2` keeps four fields in 2 x 2 at every width.
- A button (or a `.form-actions` group) placed in the grid lines up with the
  controls' row and is as tall as the controls.
- The submit row after the grid is `.form-actions`, 16px below the fields,
  aligned to the card's left content edge.

## Lists and rows

`.rows` (routes), `.list`, tables in `.table-wrap`: full width, equal row
padding, actions at the right edge and vertically centered (`.row__actions`
stays right when the row wraps on phones).

The Domainler page (id `routes`) puts one `.domain` block per domain: a
header (`.domain__head`: name, subdomain count, catch-all state, "Subdomain
ekle"), then `.rows` with the base route first and the subdomains
(`.row--sub`, prefix strong and parent faint) on a tree line. A host is a
domain unless a shorter listed host is its parent (`groupDomains`).

## Adding a page

1. `pageHead(...)` first, with actions as a list.
2. Then sections: `sectionHead(...)` followed by one block (`panel`,
   `grid-2`, `rows`, table). No margins of your own.
3. Cards go into one `grid-2`; tables and long lists are `wide(...)`.
4. Forms use `form-grid` with `field(...)` and a `.form-actions` row.
5. Add the page id to `PAGES` (or the multi-user lists) in
   `scripts/ui-smoke.mjs` and run `npm run ui-smoke`.

## Checking

`npm run ui-smoke` (or `node scripts/ui-smoke.mjs`) runs in a Chromium-based
browser (Edge, Chrome or Chromium, through the DevTools protocol) by default.
`--browser firefox` (`npm run ui-smoke -- --browser firefox`) runs the same
checks in Firefox through WebDriver BiDi; it uses a throwaway profile in
which `*.test` resolves to 127.0.0.1. `BROWSER=<path>` picks the executable
(a file name containing `firefox` selects Firefox). Without the requested
browser the script prints a message and exits 0 (skipped). CSP violations
are caught in both browsers by a `securitypolicyviolation` listener injected
before page scripts; if a check cannot run in Firefox, the script says so
instead of skipping it silently. CI runs both browsers in the optional
`ui-smoke` job. Per page and width it asserts:

1. no horizontal scrollbar;
2. from 1280px, the content and every top-level block end at the panel's
   inner right edge (no dead strip);
3. from 768px, header actions share one row;
4. every row of a card grid starts and ends at the grid's edges, and the
   cards in a row have one height;
5. gaps between cards, grid rows and sections are on the spacing scale;
6. controls in one row of a form grid start at the same height.

It prints a table of failures per page and width and exits non-zero on any
failure. Useful flags: `--pages routes,security` (or `multiuser`),
`--widths 768,1920`, `--layout-only` (skip pressing every button),
`--shots DIR` (screenshots).
