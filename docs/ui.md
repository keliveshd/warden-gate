# The console UI: how to change it without breaking it

The console is server-rendered HTML. Three files own everything visual:

| file | what it is | who edits it |
| --- | --- | --- |
| `rust/templates/*.html` | askama templates, compiled into the binary | anyone who knows HTML |
| `rust/static/app.css` | the entire design system (tokens + components) | anyone who knows CSS |
| `rust/static/app.js`, `theme.js` | page behaviour (dialog, countdown, copy, theme) | JS |
| `rust/src/templates.rs` | one struct per page — the data the template receives | Rust |
| `rust/static/setup.js` | first-run wizard behaviour; config arrives as `data-*` on `#wiz` | JS |

There is no build step for the front end: templates are compiled by `cargo build`,
CSS/JS are embedded with `include_str!` and served at `/ui/app.css` and
`/ui/app.js`. Nothing is fetched from a CDN, and the image stays a single binary
plus a 2 MB executable.

## Add or change a page

1. Write `rust/templates/<page>.html`:

   ```html
   {% extends "layout.html" %}
   {% block title %}我的页面 · warden-gate{% endblock %}
   {% block body %}
   <div class="card">…</div>
   {% endblock %}
   ```

2. Add the data it needs in `rust/src/templates.rs`:

   ```rust
   #[derive(Template)]
   #[template(path = "page.html")]
   pub struct MyPage<'a> {
       pub name: &'a str,
   }
   ```

3. Render it from a handler: `Html(templates::render(&MyPage { name: "x" })).into_response()`.

Escaping is automatic: `{{ name }}` is HTML-escaped. `|safe` means "this is markup
I generated" — the only current user is the login page's internal-port hint.

## Look before you style

Open `/ui/kit` (signed in). It is the component gallery: buttons, badges, result
icon, fields, table, notices, empty state, an approval card, the dialog and a
toast. Every class in `app.css` appears there once, so a change can be judged on
one page instead of hunting through the app.

Two rules that keep it coherent:

- **tokens, not values** — colours, spacing and radii come from `--brand`,
  `--s1…--s6`, `--r1…--r3`. A hardcoded `#4f46e5` or `margin: 13px` is a bug.
- **two colour schemes** — dark is the default, `html[data-theme=light]` is the
  override, and `prefers-color-scheme` picks the first one. Test both.

## The drift test

`cargo test` includes `templates::drift_tests`, which renders every template,
collects the classes it emits, and fails if one of them has no rule in
`app.css`. Renaming `.badge` to `.chip` and forgetting a template fails the
build instead of shipping an unstyled page:

```
classes with no CSS rule: ["nope-not-in-css"]
```

## Pages that are templates

`layout`, `login`, `init`, `reset`, `notice`, `console`, `devices`, `setup`, `kit`.
`console` and `devices` are the two list pages: they take a `Vec` of view rows
(`Card`, `HistRow`, `DevRow`) built in the handler, so the markup stays declarative and
each row variant is a template branch instead of a `format!` inside a loop.

`setup` (the wizard) is a template too: five `<section class="step" data-step="N">` blocks
(方案 / 连接 / 范围 / 地址 / 确认), one `<li class="stepchip">` per step for the progress bar,
and `validate(n)` in `setup.js` owning the rules for each step — add a step by adding both.
: its JavaScript lives in `static/setup.js` and
reads the values it needs from `data-token`, `data-coll`, `data-label`, `data-org` on
`#wiz` — no server-side interpolation inside a `<script>`, so the page has no inline JS
and a strict CSP is possible.

There is no page left that builds HTML with `format!` except `console::shell` (the small
notice wrapper used by the setup-token prompt).
