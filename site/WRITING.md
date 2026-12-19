# Writing for the site

How the landing page and the docs talk, so that new pages sound like the rest. The mikan
site follows the same rules (`site/WRITING.md` in Miroshka000/mikan).

## Who we write for

Mostly someone who runs VPN servers for other people, often through the mikan panel. They
know mihomo or Xray, can read a YAML config and want a server that does not need watching.
Next come panel and app developers who talk to the controller or embed the core, and
mihomo users who wonder whether to switch. Every text should leave the reader with less
to figure out.

## Voice

- **Start with what the reader gets**, then how it works. "The core counts every user's
  traffic and holds their limits" comes before "a per-user counter in the tunnel".
- **Calm and exact.** No "best", "blazing" or exclamation marks. A number or a concrete
  case says more, and each number names its source: the PR that measured it or the line
  of code that sets it.
- **Plain words, short sentences.** One idea per sentence. Address the reader as «вы» /
  "you". Prefer a verb to a chain of nouns.
- **Honest about limits.** Say what is not there yet and what stays only for
  compatibility (see security, roadmap) instead of hiding it.
- **The core and the panel are one piece of work.** Citrus is the core of mikan, not a
  separate product that happens to be used there.

## One fact, one home

Each fact has one home, and other places link to it instead of repeating it.

| Fact | Its home |
| --- | --- |
| What Citrus is, in one breath | the landing hero |
| What Citrus adds to mihomo | the landing cards, each linking to the page about it |
| What to change when moving from mihomo | migration |
| Which clients work with the server; lists of apps and protocols | compatibility |
| Removed protocols and what replaces them | compatibility, "Removed protocols" |
| Which file to download | the landing download table, start/getting-started |
| Controller rules (secret, addresses, tickets) | start/controller, security "Controller WebSockets" |
| Hardening, signed updates, reporting a vulnerability | security |
| What is done and what comes next | roadmap; every PR in changelog |
| What a release brought | its news post |

So on any other page, do not re-introduce Citrus or re-list features: link to the home.
Long lists of names (apps, protocols, panels) belong on the page about them.

## Docs pages

- Open with one or two sentences: what this page helps you do and when you need it. Then
  the steps or the reference.
- Keep headings: other pages and outside links point at their anchors.
- Check every claim against the code before writing it, and again when you touch a page.
  Defaults, limits and error texts change.
- Keep the Russian and English pages saying the same things; each should read as if
  written in its own language, not translated.
- Russian: a no-break space before an em dash (`\u00a0—` in `landing.ts`), «ёлочки» for
  quotes.
- Names: Citrus; mikan for the panel and the project; Mikan for the Android app.

## News and changelog

- A news title and description say what the post gives; the landing shows them for the
  three newest posts. The body opens with one plain line, then the details.
- Posts are history: fix wording, not the facts as they stood on their date.
- Every PR adds its line to `changelog.md` and `en/changelog.md` and bumps the pull
  request count at the top.

## Before you push

- `pnpm build` in `site/` fails on a broken internal link or anchor.
- Front matter is YAML: a `title` or `description` with ": " in it must be quoted.
