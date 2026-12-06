/**
 * npm run site: builds the GitHub Pages site into _site/ from the reports this commit produced
 * (npm run scan, npm run vampi). Every number on the landing page is read from those reports.
 */
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { allFindings, countBySeverity, type RunReport } from "../src/findings.ts";
import { CSS, esc, fontFaces, toHtml } from "../src/report/html.ts";
import type { Scorecard } from "../src/scorecard.ts";

const SITE = "https://isaiahbjork.github.io/preflight/";
const REPO = "https://github.com/isaiahbjork/preflight";
const DESCRIPTION =
  "Checks that one customer can't see another customer's data, before launch: Postgres and Supabase row-level security rebuilt in PGlite, and a two-tenant probe of your staging API.";

type Saved = RunReport & { scorecard?: Scorecard };

const REPORTS = [
  {
    dir: "rent-ledger-flawed",
    label: "Rent Ledger, flawed build",
    kind: "Sample app in this repo, 17 flaws planted",
  },
  {
    dir: "rent-ledger-fixed",
    label: "Rent Ledger, fixed build",
    kind: "The same app with every check in place",
  },
  {
    dir: "vampi-vulnerable",
    label: "VAmPI, vulnerable mode",
    kind: "erev0s/VAmPI, an API built to be vulnerable",
  },
  { dir: "vampi-secure", label: "VAmPI, secure mode", kind: "The same API with its vulnerable switch off" },
] as const;

const loaded = REPORTS.map((r) => {
  const path = join("reports", r.dir, "report.json");
  if (!existsSync(path)) throw new Error(`${path} is missing: run npm run scan and npm run vampi first`);
  return { ...r, report: JSON.parse(readFileSync(path, "utf8")) as Saved };
});

function summary(report: Saved): string {
  const open = allFindings(report).filter((f) => !f.accepted).length;
  const card = report.scorecard;
  if (card && card.found.length + card.missed.length > 0) {
    return `${card.found.length} of ${card.found.length + card.missed.length} found, ${card.unexpected.length} unexpected. ${open} open findings, each with the request that proved it, a line to reproduce it and the fix.`;
  }
  return open === 0 ? "No findings. Every check ran and passed." : `${open} open findings.`;
}

/**
 * Link-card tags. Apostrophes become typographic ones: an escaped &#39; in og tags shows up as is on some
 * sites that unfurl links (Upwork among them).
 */
function meta(rawTitle: string, rawDescription: string, url: string): string {
  const title = rawTitle.replace(/'/g, "\u2019");
  const description = rawDescription.replace(/'/g, "\u2019");
  return [
    `<meta name="description" content="${esc(description)}">`,
    `<meta property="og:type" content="website">`,
    `<meta property="og:site_name" content="preflight">`,
    `<meta property="og:title" content="${esc(title)}">`,
    `<meta property="og:description" content="${esc(description)}">`,
    `<meta property="og:url" content="${esc(url)}">`,
    `<meta property="og:image" content="${SITE}og.png">`,
    `<meta property="og:image:width" content="1200">`,
    `<meta property="og:image:height" content="630">`,
    `<meta property="og:image:alt" content="A preflight report: a leak between two customers, the request that proved it, and the fix. Signed Isaiah Bjorklund.">`,
    `<meta name="twitter:card" content="summary_large_image">`,
    `<meta name="twitter:title" content="${esc(title)}">`,
    `<meta name="twitter:description" content="${esc(description)}">`,
    `<meta name="twitter:image" content="${SITE}og.png">`,
  ].join("\n");
}

function headline(r: (typeof loaded)[number]): { big: string; small: string } {
  const card = r.report.scorecard;
  const open = allFindings(r.report).filter((f) => !f.accepted);
  if (card && card.found.length + card.missed.length > 0) {
    const total = card.found.length + card.missed.length;
    const parts = [`${card.unexpected.length} unexpected`];
    if (card.untested.length) parts.push(`${card.untested.length} outside what it tests`);
    return {
      big: `${card.found.length} of ${total}`,
      small: `${card.title.toLowerCase().startsWith("vampi") ? "documented flaws found" : "planted flaws found"} · ${parts.join(" · ")}`,
    };
  }
  if (open.length === 0) {
    const stats = r.report.results.map((x) => x.stats);
    const requests = stats.reduce((n, s) => n + (s.requests ?? 0), 0);
    const tables = stats.reduce((n, s) => n + (s["tables queried as users"] ?? 0), 0);
    return {
      big: "0 findings",
      small: `after ${tables} tables queried as users and ${requests} API requests`,
    };
  }
  const c = countBySeverity(open);
  return { big: `${open.length} finding${open.length === 1 ? "" : "s"}`, small: `${c.critical} critical` };
}

function landing(): string {
  const cards = loaded
    .map((r) => {
      const h = headline(r);
      return `<a class="card" href="${r.dir}/">
        <span class="card-label">${esc(r.label)}</span>
        <span class="card-kind">${esc(r.kind)}</span>
        <span class="card-big">${esc(h.big)}</span>
        <span class="card-small">${esc(h.small)}</span>
        <span class="card-open">Open report →</span>
      </a>`;
    })
    .join("");
  const signature = readFileSync("docs/signature.svg", "utf8").replace("<svg ", '<svg class="sig" ');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>preflight</title>
${meta("preflight: check that one customer can't see another's data", DESCRIPTION, SITE)}
<style>${fontFaces()}${CSS}${LANDING_CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand"><span class="mark"></span>preflight</div>
    <a class="back" href="${REPO}">GitHub</a>
  </header>
  <section class="hero">
    <h1>Check that one customer can't see another customer's data, before launch.</h1>
    <p class="lede">preflight rebuilds a Postgres or Supabase database from its migrations and queries it as two test users, then signs in to a staging API as two tenants and tries to reach records the other one created. Every finding carries the request that proved it, a line to reproduce it, and the fix.</p>
  </section>
  <section class="cards">${cards}</section>
  <section class="block two">
    <div>
      <h2>Database</h2>
      <ul class="plain">
        <li>Tables with row-level security off</li>
        <li>Policies that allow every row, never check the caller, or check only that someone is signed in</li>
        <li>Views that read with their owner's rights</li>
        <li>Security definer functions without a fixed search_path, or that never check the caller</li>
        <li>Public storage buckets</li>
        <li>Then every tenant table queried as user A, user B and anon, inside transactions that roll back</li>
      </ul>
    </div>
    <div>
      <h2>API</h2>
      <ul class="plain">
        <li>Tenant B creates canary records; tenant A tries to read, list, change and delete them</li>
        <li>The same routes signed out, and as a read-only member</li>
        <li>Another tenant's id sent in the body; privilege fields sent at sign-up</li>
        <li>Every list swept for the other account's password, token and records</li>
        <li>Each finding confirmed through the owner's own read, or by signing in</li>
      </ul>
    </div>
  </section>
  <section class="block">
    <h2>Rails, enforced in code</h2>
    <p class="rails">Localhost only, unless preflight.yml lists the host and states that you own it and its test accounts. One request at a time, rate-limited, with a hard budget. Writes and deletes only to records the run created, which it deletes at the end. No injection, fuzzing or load: authorization checks only.</p>
  </section>
  <footer class="foot">
    <span>Reports built from <a href="${REPO}">this repo</a> on every push. Rent Ledger is a sample app with planted flaws; VAmPI is <a href="https://github.com/erev0s/VAmPI">erev0s/VAmPI</a> at a pinned commit.</span>
    <a class="by" href="https://isaiahbjork.com" aria-label="Built by Isaiah Bjorklund">${signature}</a>
  </footer>
</div>
</body>
</html>
`;
}

const LANDING_CSS = `
.hero h1{max-width:23ch;font-size:clamp(30px,5vw,48px)}
.hero .lede{max-width:64ch}
.cards{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;padding-bottom:34px}
.card{display:flex;flex-direction:column;gap:4px;border:1px solid var(--line);border-radius:12px;background:var(--panel);padding:18px 20px 16px;text-decoration:none;color:var(--text);transition:border-color .15s,background .15s}
.card:hover{border-color:var(--line-strong);background:var(--hover)}
.card-label{font-weight:600;font-size:15px}
.card-kind{color:var(--text-3);font-size:13px}
.card-big{font-weight:600;font-size:34px;letter-spacing:-.02em;margin-top:14px;font-variant-numeric:tabular-nums}
.card-small{color:var(--text-2);font-size:13.5px}
.card-open{color:var(--text-3);font-size:13px;margin-top:12px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:28px}
.two h2,.block>h2{margin-bottom:12px}
.plain{margin:0;padding-left:18px;color:var(--text-2);font-size:14.5px}
.plain li{margin:0 0 7px}
.rails{color:var(--text-2);max-width:76ch;margin:0}
.foot{align-items:flex-end}
.foot span{max-width:60ch;line-height:1.6}
.sig{height:30px;width:auto;opacity:.9}
.by{text-decoration:none}
@media (max-width:640px){
  .cards,.two{grid-template-columns:1fr}
  .card-big{font-size:30px}
}
`;

build();

function build(): void {
  rmSync("_site", { recursive: true, force: true });
  mkdirSync("_site", { recursive: true });

  for (const { dir, label, report } of loaded) {
    mkdirSync(join("_site", dir), { recursive: true });
    const title = `${label}: preflight report`;
    const desc = summary(report);
    writeFileSync(
      join("_site", dir, "index.html"),
      toHtml(report, {
        scorecard: report.scorecard,
        head: meta(title, desc, `${SITE}${dir}/`),
        back: { href: "../", label: "All reports" },
      }),
    );
    copyFileSync(join("reports", dir, "report.json"), join("_site", dir, "report.json"));
    copyFileSync(join("reports", dir, "report.sarif"), join("_site", dir, "report.sarif"));
  }
  copyFileSync("docs/og.png", "_site/og.png");
  writeFileSync("_site/index.html", landing());
  console.log(`Built _site/ with ${loaded.length} reports.`);
}
