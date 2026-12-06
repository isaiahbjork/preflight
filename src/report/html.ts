import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  allFindings,
  countBySeverity,
  SEVERITY_ORDER,
  statLabel,
  type Finding,
  type ProbeResult,
  type RunReport,
  type Severity,
} from "../findings.ts";
import { RULES } from "../rules.ts";
import type { Scorecard } from "../scorecard.ts";

export interface HtmlOptions {
  scorecard?: Scorecard | undefined;
  /** Extra <head> tags (description, Open Graph) when the report is published. */
  head?: string;
  /** A link back to an index page, when the report is one of several. */
  back?: { href: string; label: string };
}

const SECTION_TITLE: Record<ProbeResult["kind"], string> = { db: "Database", api: "API" };

/** One self-contained HTML file: fonts inlined, no scripts beyond copy buttons, every value escaped. */
export function toHtml(report: RunReport, opts: HtmlOptions = {}): string {
  const findings = allFindings(report);
  const counts = countBySeverity(findings);
  const open = findings.filter((f) => !f.accepted);
  const accepted = findings.length - open.length;
  const when = new Date(report.finishedAt).toUTCString().replace(" GMT", " UTC");

  const body = `
<div class="wrap">
  <header class="top">
    <div class="brand"><span class="mark"></span>preflight <span class="dim">${esc(report.version)}</span></div>
    ${opts.back ? `<a class="back" href="${esc(opts.back.href)}">${esc(opts.back.label)}</a>` : ""}
  </header>

  <section class="hero">
    <h1>${esc(report.name)}</h1>
    <p class="lede">${lede(report, open.length, accepted)}</p>
    <div class="counts">
      ${SEVERITY_ORDER.map(
        (s) =>
          `<div class="count ${counts[s] ? "" : "zero"}"><span class="dot ${s}"></span><b>${counts[s]}</b> ${s}</div>`,
      ).join("")}
      ${accepted ? `<div class="count"><span class="dot accepted"></span><b>${accepted}</b> accepted</div>` : ""}
    </div>
    <p class="meta">Run finished ${esc(when)}</p>
  </section>

  ${opts.scorecard ? scorecardHtml(opts.scorecard) : ""}

  ${report.results
    .map((r) => {
      const fs = findings.filter((f) => r.findings.includes(f));
      return `
  <section class="block">
    <div class="block-head">
      <h2>${SECTION_TITLE[r.kind]}</h2>
      <p class="stats">${Object.entries(r.stats)
        .map(([k, v]) => {
          const [n, ...label] = statLabel(k, v).split(" ");
          return `<span><b>${n}</b> ${esc(label.join(" "))}</span>`;
        })
        .join("")}</p>
    </div>
    ${fs.length ? `<div class="toolbar"><button type="button" data-toggle>Expand all</button></div>` : ""}
    ${fs.length ? fs.map(findingHtml).join("") : `<p class="clean">No findings from the checks listed below. Anything skipped says why.</p>`}
    ${coverageHtml(r)}
    ${r.notes.length ? `<h3>Notes</h3><ul class="notes">${r.notes.map((n) => `<li>${inline(n)}</li>`).join("")}</ul>` : ""}
  </section>`;
    })
    .join("")}

  <footer class="foot">
    <span>preflight ${esc(report.version)}. Checks authorization only, on apps and accounts you own.</span>
    <a href="https://github.com/isaiahbjork/preflight">github.com/isaiahbjork/preflight</a>
  </footer>
</div>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(report.name)}: preflight report</title>
${opts.head ?? ""}
<style>${fontFaces()}${CSS}</style>
</head>
<body>${body}
<script>${SCRIPT}</script>
</body>
</html>
`;
}

function lede(report: RunReport, open: number, accepted: number): string {
  const parts: string[] = [];
  for (const r of report.results) {
    if (r.kind === "db") {
      parts.push(
        `rebuilt the database from ${statLabel("migration files", r.stats.migrations ?? 0)} and checked ${statLabel("tables", r.stats.tables ?? 0)}, ${statLabel("views", r.stats.views ?? 0)}, ${statLabel("policies", r.stats.policies ?? 0)} and ${statLabel("functions", r.stats.functions ?? 0)}`,
      );
    } else {
      const callers = r.callers ?? ["two tenants", "a signed-out caller"];
      const made = r.stats["canary records"] ?? 0;
      const cleaned = r.stats["canaries deleted"] ?? 0;
      const after =
        cleaned === made
          ? made === 1
            ? "deleted at the end"
            : "all deleted at the end"
          : `${cleaned} deleted at the end and ${made - cleaned} left, as the notes explain`;
      parts.push(
        `sent ${statLabel("requests", r.stats.requests ?? 0)} to the API as ${list(callers)}, and created ${statLabel("canary records", made)}, ${after}`,
      );
    }
  }
  const head =
    open === 0
      ? "No open findings."
      : `${open} open finding${open === 1 ? "" : "s"}${accepted ? `, ${accepted} accepted` : ""}.`;
  return `${head} preflight ${parts.join("; it ")}.`;
}

function list(items: string[]): string {
  return items.length <= 1
    ? (items[0] ?? "")
    : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

function scorecardHtml(card: Scorecard): string {
  const total = card.found.length + card.missed.length;
  const row = (id: string, note: string, rule: string, result: string) =>
    `<tr><td class="mono">${esc(id)}</td><td>${inline(note)}</td><td class="mono small rule">${esc(rule)}</td><td>${result}</td></tr>`;
  const rows = [
    ...card.found.map((x) =>
      row(
        x.expected.id,
        x.expected.note,
        x.expected.rule ?? "",
        `<a class="ok" href="#f-${x.finding.id}">found</a>`,
      ),
    ),
    ...card.missed.map((m) => row(m.id, m.note, m.rule ?? "", `<span class="miss">missed</span>`)),
    ...card.untested.map((u) =>
      row(
        u.id,
        u.note,
        "",
        `<span class="untested" title="${esc(u.untested)}">not tested</span><div class="why-not">${inline(u.untested ?? "")}</div>`,
      ),
    ),
  ];
  return `
  <section class="block">
    <div class="block-head">
      <h2>${esc(card.title)}</h2>
      <p class="stats"><span><b>${card.found.length} of ${total}</b> found</span>${
        card.untested.length ? `<span><b>${card.untested.length}</b> not tested</span>` : ""
      }<span><b>${card.unexpected.length}</b> unexpected</span></p>
    </div>
    <div class="table-scroll"><table class="score">
      <thead><tr><th>Flaw</th><th>What it is</th><th class="rule">Rule</th><th></th></tr></thead>
      <tbody>${rows.join("")}</tbody>
    </table></div>
  </section>`;
}

function findingHtml(f: Finding): string {
  const where = f.location ? `${f.location.file}:${f.location.line}` : "";
  // When one piece of evidence is the reproduction (the SQL run as a test user), mark it rather than repeat it.
  const reproAt = f.evidence.findIndex((e) => e.sent === f.repro);
  return `
    <details class="finding ${f.accepted ? "is-accepted" : ""}" id="f-${f.id}">
      <summary>
        <span class="sev ${f.accepted ? "accepted" : f.severity}"><span class="dot ${f.accepted ? "accepted" : f.severity}"></span>${f.accepted ? "accepted" : f.severity}</span>
        <span class="title">${inline(f.title)}</span>
        <span class="target mono">${esc(f.rule)} · ${esc(f.target)}</span>
      </summary>
      <div class="body">
        <p>${inline(f.detail)}</p>
        ${f.accepted ? `<p class="accepted-note">Accepted in preflight.yml: ${inline(f.accepted)}</p>` : ""}
        ${where ? `<p class="where">Defined at <span class="mono">${esc(where)}</span></p>` : ""}
        <h4>Evidence</h4>
        <ol class="evidence">${f.evidence
          .map((e, i) => {
            const isRepro = i === reproAt;
            return `<li><div class="label">${inline(e.label)}${isRepro ? ` <span class="tag">reproduces it</span>` : ""}</div>${
              e.sent ? pre(e.sent, "sent", isRepro) : ""
            }${e.received ? pre(e.received, "received") : ""}</li>`;
          })
          .join("")}</ol>
        ${reproAt < 0 ? `<h4>Reproduce</h4>${pre(f.repro, "repro", true)}` : ""}
        <h4>Fix</h4>
        ${pre(f.fix, "fix", true)}
        <p class="why">${esc(RULES[f.rule].title)}: ${inline(RULES[f.rule].why)}</p>
      </div>
    </details>`;
}

function coverageHtml(r: ProbeResult): string {
  if (r.coverage.length === 0) return "";
  return `
    <h3>What was checked</h3>
    <div class="table-scroll"><table class="coverage">
      <tbody>${r.coverage
        .map(
          (c) =>
            `<tr><td class="mono">${esc(c.target)}</td><td>${c.checks.map(esc).join(" · ")}${c.skipped ? `<div class="skipped">Not probed: ${inline(c.skipped)}</div>` : ""}</td></tr>`,
        )
        .join("")}</tbody>
    </table></div>`;
}

function pre(text: string, kind: string, copy = false): string {
  return `<div class="pre ${kind}">${copy ? `<button type="button" class="copy" data-copy>Copy</button>` : ""}<pre>${esc(text)}</pre></div>`;
}

export function esc(s: unknown): string {
  return String(s).replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!,
  );
}

/** Escaped text with `code` spans. */
function inline(s: string): string {
  return esc(s).replace(/`([^`]+)`/g, "<code>$1</code>");
}

export function fontFaces(): string {
  const font = (file: string) =>
    readFileSync(fileURLToPath(new URL(`../../assets/fonts/${file}`, import.meta.url))).toString("base64");
  const face = (family: string, file: string, weight: number) =>
    `@font-face{font-family:"${family}";src:url(data:font/woff2;base64,${font(file)}) format("woff2");font-weight:${weight};font-display:swap}`;
  return [
    face("Bjork Grotesk Alpha", "BjorkGroteskAlpha-Regular-v13.woff2", 400),
    face("Bjork Grotesk Alpha", "BjorkGroteskAlpha-Medium-v13.woff2", 500),
    face("Bjork Grotesk Alpha", "BjorkGroteskAlpha-Semibold-v13.woff2", 600),
    face("Geist Mono", "geist-mono-400.woff2", 400),
  ].join("");
}

const SCRIPT = `
document.querySelectorAll("[data-copy]").forEach(function (b) {
  b.addEventListener("click", function () {
    var text = b.parentElement.querySelector("pre").textContent;
    navigator.clipboard.writeText(text).then(function () {
      b.textContent = "Copied";
      setTimeout(function () { b.textContent = "Copy"; }, 1200);
    });
  });
});
document.querySelectorAll("[data-toggle]").forEach(function (b) {
  b.addEventListener("click", function () {
    var items = b.closest(".block").querySelectorAll("details.finding");
    var openAll = Array.prototype.some.call(items, function (d) { return !d.open; });
    items.forEach(function (d) { d.open = openAll; });
    b.textContent = openAll ? "Collapse all" : "Expand all";
  });
});
if (location.hash) { var t = document.querySelector(location.hash); if (t && t.tagName === "DETAILS") t.open = true; }
`;

/** The report stylesheet; the Pages landing page reuses its tokens. */
export const CSS = `
:root{
  --bg:#111111;--panel:#0d0d0d;--raised:#151515;--hover:#181818;
  --text:#ededed;--text-2:rgba(237,237,237,.72);--text-3:rgba(237,237,237,.52);--text-4:rgba(237,237,237,.3);
  --line:#232323;--line-soft:#1b1b1b;--line-strong:#343434;
  --accent:#ec5c13;
  --critical:#f87171;--high:#fb923c;--medium:#e8c547;--low:#7dd3fc;--ok:#4ade80;
  --sans:"Bjork Grotesk Alpha",ui-sans-serif,system-ui,sans-serif;
  --mono:"Geist Mono",ui-monospace,SFMono-Regular,Menlo,monospace;
  color-scheme:dark;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 var(--sans);-webkit-font-smoothing:antialiased}
a{color:var(--text);text-decoration:underline;text-decoration-color:var(--line-strong);text-underline-offset:3px}
a:hover{text-decoration-color:var(--text-2)}
code,.mono{font-family:var(--mono);font-size:.88em}
code{background:var(--raised);border:1px solid var(--line-soft);border-radius:4px;padding:.05em .35em}
.wrap{max-width:980px;margin:0 auto;padding:28px 24px 64px}
.top{display:flex;justify-content:space-between;align-items:center;gap:16px;padding-bottom:22px;border-bottom:1px solid var(--line)}
.brand{font:500 14px/1 var(--mono);letter-spacing:.02em;display:flex;align-items:center;gap:10px}
.brand .dim{color:var(--text-4)}
.mark{width:9px;height:9px;border-radius:50%;background:var(--accent);box-shadow:0 0 0 3px rgba(236,92,19,.18)}
.back{font-size:13px;color:var(--text-2)}
.hero{padding:36px 0 30px}
h1{font-weight:600;font-size:clamp(28px,4.4vw,40px);line-height:1.08;letter-spacing:-.02em;margin:0 0 14px}
.lede{color:var(--text-2);max-width:70ch;margin:0 0 22px;font-size:16px}
.counts{display:flex;flex-wrap:wrap;gap:8px 22px}
.count{display:flex;align-items:center;gap:8px;color:var(--text-2);font-size:14px}
.count b{color:var(--text);font-weight:600;font-variant-numeric:tabular-nums}
.count.zero{color:var(--text-4)}.count.zero b{color:var(--text-4)}
.meta{color:var(--text-4);font-size:13px;margin:18px 0 0}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex:none}
.dot.critical{background:var(--critical)}.dot.high{background:var(--high)}.dot.medium{background:var(--medium)}.dot.low{background:var(--low)}
.dot.accepted{background:var(--text-4)}
.count.zero .dot{opacity:.35}
.block{border-top:1px solid var(--line);padding:30px 0 6px}
.block-head{display:flex;justify-content:space-between;align-items:baseline;gap:8px 24px;flex-wrap:wrap;margin-bottom:16px}
h2{font-weight:600;font-size:20px;letter-spacing:-.01em;margin:0}
h3{font-weight:500;font-size:14px;color:var(--text-2);margin:30px 0 10px;letter-spacing:.01em}
h4{font-weight:500;font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:var(--text-3);margin:22px 0 8px}
.stats{display:flex;flex-wrap:wrap;gap:4px 16px;margin:0;color:var(--text-3);font-size:13px}
.stats b{color:var(--text-2);font-weight:500;font-variant-numeric:tabular-nums}
.toolbar{display:flex;justify-content:flex-end;margin:-4px 0 8px}
button{font:500 12px/1 var(--sans);color:var(--text-2);background:transparent;border:1px solid var(--line-strong);border-radius:6px;padding:7px 10px;cursor:pointer}
button:hover{color:var(--text);border-color:var(--text-4)}
.clean{color:var(--ok);margin:4px 0 0}
.finding{border:1px solid var(--line);border-radius:10px;background:var(--panel);margin:0 0 8px;overflow:hidden}
.finding[open]{border-color:var(--line-strong)}
.finding summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:92px 1fr;gap:3px 14px;padding:14px 16px;align-items:baseline}
.finding summary::-webkit-details-marker{display:none}
.finding summary:hover{background:var(--hover)}
.sev{display:flex;align-items:center;gap:7px;font:500 12px/1.4 var(--mono);text-transform:uppercase;letter-spacing:.04em;grid-row:span 2}
.sev.critical{color:var(--critical)}.sev.high{color:var(--high)}.sev.medium{color:var(--medium)}.sev.low{color:var(--low)}.sev.accepted{color:var(--text-3)}
.title{font-weight:500}
.target{color:var(--text-3);font-size:12.5px;overflow-wrap:anywhere}
.is-accepted .title{color:var(--text-2)}
.body{padding:2px 16px 18px 122px;border-top:1px solid var(--line-soft)}
.body>p{color:var(--text-2);max-width:76ch}
.where{font-size:13px}
.accepted-note{color:var(--text-2);border-left:2px solid var(--text-4);padding-left:10px}
.why{font-size:13px;color:var(--text-3);margin-top:18px}
.evidence{list-style:none;padding:0;margin:0;counter-reset:ev}
.evidence li{margin:0 0 12px;counter-increment:ev}
.evidence .label{font-size:13.5px;color:var(--text);margin-bottom:6px}
.evidence .tag{font:12px var(--mono);color:var(--text-3);margin-left:6px}
.evidence .label::before{content:counter(ev);font:12px var(--mono);color:var(--text-4);margin-right:9px}
.pre{position:relative;margin:0 0 6px}
.pre pre{margin:0;background:#0a0a0a;border:1px solid var(--line-soft);border-radius:7px;padding:11px 13px;font:12.5px/1.6 var(--mono);color:var(--text-2);overflow-x:auto;white-space:pre}
.pre.sent pre{color:var(--text)}
.pre.received pre{white-space:pre-wrap;overflow-wrap:anywhere}
.pre.fix pre{border-left:2px solid var(--accent);color:var(--text)}
.pre .copy{position:absolute;top:7px;right:7px;padding:5px 8px;background:var(--raised)}
table{width:100%;border-collapse:collapse;font-size:13.5px}
.table-scroll{overflow-x:auto}
th{text-align:left;font-weight:500;color:var(--text-3);font-size:12px;letter-spacing:.04em;text-transform:uppercase;padding:0 12px 8px 0;border-bottom:1px solid var(--line)}
td{padding:9px 12px 9px 0;border-bottom:1px solid var(--line-soft);vertical-align:top;color:var(--text-2)}
td.mono{color:var(--text);white-space:nowrap}
td.small{font-size:12px;color:var(--text-3)}
.score .ok{color:var(--ok);text-decoration-color:rgba(74,222,128,.35)}
.score .miss{color:var(--critical)}
.score .untested{color:var(--text-3);white-space:nowrap}
.score .why-not{color:var(--text-4);font-size:12px;margin-top:2px;min-width:24ch;max-width:34ch}
.coverage td:first-child{width:30%;white-space:normal;overflow-wrap:anywhere}
.skipped{color:var(--medium);font-size:12.5px;margin-top:3px}
.notes{color:var(--text-2);font-size:13.5px;padding-left:18px;margin:0}
.notes li{margin:0 0 6px}
.foot{margin-top:44px;padding-top:18px;border-top:1px solid var(--line);display:flex;justify-content:space-between;gap:8px 20px;flex-wrap:wrap;color:var(--text-4);font-size:12.5px}
.foot a{color:var(--text-3)}
@media (max-width:640px){
  .wrap{padding:20px 16px 48px}
  .hero{padding:26px 0 22px}
  .finding summary{grid-template-columns:1fr;padding:13px 14px}
  .sev{grid-row:auto}
  .body{padding:2px 14px 16px}
  .coverage td:first-child{width:38%}
  .score .rule{display:none}
}
`;
