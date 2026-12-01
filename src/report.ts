/**
 * The scan result as one self-contained HTML page (aws-arch-agent style) or as JSON.
 * Both come from the same `ReportData`, so the page and `--json` never disagree.
 */
import type { Inventory } from "./discovery.js";
import { resultLine, type LLMResult } from "./llm.js";
import { collectFindings, findingId, savingsOf, type Review, type ServiceNote, type Verdict } from "./review.js";
import type { ServiceAnalysisResult } from "./types/dynamic-analysis.js";

export const TITLE = "aws-finops-agent";
const TOP_ITEMS = 5;
const MAX_BARS = 12;

export type FindingKind = "waste" | "right-size";
export type Priority = "high" | "medium" | "low";

/** Priority from monthly savings, so waste and recommendations rank on one scale. */
export function priorityOf(monthlySavings: number): Priority {
  if (monthlySavings >= 100) return "high";
  if (monthlySavings >= 20) return "medium";
  return "low";
}

export interface ReportFinding {
  id: string;
  kind: FindingKind;
  /** A reservation or Savings Plan purchase: shown with right-size, totalled apart. */
  commitment: boolean;
  priority: Priority;
  serviceName: string;
  resourceId: string;
  resourceType: string;
  name?: string;
  /** `{}` when the resource has no tags; absent when they are unknown. */
  tags?: Record<string, string>;
  region?: string;
  priceSource?: "price-list" | "legacy-table";
  monthlySavings: number;
  currentConfiguration?: string;
  recommendedConfiguration?: string;
  wasteType?: string;
  severity?: string;
  confidence?: string;
  reasoning: string;
  verdict?: Verdict;
}

export interface ServiceRow {
  serviceName: string;
  spend: number;
  hasAnalyzer: boolean;
  /** `ran`, `failed`, `not run`, or `no analyzer`. */
  analyzer: "ran" | "failed" | "not run" | "no analyzer";
  error?: string;
}

export interface ReportData {
  title: string;
  accountId: string;
  profile?: string;
  regions: string[];
  generated: string;
  window: { start: string; end: string; days: number };
  currency: string;
  spend: number;
  savings: { total: number; waste: number; rightSizing: number; commitment: number; floor: number };
  llm: { status: LLMResult["status"]; provider?: string; model?: string; reason?: string; line: string };
  warnings: string[];
  services: ServiceRow[];
  byRegion: Inventory["byRegion"];
  findings: ReportFinding[];
  notes: ServiceNote[];
}

export interface ReportInput {
  accountId: string;
  profile?: string;
  regions: readonly string[];
  generated?: Date;
  inventory: Inventory;
  results: readonly ServiceAnalysisResult[];
  review: Review;
  warnings?: readonly string[];
  /** `--min-savings`: findings below this monthly amount leave the page and the totals. */
  minSavings?: number;
}

/** Assemble the result once. Model verdicts are attached as labels; they change nothing else. */
export function buildReport(input: ReportInput): ReportData {
  const floor = Number.isFinite(input.minSavings) ? Math.max(input.minSavings!, 0) : 0;
  const findings: ReportFinding[] = collectFindings(input.results)
    .filter((f) => savingsOf(f) >= floor)
    .map((f) => {
      const id = findingId(f.serviceName, f);
      const base = {
        id,
        priority: priorityOf(savingsOf(f)),
        serviceName: f.serviceName,
        resourceId: f.resourceId,
        resourceType: f.resourceType,
        name: f.name,
        tags: f.tags,
        region: f.region,
        priceSource: f.priceSource,
        monthlySavings: savingsOf(f),
        verdict: input.review.verdicts.get(id),
      };
      return f.kind === "recommendation"
        ? { ...base, kind: "right-size" as const, commitment: f.commitment === true, currentConfiguration: f.currentConfiguration,
            recommendedConfiguration: f.recommendedConfiguration, confidence: f.confidence, reasoning: f.reasoning }
        : { ...base, kind: "waste" as const, commitment: false, wasteType: f.wasteType, severity: f.severity,
            reasoning: [f.description, f.recommendation].filter(Boolean).join(" ") };
    });

  const sum = (items: ReportFinding[]) => items.reduce((total, f) => total + f.monthlySavings, 0);
  const waste = sum(findings.filter((f) => f.kind === "waste"));
  const rightSizing = sum(findings.filter((f) => f.kind === "right-size" && !f.commitment));
  const commitment = sum(findings.filter((f) => f.commitment));

  const byService = new Map(input.results.map((r) => [r.serviceName, r]));
  const services: ServiceRow[] = input.inventory.services.map((s) => {
    const result = byService.get(s.serviceName);
    const analyzer = !s.hasAnalyzer ? "no analyzer" : !result ? "not run" : result.analyzed ? "ran" : "failed";
    return { serviceName: s.serviceName, spend: s.spend, hasAnalyzer: s.hasAnalyzer, analyzer, ...(result?.error ? { error: result.error } : {}) };
  });

  const llm = input.review.llm;
  return {
    title: TITLE,
    accountId: input.accountId,
    profile: input.profile,
    regions: [...input.regions],
    generated: (input.generated ?? new Date()).toISOString(),
    window: { start: input.inventory.start, end: input.inventory.end, days: input.inventory.days },
    currency: input.inventory.currency,
    spend: input.inventory.totalSpend,
    savings: { total: waste + rightSizing, waste, rightSizing, commitment, floor },
    llm: { status: llm.status, provider: llm.provider, model: llm.model, reason: llm.reason, line: resultLine(llm) },
    warnings: [...(input.warnings ?? [])],
    services,
    byRegion: input.inventory.byRegion,
    findings,
    notes: input.review.notes,
  };
}

/** `--json`: the same result as the page, with the LLM labels. */
export function renderJson(data: ReportData): string {
  return `${JSON.stringify(data, null, 2)}\n`;
}

// ---------------------------------------------------------------- HTML

const ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
/** Escape for text and quoted attributes. Every account-derived string goes through here. */
export function esc(value: string | number | undefined): string {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ESCAPES[ch]!);
}

export function money(amount: number, currency: string): string {
  const symbol = currency === "USD" ? "$" : `${currency} `;
  return `${symbol}${amount.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

const PRICE_SOURCE: Record<string, string> = {
  "price-list": "AWS Price List API (live)",
  "legacy-table": "Published list figure (embedded table)",
};

const VERDICT_LABEL: Record<string, string> = { confirm: "confirm", false_positive: "false positive", unsure: "unsure" };

function tagChips(tags: Record<string, string> | undefined): string {
  if (tags === undefined) return `<div class="chips"><span class="chip muted">Tags unknown</span></div>`;
  const entries = Object.entries(tags);
  if (entries.length === 0) return `<div class="chips"><span class="chip muted">No tags</span></div>`;
  return `<div class="chips">${entries
    .map(([k, v]) => `<span class="chip tag"><b>${esc(k)}</b>${v === "" ? "" : `=${esc(v)}`}</span>`)
    .join("")}</div>`;
}

function card(f: ReportFinding, currency: string): string {
  const facts: string[] = [
    `<span>Service: <b>${esc(f.serviceName)}</b></span>`,
    `<span>Region: <b>${esc(f.region ?? "global")}</b></span>`,
  ];
  if (f.kind === "right-size") {
    facts.push(`<span>Current: <b>${esc(f.currentConfiguration)}</b></span>`, `<span>Recommended: <b>${esc(f.recommendedConfiguration)}</b></span>`);
  } else {
    facts.push(`<span>Waste: <b>${esc(f.wasteType)}</b></span>`);
  }
  facts.push(`<span>Savings: <b class="save">${esc(money(f.monthlySavings, currency))}/mo</b></span>`);
  if (f.confidence) facts.push(`<span>Confidence: <b>${esc(f.confidence)}</b></span>`);
  if (f.severity) facts.push(`<span>Severity: <b>${esc(f.severity)}</b></span>`);
  if (f.priceSource) facts.push(`<span>Price source: <b>${esc(PRICE_SOURCE[f.priceSource] ?? f.priceSource)}</b></span>`);
  const verdict = f.verdict
    ? `<p class="verdict ${esc(f.verdict.verdict)}">LLM verdict: <b>${esc(VERDICT_LABEL[f.verdict.verdict])}</b> — ${esc(f.verdict.why)}</p>`
    : "";
  return `<article class="finding" data-kind="${f.kind}" data-priority="${f.priority}" id="${esc(f.id)}">
  <header>
    <span class="badge ${f.priority}">${f.priority}</span>
    <span class="kind">${f.commitment ? "commitment" : f.kind}</span>
    <h3>${esc(f.resourceType)}</h3>
  </header>
  <div class="identity">
    <span>Resource id: <code>${esc(f.resourceId)}</code></span>${f.name ? `\n    <span>Name: <b>${esc(f.name)}</b></span>` : ""}
  </div>
  ${tagChips(f.tags)}
  <div class="facts">${facts.join("")}</div>
  <h4>Reasoning</h4>
  <p>${esc(f.reasoning)}</p>
  ${verdict}
</article>`;
}

function bars(all: { label: string; value: number }[], currency: string): string {
  const rows = all.slice(0, MAX_BARS);
  const scale = Math.max(...rows.map((r) => r.value), 0);
  if (rows.length === 0 || scale <= 0) return `<p class="empty">No spend in the window.</p>`;
  const more = all.length - rows.length;
  return rows
    .map((r) => {
      const width = Math.max((r.value / scale) * 100, 0.5).toFixed(1);
      return `<div class="bar-row"><span class="bar-name" title="${esc(r.label)}">${esc(r.label)}</span><span class="track" aria-hidden="true"><span class="bar" style="width: ${width}%"></span></span><span class="bar-n">${esc(money(r.value, currency))}</span></div>`;
    })
    .concat(more > 0 ? [`<p class="muted small">+${more} more in the Spend view</p>`] : [])
    .join("\n");
}

function topList(items: ReportFinding[], currency: string): string {
  if (items.length === 0) return `<p class="empty">None.</p>`;
  return `<ol class="fixes">${items
    .map((f) => `<li class="fix"><a href="#${esc(f.id)}">${esc(f.name ?? f.resourceId)}</a> <span class="muted">${esc(f.serviceName)}${f.region ? ` · ${esc(f.region)}` : ""}</span> <span class="save">${esc(money(f.monthlySavings, currency))}/mo</span>${f.commitment ? ' <span class="chip">commitment</span>' : ""}<div class="muted small">${esc(f.kind === "right-size" ? `${f.currentConfiguration ?? ""} → ${f.recommendedConfiguration ?? ""}` : f.wasteType)}</div></li>`)
    .join("")}</ol>`;
}

function warningsBlock(warnings: string[]): string {
  if (warnings.length === 0) return "";
  return `<section class="warnings-list"><h2>Warnings</h2><ul>${warnings.map((w) => `<li>${esc(w)}</li>`).join("")}</ul></section>`;
}

/** One self-contained page: inline CSS and script, no external assets, readable with script off. */
export function renderHtml(data: ReportData): string {
  const c = data.currency;
  const count = (pred: (f: ReportFinding) => boolean) => data.findings.filter(pred).length;
  const regionRows = data.byRegion.map((r) => ({ label: `${r.serviceName} · ${r.region}`, value: r.spend }));
  const serviceRows = data.services.map((s) => ({ label: s.serviceName, value: s.spend }));
  const recs = data.findings.filter((f) => f.kind === "right-size" && f.monthlySavings > 0).slice(0, TOP_ITEMS);
  const waste = data.findings.filter((f) => f.kind === "waste" && f.monthlySavings > 0).slice(0, TOP_ITEMS);
  const floor = data.savings.floor > 0 ? ` Findings under ${money(data.savings.floor, c)}/mo are left out.` : "";

  const filter = (attr: string, value: string, label: string, n: number, pressed = false) =>
    `<button type="button" data-${attr}="${value}" aria-pressed="${pressed}" aria-controls="findings">${label} (${n})</button>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>${TITLE}</title>
<style>
  :root { color-scheme: dark;
    --bg: #0d1117; --fg: #e6edf3; --muted: #9198a1; --line: #30363d; --panel: #161b22;
    --high: #f47067; --medium: #e0a040; --low: #6cb6ff; --warn: #b083f0; --link: #58a6ff; --met: #3fb950; }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--fg);
         font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }
  main { max-width: 1100px; margin: 0 auto; padding: 32px 20px 64px; }
  h1 { font-size: 24px; margin: 0 0 4px; }
  h2 { font-size: 16px; margin: 24px 0 8px; }
  a { color: var(--link); text-decoration: none; } a:hover, a:focus-visible { text-decoration: underline; }
  .meta { color: var(--muted); margin: 0 0 24px; display: flex; flex-wrap: wrap; gap: 4px 20px; }
  .meta b { color: var(--fg); font-weight: 600; }
  .muted { color: var(--muted); } .small { font-size: 13px; }
  .counts { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .count { border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px; background: var(--panel); }
  .count .n { font-size: 26px; font-weight: 600; }
  .count .label { color: var(--muted); font-size: 13px; }
  .count.savings .n { color: var(--met); } .count.warnings .n { color: var(--warn); }
  .warnings-list { border: 1px solid var(--line); border-left: 4px solid var(--warn); border-radius: 8px;
                   padding: 12px 16px; margin-bottom: 24px; background: var(--panel); }
  .warnings-list h2 { font-size: 15px; margin: 0 0 8px; } .warnings-list ul { margin: 0; padding-left: 20px; }
  .views, .tabs { display: flex; flex-wrap: wrap; gap: 4px; border-bottom: 1px solid var(--line); }
  .views { margin: 8px 0 20px; } .tabs { margin-bottom: 16px; }
  .views button, .tabs button { background: none; border: 0; border-bottom: 2px solid transparent; color: var(--muted);
                                padding: 8px 14px; font: inherit; cursor: pointer; }
  .views button { font-size: 16px; }
  .views button[aria-pressed="true"] { color: var(--fg); border-bottom-color: var(--link); font-weight: 600; }
  .tabs button[aria-pressed="true"] { color: var(--fg); border-bottom-color: var(--fg); font-weight: 600; }
  .tabs .sep { width: 1px; background: var(--line); margin: 6px 6px; }
  .finding { border: 1px solid var(--line); border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }
  .finding header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 10px; }
  .finding h3 { font-size: 15px; margin: 0; }
  .finding h4 { font-size: 13px; margin: 12px 0 4px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .finding p { margin: 0; white-space: pre-wrap; }
  .badge { font-size: 12px; font-weight: 600; padding: 1px 8px; border-radius: 999px; border: 1px solid currentColor; text-transform: capitalize; }
  .badge.high { color: var(--high); } .badge.medium { color: var(--medium); } .badge.low { color: var(--low); }
  .kind { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .identity { margin: 8px 0 0; display: flex; flex-wrap: wrap; gap: 4px 16px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }
  .facts { color: var(--muted); font-size: 13px; margin: 8px 0 0; display: flex; flex-wrap: wrap; gap: 4px 16px; }
  .facts b { color: var(--fg); font-weight: 600; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; font-size: 12px; }
  .chip { border: 1px solid var(--line); border-radius: 999px; padding: 1px 8px; color: var(--muted); }
  .chip.tag b { color: var(--fg); font-weight: 600; }
  .verdict { margin-top: 10px !important; font-size: 13px; color: var(--muted); }
  .verdict.confirm b { color: var(--met); } .verdict.false_positive b { color: var(--high); } .verdict.unsure b { color: var(--medium); }
  .save { color: var(--met); }
  .empty { color: var(--muted); padding: 12px 0; }
  .charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .chart { border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px; }
  .chart h3 { font-size: 13px; margin: 0 0 8px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .bar-row { display: grid; grid-template-columns: minmax(90px, 220px) 1fr auto; align-items: center; gap: 4px 12px; margin: 6px 0; font-size: 14px; }
  .bar-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .track { height: 14px; border-radius: 4px; background: var(--bg); overflow: hidden; display: block; }
  .bar { display: block; height: 100%; min-width: 3px; background: var(--link); }
  .bar-n { color: var(--muted); font-variant-numeric: tabular-nums; white-space: nowrap; }
  .fixes { margin: 0; padding-left: 20px; display: grid; gap: 6px; }
  table { border-collapse: collapse; width: 100%; font-size: 14px; }
  th, td { border-bottom: 1px solid var(--line); padding: 6px 8px; text-align: left; }
  td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
  .notes { border: 1px dashed var(--line); border-radius: 8px; padding: 12px 16px; margin-top: 24px; }
  .notes h2 { margin-top: 0; } .notes ul { margin: 8px 0 0; padding-left: 20px; }
  @media (max-width: 560px) { .bar-row { grid-template-columns: 1fr auto; } .bar-row .track { grid-column: 1 / -1; grid-row: 2; } }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
  [hidden] { display: none !important; }
</style>
</head>
<body>
<main>
  <h1>${TITLE}</h1>
  <p class="meta">
    <span>Account: <b>${esc(data.accountId)}</b></span>
    <span>Profile: <b>${esc(data.profile ?? "default chain")}</b></span>
    <span>Regions: <b>${esc(data.regions.join(", "))}</b></span>
    <span>Window: <b>${esc(data.window.start)} to ${esc(data.window.end)} (${data.window.days} days)</b></span>
    <span>Generated: <b>${esc(data.generated)}</b></span>
    <span>${esc(data.llm.line)}</span>
  </p>

  <nav class="views" aria-label="Report view">
    <button type="button" data-view="summary" aria-pressed="true" aria-controls="view-summary">Summary</button>
    <button type="button" data-view="findings" aria-pressed="false" aria-controls="view-findings">Findings (${data.findings.length})</button>
    <button type="button" data-view="spend" aria-pressed="false" aria-controls="view-spend">Spend (${data.services.length} services)</button>
  </nav>

  <div id="view-summary">
    <h2 class="sr-only">Summary</h2>
    <section class="counts" aria-label="Totals">
      <div class="count"><div class="n">${esc(money(data.spend, c))}</div><div class="label">Spend in the last ${data.window.days} days</div></div>
      <div class="count savings"><div class="n">${esc(money(data.savings.total, c))}/mo</div><div class="label">Estimated monthly savings${data.savings.commitment > 0 ? `, plus ${esc(money(data.savings.commitment, c))}/mo from commitments` : ""}</div></div>
      <div class="count"><div class="n">${data.findings.length}</div><div class="label">Findings</div></div>
      <div class="count warnings"><div class="n">${data.warnings.length}</div><div class="label">Warnings</div></div>
    </section>
    ${floor ? `<p class="muted small">${esc(floor.trim())}</p>` : ""}
    <div class="charts">
      <figure class="chart"><h3>Spend by service</h3>${bars(serviceRows, c)}</figure>
      <figure class="chart"><h3>Spend by service and region</h3>${bars(regionRows, c)}</figure>
    </div>
    <div class="charts">
      <section class="chart"><h3>Top recommendations</h3>${topList(recs, c)}</section>
      <section class="chart"><h3>Top waste</h3>${topList(waste, c)}</section>
    </div>
  </div>

  <div id="view-findings">
    <h2>Findings</h2>
    <nav class="tabs" aria-label="Filter findings">
      ${filter("kind", "all", "All", data.findings.length, true)}
      ${filter("kind", "waste", "Waste", count((f) => f.kind === "waste"))}
      ${filter("kind", "right-size", "Right-size", count((f) => f.kind === "right-size"))}
      <span class="sep" aria-hidden="true"></span>
      ${filter("priority", "all", "Any priority", data.findings.length, true)}
      ${(["high", "medium", "low"] as const).map((p) => filter("priority", p, p[0]!.toUpperCase() + p.slice(1), count((f) => f.priority === p))).join("\n      ")}
    </nav>
    <p class="muted small">Priority by monthly savings: high from ${esc(money(100, c))}, medium from ${esc(money(20, c))}, low below.${esc(floor)}</p>
    <section id="findings" aria-live="polite">
      ${data.findings.map((f) => card(f, c)).join("\n")}
      <p class="empty"${data.findings.length > 0 ? " hidden" : ""}>No findings.</p>
    </section>
    ${data.notes.length > 0 ? `<section class="notes">
      <h2>Unverified notes</h2>
      <p class="muted small">Billed services with no analyzer that the model suggests a later look at. Not verified; spend is from Cost Explorer.</p>
      <ul>${data.notes.map((n) => `<li><b>${esc(n.serviceName)}</b> <span class="muted">(${esc(money(n.spend, c))} in the window)</span>: ${esc(n.why)}</li>`).join("")}</ul>
    </section>` : ""}
  </div>

  <div id="view-spend">
    <h2>Spend</h2>
    ${warningsBlock(data.warnings)}
    <table>
      <thead><tr><th>Service</th><th class="num">Blended cost (${data.window.days} days)</th><th>Analyzer</th></tr></thead>
      <tbody>
        ${data.services.map((s) => `<tr><td>${esc(s.serviceName)}</td><td class="num">${esc(money(s.spend, c))}</td><td>${esc(s.analyzer)}${s.error ? ` <span class="muted small">(${esc(s.error)})</span>` : ""}</td></tr>`).join("\n        ")}
      </tbody>
    </table>
  </div>
</main>
<script>
(function () {
  // Every view is in the markup unhidden, so the page still shows all of it without script.
  var views = document.querySelectorAll(".views button");
  function showView(name) {
    views.forEach(function (b) {
      var view = b.getAttribute("data-view");
      b.setAttribute("aria-pressed", view === name ? "true" : "false");
      document.getElementById("view-" + view).hidden = view !== name;
    });
  }
  views.forEach(function (b) { b.addEventListener("click", function () { showView(b.getAttribute("data-view")); }); });
  showView("summary");

  var want = { kind: "all", priority: "all" };
  var items = document.querySelectorAll("#findings .finding");
  var empty = document.querySelector("#findings .empty");
  function apply() {
    var shown = 0;
    items.forEach(function (item) {
      var show = (want.kind === "all" || item.getAttribute("data-kind") === want.kind)
        && (want.priority === "all" || item.getAttribute("data-priority") === want.priority);
      item.hidden = !show;
      if (show) { shown += 1; }
    });
    empty.hidden = shown > 0;
  }
  function choose(attr, value) {
    want[attr] = value;
    document.querySelectorAll(".tabs button[data-" + attr + "]").forEach(function (o) {
      o.setAttribute("aria-pressed", o.getAttribute("data-" + attr) === value ? "true" : "false");
    });
  }
  ["kind", "priority"].forEach(function (attr) {
    document.querySelectorAll(".tabs button[data-" + attr + "]").forEach(function (b) {
      b.addEventListener("click", function () { choose(attr, b.getAttribute("data-" + attr)); apply(); });
    });
  });
  // A top-list link clears the filters first, so its card is never hidden when the page jumps to it.
  document.querySelectorAll(".fixes a").forEach(function (a) {
    a.addEventListener("click", function () { choose("kind", "all"); choose("priority", "all"); apply(); showView("findings"); });
  });
})();
</script>
</body>
</html>
`;
}
