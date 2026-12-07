#!/usr/bin/env python3
"""Rapport HTML Semgrep (format GitLab SAST) au meme style que le rapport KICS.

Usage:
    generate_semgrep_report.py [report.json] [-o report.html]

Stdlib uniquement, HTML autonome (CSS/JS inline, aucun CDN).
"""
import argparse
import html
import json
import os
import sys
from datetime import datetime, timezone

DEFAULT_REPORT = "gl-sast-code-report.json"
DEFAULT_OUT = "gl-sast-code-report.html"

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

CSS = """
:root {
  --critical: #c62828; --high: #e65100; --medium: #f9a825; --low: #2e7d32;
  --info: #1565c0; --unknown: #616161; --files: #37474f;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #f5f5f5; color: #212121; }

header { background: #1a237e; color: white; padding: 1.5rem 2rem; }
header h1 { font-size: 1.4rem; font-weight: 600; }
header p { opacity: .7; font-size: .85rem; margin-top: .3rem; }

.summary { display: flex; gap: 1rem; padding: 1.25rem 2rem; background: white; border-bottom: 1px solid #e0e0e0; flex-wrap: wrap; }
.card { flex: 1; min-width: 110px; border-radius: 8px; padding: .9rem 1.25rem; color: white; text-align: center; }
.card .count { font-size: 2.2rem; font-weight: 700; line-height: 1; }
.card .label { font-size: .75rem; text-transform: uppercase; letter-spacing: .06em; margin-top: .3rem; opacity: .9; }
.card-critical { background: var(--critical); }
.card-high     { background: var(--high); }
.card-medium   { background: var(--medium); color: #212121; }
.card-low      { background: var(--low); }
.card-info     { background: var(--info); }
.card-files    { background: var(--files); }

.filters { padding: .75rem 2rem; background: white; display: flex; gap: .5rem; border-bottom: 1px solid #e0e0e0; align-items: center; flex-wrap: wrap; }
.filters span { font-size: .85rem; color: #757575; margin-right: .25rem; }
.filters button {
  padding: .35rem .9rem; border: 2px solid #e0e0e0; border-radius: 20px;
  cursor: pointer; font-size: .82rem; font-weight: 600; background: white; color: #424242; transition: all .15s;
}
.filters button:hover { border-color: #9fa8da; }
.filters button.active { border-color: #1a237e; background: #e8eaf6; color: #1a237e; }
.filters select {
  padding: .35rem .75rem; border: 2px solid #e0e0e0; border-radius: 20px;
  font-size: .82rem; font-weight: 600; background: white; color: #424242; cursor: pointer; max-width: 320px;
}

.content { padding: 1.5rem 2rem; }

.target-group { background: white; border-radius: 8px; margin-bottom: 1.25rem; box-shadow: 0 1px 3px rgba(0,0,0,.1); overflow: hidden; }
.target-header {
  background: #37474f; color: white; padding: .85rem 1.25rem;
  display: flex; align-items: center; gap: .75rem; cursor: pointer; user-select: none;
}
.target-header:hover { background: #455a64; }
.target-toggle { font-size: .8rem; transition: transform .2s; display: inline-block; }
.target-group.collapsed .target-toggle { transform: rotate(-90deg); }
.target-group.collapsed table { display: none; }
.target-name { font-family: 'SFMono-Regular', Consolas, monospace; font-size: .9rem; font-weight: 600; flex: 1; word-break: break-all; }
.target-type { font-size: .7rem; text-transform: uppercase; letter-spacing: .05em; padding: .2rem .55rem; border-radius: 4px; background: rgba(255,255,255,.15); }
.target-counts { display: flex; gap: .35rem; }
.target-counts .badge { font-size: .68rem; padding: .15rem .45rem; }

table { width: 100%; border-collapse: collapse; }
th { padding: .65rem 1rem; text-align: left; font-size: .72rem; text-transform: uppercase; letter-spacing: .06em;
     white-space: nowrap; background: #eceff1; color: #455a64; border-bottom: 1px solid #cfd8dc; }
td { padding: .7rem 1rem; font-size: .88rem; border-bottom: 1px solid #f5f5f5; vertical-align: top; }
tbody tr:last-child td { border-bottom: none; }
tbody tr:hover { background: #fafafa; }
tr.row-hidden { display: none; }

.badge { display: inline-block; padding: .2rem .55rem; border-radius: 4px; font-size: .72rem; font-weight: 700; color: white; white-space: nowrap; }
.badge-CRITICAL { background: var(--critical); }
.badge-HIGH     { background: var(--high); }
.badge-MEDIUM   { background: var(--medium); color: #212121; }
.badge-LOW      { background: var(--low); }
.badge-INFO     { background: var(--info); }
.badge-UNKNOWN  { background: var(--unknown); }

.rule-name { font-weight: 600; font-size: .86rem; max-width: 300px; }
.rule-id   { display: block; font-family: 'SFMono-Regular', Consolas, monospace; font-size: .72rem; font-weight: 400; color: #757575; word-break: break-all; margin-top: .2rem; }
.line      { font-family: 'SFMono-Regular', Consolas, monospace; font-size: .82rem; white-space: nowrap; color: #455a64; }
.desc      { max-width: 420px; font-size: .84rem; color: #424242; }
.links a   { display: block; font-size: .78rem; color: #1565c0; white-space: nowrap; }

.empty { text-align: center; padding: 3rem; color: #9e9e9e; font-size: .95rem; background: white; border-radius: 8px; }
.empty.warn { color: #92400e; background: #fffbeb; font-weight: 600; }
.target-group.all-hidden { display: none; }

.foot { padding: 1rem 2rem 2rem; font-size: .8rem; color: #616161; }
.foot code { background: #e0e0e0; padding: .1rem .35rem; border-radius: 3px; font-size: .78rem; }
"""

JS = """
const groups = Array.from(document.querySelectorAll('.target-group'));
const rows = Array.from(document.querySelectorAll('tr[data-severity]'));
const targetSelect = document.getElementById('target-filter');

groups.forEach(g => {
  const opt = document.createElement('option');
  opt.value = g.dataset.target;
  opt.textContent = g.dataset.target;
  targetSelect.appendChild(opt);
});

let currentSeverity = 'ALL';
let currentTarget = 'ALL';

function applyFilters() {
  rows.forEach(r => {
    const sevMatch = currentSeverity === 'ALL' || r.dataset.severity === currentSeverity;
    const tgtMatch = currentTarget === 'ALL' || r.dataset.target === currentTarget;
    r.classList.toggle('row-hidden', !(sevMatch && tgtMatch));
  });
  groups.forEach(g => {
    const visible = g.querySelectorAll('tr[data-severity]:not(.row-hidden)').length;
    g.classList.toggle('all-hidden', visible === 0);
  });
}

function setFilter(severity) {
  currentSeverity = severity;
  document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
  document.getElementById('btn-' + severity).classList.add('active');
  applyFilters();
}

function setTargetFilter(target) {
  currentTarget = target;
  applyFilters();
}
"""

FOOTER = """
<div class="foot">
  <b>Ignore a false positive</b> (on the reported line or the line above, with the language's comment syntax):
  <code>// nosemgrep: &lt;rule-id&gt;</code> &middot;
  <code># nosemgrep: &lt;rule-id&gt;</code>
  &mdash; add a short reason next to it so the exception can be reviewed later.
  To exclude whole files or folders, list them in a <code>.semgrepignore</code> file at the root of the repository.
</div>
"""


def esc(value):
    return html.escape(str(value), quote=True) if value is not None else ""


def load_report(path):
    """Dict du rapport, ou None si absent / vide / illisible."""
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        print(f"erreur de lecture JSON: {e}", file=sys.stderr)
        return None
    return data if isinstance(data, dict) else None


def safe_url(url):
    """Uniquement http(s) : pas de lien javascript: dans le HTML."""
    if isinstance(url, str) and url.startswith(("https://", "http://")):
        return url
    return None


def doc_url(vuln):
    for item in (vuln.get("identifiers") or []) + (vuln.get("links") or []):
        url = safe_url(item.get("url"))
        if url:
            return url
    return None


def norm_severity(value):
    sev = str(value or "UNKNOWN").upper()
    return sev if sev in SEV_RANK else "UNKNOWN"


def rule_id(vuln):
    """Identifiant de la regle Semgrep (ex: python.lang.security.eval-use.eval-use)."""
    for item in vuln.get("identifiers") or []:
        if item.get("type") == "semgrep_type" and item.get("value"):
            return item["value"]
    return None


def collect(report):
    """Liste plate de findings normalises."""
    findings = []
    for v in report.get("vulnerabilities") or []:
        loc = v.get("location") or {}
        rid = rule_id(v)
        findings.append({
            "file": loc.get("file") or "N/A",
            "line": loc.get("start_line"),
            "rule_id": rid,
            # Semgrep ne renseigne pas "name" : le dernier segment du rule id sert de titre
            "name": v.get("name") or (rid.rsplit(".", 1)[-1] if rid else None) or "Unnamed finding",
            "severity": norm_severity(v.get("severity")),
            "description": v.get("description") or v.get("message") or "",
            "doc": doc_url(v),
        })
    return findings


def group_by_file(findings):
    groups = {}
    for f in findings:
        groups.setdefault(f["file"], []).append(f)
    for items in groups.values():
        items.sort(key=lambda f: (SEV_RANK[f["severity"]], f["line"] or 0))
    # fichiers les plus graves d'abord
    return sorted(groups.items(),
                  key=lambda kv: (SEV_RANK[kv[1][0]["severity"]], -len(kv[1]), kv[0]))


def render_row(f, target):
    line = f"L{f['line']}" if f["line"] else "-"
    doc = (f'<a href="{esc(f["doc"])}" target="_blank" rel="noopener">Docs &amp; fix</a>'
           if f["doc"] else "")
    rid = f'<span class="rule-id">{esc(f["rule_id"])}</span>' if f["rule_id"] else ""
    return (
        f'<tr data-severity="{f["severity"]}" data-target="{esc(target)}">'
        f'<td class="line">{esc(line)}</td>'
        f'<td class="rule-name">{esc(f["name"])}{rid}</td>'
        f'<td><span class="badge badge-{f["severity"]}">{f["severity"]}</span></td>'
        f'<td class="desc">{esc(f["description"])}</td>'
        f'<td class="links">{doc}</td>'
        f'</tr>'
    )


def render_group(target, items):
    counts = {}
    for f in items:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    letters = {"CRITICAL": "C", "HIGH": "H", "MEDIUM": "M", "LOW": "L", "INFO": "I", "UNKNOWN": "?"}
    badges = "".join(f'<span class="badge badge-{s}">{counts[s]} {letters[s]}</span>'
                     for s in SEVERITIES if s in counts)
    rows = "".join(render_row(f, target) for f in items)
    return f"""
<div class="target-group" data-target="{esc(target)}">
  <div class="target-header" onclick="this.parentElement.classList.toggle('collapsed')">
    <span class="target-toggle">&#9660;</span>
    <span class="target-name">{esc(target)}</span>
    <span class="target-type">Code</span>
    <span class="target-counts">{badges}</span>
  </div>
  <table>
    <thead><tr><th>Line</th><th>Rule</th><th>Severity</th><th>Description</th><th>References</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>"""


def render_html(report):
    if report is None:
        counts = {s: 0 for s in SEVERITIES}
        n_files = 0
        content = ('<div class="empty warn">Semgrep report not found or unreadable. '
                   "The scan probably failed before producing results, check the job log. "
                   "This is NOT a clean result.</div>")
        scanner = "Semgrep"
    else:
        findings = collect(report)
        counts = {s: 0 for s in SEVERITIES}
        for f in findings:
            counts[f["severity"]] += 1
        groups = group_by_file(findings)
        n_files = len(groups)
        content = ("".join(render_group(t, items) for t, items in groups)
                   or '<div class="empty">No issues found</div>')
        sc = (report.get("scan") or {}).get("scanner") or {}
        scanner = f"{sc.get('name', 'Semgrep')} {sc.get('version', '')}".strip()

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    cards = "".join(
        f'<div class="card card-{s.lower()}"><div class="count">{counts[s]}</div>'
        f'<div class="label">{s.capitalize()}</div></div>'
        for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    ) + f'<div class="card card-files"><div class="count">{n_files}</div><div class="label">Files</div></div>'
    buttons = '<button class="active" id="btn-ALL" onclick="setFilter(\'ALL\')">All</button>' + "".join(
        f'<button id="btn-{s}" onclick="setFilter(\'{s}\')">{s.capitalize()}</button>'
        for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Code Security Report (Semgrep)</title>
<style>{CSS}</style>
</head>
<body>
<header>
  <h1>Code Security Report</h1>
  <p>{esc(scanner)} &mdash; generated on {now}</p>
</header>
<div class="summary">{cards}</div>
<div class="filters">
  <span>Severity:</span>
  {buttons}
  <span style="margin-left:1.5rem;">Source:</span>
  <select id="target-filter" onchange="setTargetFilter(this.value)">
    <option value="ALL">All sources</option>
  </select>
</div>
<div class="content">{content}</div>
{FOOTER}
<script>{JS}</script>
</body>
</html>
"""


def main():
    ap = argparse.ArgumentParser(description="Rapport HTML a partir d'un rapport Semgrep (glsast).")
    ap.add_argument("report", nargs="?", default=DEFAULT_REPORT,
                    help=f"rapport JSON GitLab SAST (defaut: {DEFAULT_REPORT})")
    ap.add_argument("-o", "--out", default=DEFAULT_OUT,
                    help=f"fichier HTML de sortie (defaut: {DEFAULT_OUT})")
    args = ap.parse_args()

    report = load_report(args.report)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(render_html(report))

    if report is None:
        print(f"attention: rapport introuvable/illisible ({args.report}), page d'avertissement ecrite", file=sys.stderr)
    else:
        n = len(report.get("vulnerabilities") or [])
        print(f"rapport genere: {args.out} ({n} findings)", file=sys.stderr)


if __name__ == "__main__":
    main()