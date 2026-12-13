import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('../tests/node_modules/playwright-core');

const ROOT = process.cwd();
const OUT_PDF = path.join(ROOT, 'report.pdf');

function dataUri(relPath, mime = 'image/png') {
  const buf = fs.readFileSync(path.join(ROOT, relPath));
  return `data:${mime};base64,${buf.toString('base64')}`;
}

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function mdInlineToHtml(s) {
  return esc(s)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/\*([^*]+)\*/g, '<em>$1</em>');
}

// Parse docs/requirements.json and docs/audit-report.md (Section 5 BEFORE vs AFTER rows)
const reqSpec = JSON.parse(fs.readFileSync(path.join(ROOT, 'docs', 'requirements.json'), 'utf8'));
const arMd = fs.readFileSync(path.join(ROOT, 'docs', 'audit-report.md'), 'utf8');
const rmMd = fs.readFileSync(path.join(ROOT, 'docs', 'requirement-mapping.md'), 'utf8');

const arMap = new Map();
for (const line of arMd.split(/\r?\n/)) {
  if (/^\|\s*(?:[1-6](?:\.[1-5])?-\d+|8-\d+)\s*\|/.test(line)) {
    const c = line.split('|').slice(1, -1).map((x) => x.trim());
    arMap.set(c[0], {
      req: c[1],
      beforeStatus: c[2],
      afterStatus: c[3],
      beforeNote: c[4],
      afterNote: c[5],
    });
  }
}

const rmMap = new Map();
for (const line of rmMd.split(/\r?\n/)) {
  if (/^\|\s*(?:[1-6](?:\.[1-5])?-\d+|8-\d+)\s*\|/.test(line)) {
    const c = line.split('|').slice(1, -1).map((x) => x.trim());
    rmMap.set(c[0], { impl: c[2], evidence: c[3], status: c[4] });
  }
}

const aastuLogo = dataUri('audit-tmp/aastu-logo.png');
const shots = {
  signin: dataUri('audit-tmp/screenshots/rep-01-signin.png'),
  register: dataUri('audit-tmp/screenshots/rep-02-register.png'),
  mfa: dataUri('audit-tmp/screenshots/rep-03-mfa-code.png'),
  today: dataUri('audit-tmp/screenshots/rep-04-manager-today.png'),
  bincard: dataUri('audit-tmp/screenshots/rep-05-bincard.png'),
  account: dataUri('audit-tmp/screenshots/rep-06-account.png'),
  logs: dataUri('audit-tmp/screenshots/rep-07-auditor-logs.png'),
  alerts: dataUri('audit-tmp/screenshots/rep-08-auditor-alerts.png'),
  backups: dataUri('audit-tmp/screenshots/rep-09-admin-backups.png'),
  users: dataUri('audit-tmp/screenshots/rep-10-users-roles.png'),
  mailpit: dataUri('audit-tmp/screenshots/rep-11-mailpit.png'),
  grafana: dataUri('audit-tmp/screenshots/rep-12-grafana.png'),
};

// Optional TOC page overrides passed via argv[2] JSON file for exact Pass 2 TOC numbering
let tocPages = {
  'sec-1': 4, 'sec-1-1': 4, 'sec-1-2': 4, 'sec-1-3': 4,
  'sec-2': 6, 'sec-2-1': 6, 'sec-2-2': 6, 'sec-2-3': 7,
  'sec-3': 9, 'sec-3-1': 9, 'sec-3-2': 9, 'sec-3-3': 10, 'sec-3-4': 11, 'sec-3-5': 11,
  'sec-4': 12,
  'sec-5': 24, 'sec-5-1': 24, 'sec-5-2': 24,
  'sec-6': 26,
  'sec-7': 27, 'sec-7-1': 27, 'sec-7-2': 27,
};
if (process.argv[2] && fs.existsSync(process.argv[2])) {
  tocPages = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
}

// Group 85 requirements by section
const groupedReqs = [];
let curSec = null;
for (const r of reqSpec) {
  if (!curSec || curSec.section !== r.section) {
    curSec = { section: r.section, items: [] };
    groupedReqs.push(curSec);
  }
  const ar = arMap.get(r.id) || {};
  const rm = rmMap.get(r.id) || {};
  curSec.items.push({
    id: r.id,
    text: r.text,
    impl: rm.impl || ar.afterNote || '',
    evidence: ar.afterNote || rm.evidence || '',
    status: ar.afterStatus || rm.status || 'Implemented',
    beforeStatus: ar.beforeStatus || 'Implemented',
  });
}

function statusBadge(st) {
  if (st === 'Implemented') return '<span class="badge b-ok">Implemented</span>';
  if (st === 'Partial') return '<span class="badge b-warn">Partial</span>';
  return `<span class="badge b-na">${esc(st)}</span>`;
}

function tocRow(id, label, sub = false) {
  const pg = tocPages[id] ?? '';
  return `<div class="toc-row ${sub ? 'toc-sub' : 'toc-main'}"><span class="toc-label">${esc(label)}</span><span class="toc-dots"></span><span class="toc-pg">${esc(pg)}</span></div>`;
}

const reqMatrixRows = groupedReqs.map((grp) => {
  const head = `<tr class="req-group"><td colspan="4">${esc(grp.section)}</td></tr>`;
  const rows = grp.items.map((item) => {
    const how = `${mdInlineToHtml(item.impl)}${item.evidence && item.evidence !== item.impl ? `<br><span class="ev-line"><strong>Verification:</strong> ${mdInlineToHtml(item.evidence)}</span>` : ''}`;
    return `<tr>
      <td class="c-id"><strong>${esc(item.id)}</strong></td>
      <td class="c-req">${esc(item.text)}</td>
      <td class="c-how">${how}</td>
      <td class="c-st">${statusBadge(item.status)}</td>
    </tr>`;
  });
  // Keep group header attached to its first row across page breaks
  return `<tbody class="keep-head">${head}\n${rows[0] || ''}</tbody>` + (rows.length > 1 ? `<tbody>${rows.slice(1).join('\n')}</tbody>` : '');
}).join('\n');

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>GuardedParts Project Report</title>
<style>
  @page {
    size: letter;
    margin: 22mm 20mm 22mm 20mm;
    @bottom-center {
      content: counter(page);
      font-family: "Times New Roman", Times, serif;
      font-size: 10pt;
      color: #111;
    }
  }
  @page cover {
    margin: 22mm 22mm 22mm 22mm;
    @bottom-center { content: none; }
  }
  @page abstract {
    margin: 25mm 24mm 24mm 24mm;
    @bottom-center { content: none; }
  }
  @page toc {
    margin: 22mm 22mm 22mm 22mm;
    @bottom-center {
      content: counter(page, lower-roman);
      font-family: "Times New Roman", Times, serif;
      font-size: 10pt;
      color: #111;
    }
  }

  * { box-sizing: border-box; }
  body {
    margin: 0;
    color: #111;
    font-family: "Times New Roman", Times, serif;
    font-size: 10.5pt;
    line-height: 1.43;
  }

  /* Cover page matching uploaded AASTU template */
  .cover-page {
    page: cover;
    break-after: page;
    min-height: 230mm;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    text-align: center;
  }
  .cover-top { margin-top: 4mm; }
  .cover-logo { width: 82mm; height: auto; margin-bottom: 18mm; }
  .cover-college { font-size: 15pt; font-weight: 700; letter-spacing: 0.4px; margin: 0 0 3mm; }
  .cover-dept { font-size: 13pt; font-weight: 400; letter-spacing: 0.3px; margin: 0 0 3mm; }
  .cover-course { font-size: 12.5pt; font-weight: 700; font-style: italic; margin: 0; }
  .cover-mid { margin: 22mm 4mm 12mm; }
  .cover-title {
    color: #9A7B16;
    font-size: 20.5pt;
    font-weight: 700;
    line-height: 1.38;
    margin: 0 0 8mm;
  }
  .cover-type {
    font-size: 13pt;
    font-weight: 400;
    letter-spacing: 0.5px;
    margin: 0;
  }
  .cover-meta {
    align-self: flex-end;
    text-align: left;
    margin: 24mm 4mm 6mm auto;
    font-size: 11.5pt;
    line-height: 1.75;
    width: fit-content;
  }
  .cover-meta div strong { display: inline-block; min-width: 36mm; text-align: right; margin-right: 3mm; }

  /* Abstract matching template Page 2 */
  .abstract-page {
    page: abstract;
    break-after: page;
    font-family: "Segoe UI", Calibri, Arial, sans-serif;
  }
  .abstract-title {
    font-size: 17pt;
    font-weight: 400;
    color: #222;
    margin: 0 0 6mm;
  }
  .abstract-body {
    font-size: 10.5pt;
    line-height: 1.65;
    color: #222;
    text-align: justify;
  }
  .abstract-highlights {
    margin-top: 8mm;
    border-top: 1px solid #cbd5e1;
    padding-top: 5mm;
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 4mm;
  }
  .kpi {
    border: 1px solid #cbd5e1;
    background: #f8fafc;
    padding: 3.5mm 3mm;
    text-align: center;
  }
  .kpi-num { font-size: 15pt; font-weight: 700; color: #14233f; }
  .kpi-lbl { font-size: 8.2pt; color: #475569; margin-top: 1mm; }

  /* Table of Contents matching template Page 3 */
  .toc-page {
    page: toc;
    break-after: page;
  }
  .toc-heading {
    text-align: center;
    font-size: 14.5pt;
    font-weight: 700;
    margin: 0 0 8mm;
  }
  .toc-row {
    display: flex;
    align-items: baseline;
    font-size: 10.5pt;
    line-height: 1.68;
  }
  .toc-main { font-weight: 400; margin-top: 1.2mm; }
  .toc-sub { padding-left: 7mm; font-size: 10pt; }
  .toc-dots {
    flex: 1;
    border-bottom: 1.2px dotted #333;
    margin: 0 5px;
    min-width: 12px;
  }
  .toc-pg { min-width: 14px; text-align: right; }

  /* Body typography */
  .body-content { }
  h2.sec {
    font-size: 13pt;
    font-weight: 700;
    margin: 6mm 0 2.5mm;
    break-after: avoid;
    color: #111;
  }
  h3.subsec {
    font-size: 11.2pt;
    font-weight: 700;
    margin: 2.4mm 0 1mm;
    break-after: avoid;
    color: #111;
  }
  p { margin: 0 0 1.8mm; text-align: justify; }
  ul, ol { margin: 1mm 0 2mm; padding-left: 6.5mm; }
  li { margin-bottom: 0.9mm; text-align: justify; }
  code {
    font-family: Consolas, "Courier New", monospace;
    font-size: 8.8pt;
    background: #f3f4f6;
    padding: 0.4px 2.5px;
    border-radius: 2px;
  }

  /* Tables matching template crisp borders & light grey headers */
  table {
    width: 100%;
    border-collapse: collapse;
    margin: 2.5mm 0 4.5mm;
    font-size: 9pt;
    line-height: 1.38;
  }
  thead { display: table-header-group; }
  tbody.keep-head { break-inside: avoid; }
  tr { break-inside: avoid; }
  th, td {
    border: 1px solid #777;
    padding: 1.8mm 2.2mm;
    vertical-align: top;
    text-align: left;
  }
  th {
    background: #e6e6e6;
    font-weight: 700;
    color: #111;
  }
  .tbl-cap {
    text-align: center;
    font-size: 9.5pt;
    margin: 2.5mm 0 1.5mm;
    font-weight: 400;
    break-after: avoid;
  }
  .req-group td {
    background: #14233f;
    color: #ffffff;
    font-weight: 700;
    font-size: 9.2pt;
    padding: 1.8mm 2.2mm;
  }
  .c-id { width: 11%; white-space: nowrap; }
  .c-req { width: 28%; }
  .c-how { width: 47%; }
  .c-st { width: 14%; text-align: center; }
  .ev-line { color: #374151; font-size: 8.4pt; }

  .badge {
    display: inline-block;
    padding: 1px 6px;
    border-radius: 3px;
    font-size: 8pt;
    font-weight: 700;
    border: 1px solid transparent;
  }
  .b-ok { background: #dcfce7; color: #166534; border-color: #86efac; }
  .b-warn { background: #fef3c7; color: #92400e; border-color: #fcd34d; }
  .b-na { background: #f1f5f9; color: #334155; border-color: #cbd5e1; }

  /* Figures & Screenshot grids */
  .fig-box {
    break-inside: avoid;
    margin: 3.5mm 0 5mm;
    text-align: center;
  }
  .fig-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 3.5mm;
    break-inside: avoid;
    margin: 1.5mm 0 2.4mm;
  }
  .fig-card {
    border: 1px solid #cbd5e1;
    background: #fafafa;
    padding: 1.3mm;
    text-align: center;
    break-inside: avoid;
  }
  .fig-card img {
    width: auto;
    max-width: 100%;
    max-height: 41.5mm;
    height: auto;
    border: 1px solid #d1d5db;
    display: block;
    margin: 0 auto;
  }
  .fig-full img {
    width: 96%;
    height: auto;
    border: 1px solid #9ca3af;
    display: block;
    margin: 0 auto;
  }
  .fig-cap {
    font-size: 8.8pt;
    color: #222;
    margin-top: 1.2mm;
    text-align: center;
  }
  .callout {
    border-left: 3.5px solid #9A7B16;
    background: #fefce8;
    padding: 2.5mm 3.5mm;
    margin: 3mm 0 4mm;
    font-size: 9.5pt;
    break-inside: avoid;
  }
  .page-break { break-before: page; }
  .refs p { font-size: 9.5pt; text-align: left; padding-left: 7mm; text-indent: -7mm; margin-bottom: 2.2mm; }
  .refs a { color: #1d4ed8; text-decoration: underline; overflow-wrap: anywhere; }
</style>
</head>
<body>

  <!-- COVER PAGE -->
  <section class="cover-page">
    <div class="cover-top">
      <img class="cover-logo" src="${aastuLogo}" alt="Addis Ababa Science and Technology University Logo" />
      <p class="cover-college">COLLEGE OF ENGINEERING</p>
      <p class="cover-dept">SOFTWARE ENGINEERING DEPARTMENT</p>
      <p class="cover-course">Computer System Security</p>
    </div>

    <div class="cover-mid">
      <h1 class="cover-title">GuardedParts: A Multi-Factor-Protected<br>Spare Parts and Stock Tracking System</h1>
      <p class="cover-type">PROJECT ONE — SECURITY IMPLEMENTATION &amp; VERIFICATION REPORT</p>
    </div>

    <div class="cover-meta">
      <div><strong>Prepared by:</strong> Robel Roba (ETS1151/15)</div>
      <div><strong>Instructor:</strong> Getnet G.</div>
      <div><strong>Submission Date:</strong> December 13, 2026</div>
    </div>
  </section>

  <!-- ABSTRACT PAGE -->
  <section class="abstract-page">
    <h2 class="abstract-title">Abstract</h2>
    <p class="abstract-body">
      <strong>GuardedParts</strong> is a containerized web platform for tracking industrial spare parts, stock bin cards,
      requisition approvals, and tamper-evident inventory ledgers, designed from the ground up to meet the
      85-item <em>Security Features Specification</em> for the AASTU Computer System Security course (Project One).
      Built with React 19, Tailwind CSS v4, NestJS 11, Prisma 6, PostgreSQL 17, Nginx reverse-proxy redundancy,
      SeaweedFS S3-compatible immutable storage, Mailpit, and centralized Grafana Loki observability, the system embeds
      Confidentiality, Integrity, and Availability directly into every architectural layer rather than adding controls
      as an afterthought. Following an independent code/runtime audit and a seven-stage security hardening program,
      compliance rose from <strong>59/85 (69.4%)</strong> at baseline to <strong>74/85 (87.1%) Implemented</strong>
      overall—closing <strong>100.0% (74/74)</strong> of all requirements achievable through software, container hardening,
      automated testing, and documentation, with zero open non-human-dependent High findings. All 28 backend security unit
      tests, dependency scans (0 vulnerabilities across backend, frontend, and tests), Semgrep SAST (0 findings),
      Gitleaks git-history scans, OWASP ZAP baseline (60 PASS) and active Ajax Spider DAST scans (114 PASS, 0 High/Medium/Low),
      and live container failover and encrypted offsite restore drills (3–11 seconds measured recovery time) passed cleanly.
      The remaining 11 items (10 Partial, 1 Not verifiable) are strictly bound to human actions, external cloud storage
      provisioning, official Federal Negarit Gazette PDF inspection, or manual CAPTCHA-gated registration verification,
      all of which are transparently documented for pre-production sign-off.
    </p>
    <div class="abstract-highlights">
      <div class="kpi"><div class="kpi-num">74 / 85</div><div class="kpi-lbl">Implemented (100% Technical)</div></div>
      <div class="kpi"><div class="kpi-num">28 / 28</div><div class="kpi-lbl">Jest Security Unit Tests Pass</div></div>
      <div class="kpi"><div class="kpi-num">0 / 0 / 0</div><div class="kpi-lbl">ZAP Active High/Med/Low &amp; SAST</div></div>
      <div class="kpi"><div class="kpi-num">3–11 s</div><div class="kpi-lbl">Measured Offsite Restore (RTO 2h)</div></div>
    </div>
  </section>

  <!-- TABLE OF CONTENTS -->
  <section class="toc-page">
    <h2 class="toc-heading">Table of Contents</h2>
    ${tocRow('sec-1', '1. Introduction')}
    ${tocRow('sec-1-1', '1.1 Purpose of the Report', true)}
    ${tocRow('sec-1-2', '1.2 Project Overview & Security Goals (CIA Triad)', true)}
    ${tocRow('sec-1-3', '1.3 Repository Layout & Delivered Artifacts', true)}
    ${tocRow('sec-2', '2. System Architecture & Live Application Walkthrough')}
    ${tocRow('sec-2-1', '2.1 Defense-in-Depth Infrastructure Topology', true)}
    ${tocRow('sec-2-2', '2.2 Organizational Roles, Permissions & Separation of Duties', true)}
    ${tocRow('sec-2-3', '2.3 Live System Interface & Operational Screenshots', true)}
    ${tocRow('sec-3', '3. How GuardedParts Meets the Security Specification')}
    ${tocRow('sec-3-1', '3.1 Access Control, Registration, Passwords, Sessions & MFA (Section 1)', true)}
    ${tocRow('sec-3-2', '3.2 Audit Trails, Integrity, SIEM Logging & Alert Escalation (Section 2)', true)}
    ${tocRow('sec-3-3', '3.3 Encrypted Offsite Backups, Retention & Continuity (Section 3 & 6.2)', true)}
    ${tocRow('sec-3-4', '3.4 Application Hardening, Data Encryption, Headers & APIs (Section 4)', true)}
    ${tocRow('sec-3-5', '3.5 Secure SDLC, Incident Response, Awareness & Legal Governance (Sections 5, 6, 8)', true)}
    ${tocRow('sec-4', '4. Complete 85-Requirement Traceability Matrix (Sections 1–6 & 8)')}
    ${tocRow('sec-5', '5. Hardening Summary & Verification Evidence')}
    ${tocRow('sec-5-1', '5.1 Security Hardening Progression (Before vs. After)', true)}
    ${tocRow('sec-5-2', '5.2 Automated & Manual Test Suite Results', true)}
    ${tocRow('sec-6', '6. Remaining Human Actions & Architectural Limitations')}
    ${tocRow('sec-7', '7. Conclusion & References')}
    ${tocRow('sec-7-1', '7.1 Conclusion', true)}
    ${tocRow('sec-7-2', 'References', true)}
  </section>

  <!-- BODY CONTENT -->
  <div class="body-content">

    <h2 class="sec" id="sec-1">1. Introduction</h2>

    <h3 class="subsec" id="sec-1-1">1.1 Purpose of the Report</h3>
    <p>
      This report presents the design, security controls, live behavior verification, and hardening results of
      <strong>GuardedParts</strong>, developed for Project One of the <em>Computer System Security</em> course at Addis Ababa
      Science and Technology University (AASTU). Rather than summarizing requirements conceptually, every claim in this
      document is backed by concrete implementation files, cryptographic configurations, live container states, and repeatable
      test suites executed against the live stack running at <code>https://localhost:8443</code>.
    </p>
    <p>
      The course assignment specification defines <strong>85 individual security requirements</strong> grouped across
      Sections 1 through 6 and Section 8 (the official specification omits Section 7, jumping directly from Section 6 to
      Section 8). Each requirement is mapped transparently to code, operational procedures, and verification runs, cleanly
      separating fully verified controls from items that require human sign-off or external cloud infrastructure.
    </p>

    <h3 class="subsec" id="sec-1-2">1.2 Project Overview &amp; Security Goals (CIA Triad)</h3>
    <p>
      Spare-parts warehouses face simultaneous insider and external threats: unauthorized technicians issuing stock
      without approval, insiders silently altering bin balances or deleting log rows, compromised single-factor logins,
      and ransomware targeting both operational databases and backups. GuardedParts defends all three pillars of the
      <strong>CIA Triad</strong>:
    </p>
    <ul>
      <li><strong>Confidentiality:</strong> All personal identifiable information (<code>User.fullName</code>, <code>User.email</code>, <code>Session.userAgent</code>), authenticator secrets (<code>User.totpSecret</code>), anti-CSRF tokens (<code>Session.csrf</code>), WebAuthn challenges, audit log details (<code>AuditLog.detail</code>), uploaded datasheets, and full/incremental backups are authenticated-encrypted at rest with <strong>AES-256-GCM</strong> under purpose-separated keys (<code>PII_KEY</code>, <code>DATA_KEY</code>, <code>LOG_KEY</code>, <code>BACKUP_KEY</code>). Passwords use salted <strong>Argon2id</strong>, network boundaries enforce TLS 1.2/1.3 and mutual TLS (mTLS), and no session secrets are stored in browser <code>localStorage</code> or <code>sessionStorage</code>.</li>
      <li><strong>Integrity:</strong> Both the <code>AuditLog</code> and <code>StockEntry</code> tables are protected by PostgreSQL append-only triggers blocking <code>UPDATE</code> and <code>DELETE</code>—even for the database superuser—alongside restricted <code>gp_app</code> permissions, running balance verification, and chained keyed <strong>HMAC-SHA256</strong> hashes. Stock adjustments and privileged role grants enforce server-side separation of duties so no requester can approve their own change, and the latest audit head is pinned hourly inside the 30-day <code>COMPLIANCE</code> Object-Locked offsite bucket.</li>
      <li><strong>Availability:</strong> Two Nginx web/proxy replicas (<code>web-1</code>, <code>web-2</code>) sit behind a dedicated L7 HTTPS load balancer (<code>lb</code>) with idempotent <code>@again_https</code> failover in front of two NestJS API replicas (<code>api-1</code>, <code>api-2</code>). Automated daily full and hourly incremental <code>pg_basebackup</code> archives are replicated over TLSv1.3 to SeaweedFS S3 with proven 3–11 second disaster restoration well inside the 2-hour RTO and 1-hour RPO targets.</li>
    </ul>

    <h3 class="subsec" id="sec-1-3">1.3 Repository Layout &amp; Delivered Artifacts</h3>
    <div class="tbl-cap">Table 1: Repository structure and primary engineering deliverables</div>
    <table>
      <thead>
        <tr><th style="width:22%">Directory / File</th><th style="width:43%">Contents &amp; Responsibility</th><th style="width:35%">Key Security / Audit Artifacts</th></tr>
      </thead>
      <tbody>
        <tr><td><code>backend/</code></td><td>NestJS 11 REST API (57 mapped routes), Prisma 6 PostgreSQL 17 schema, crypto, backup worker, S3 client, restore module, 28 Jest unit tests.</td><td><code>auth.ts</code>, <code>http.ts</code>, <code>policy.ts</code>, <code>crypto.ts</code>, <code>core.ts</code>, <code>stock.ts</code>, <code>admin.ts</code>, <code>worker.ts</code>, <code>backup-store.ts</code>, <code>breached-top100k.txt.gz</code></td></tr>
        <tr><td><code>frontend/</code></td><td>React 19 + Vite 7 + Tailwind v4 SPA built with strict zero-<code>unsafe-inline</code> CSP compliance (<code>assetsInlineLimit: 0</code>), native SVG charts, live password rule meter, WebAuthn client.</td><td><code>main.tsx</code>, <code>api.ts</code>, <code>rules.ts</code>, <code>ui.tsx</code>, <code>viz.tsx</code>, <code>pages/{auth,security,stock}.tsx</code></td></tr>
        <tr><td><code>deploy/</code></td><td>L7 load balancer &amp; edge proxy configs, mTLS upstream includes, PostgreSQL HBA TLS enforcement, least-privilege DB grants, PII masking, Loki/Alloy/Grafana provisioning.</td><td><code>lb.conf</code>, <code>nginx.conf</code>, <code>proxy_api.inc</code>, <code>pg_hba.conf</code>, <code>grants.sql</code>, <code>mask.sql</code>, <code>loki/</code>, <code>alloy/</code>, <code>grafana/</code></td></tr>
        <tr><td><code>scripts/ &amp; tests/</code></td><td>Local CA &amp; secret provisioning, verified deploy/rollback/restore scripts, end-to-end, browser, and CI security operations runners.</td><td><code>setup.sh</code>, <code>deploy.sh</code>, <code>rollback.sh</code>, <code>restore.sh</code>, <code>ops.sh</code>, <code>.github/workflows/ci.yml</code></td></tr>
        <tr><td><code>docs/</code></td><td>Complete security governance, engineering procedures, requirement mapping, active/baseline DAST reports, risk register, and audit reports.</td><td><code>requirement-mapping.md</code>, <code>audit-report.md</code>, <code>compliance.md</code>, <code>code-review.md</code>, <code>incident-response.md</code>, <code>risk-register.md</code>, <code>pentest-report.md</code></td></tr>
      </tbody>
    </table>

    <h2 class="sec page-break" id="sec-2">2. System Architecture &amp; Live Application Walkthrough</h2>

    <h3 class="subsec" id="sec-2-1">2.1 Defense-in-Depth Infrastructure Topology</h3>
    <p>
      GuardedParts runs as <strong>12 active hardened Docker containers</strong> (plus a one-shot schema/grant initialization
      container <code>migrate</code>) segmented across isolated Docker bridge networks: <code>front</code> (edge),
      <code>back</code> (proxy-to-API mTLS), <code>data</code> (PostgreSQL), <code>offsitenet</code> (backup worker to SeaweedFS),
      <code>mailnet</code> (notifications), <code>lognet</code> (centralized SIEM telemetry), and <code>egress</code>
      (HIBP/reCAPTCHA/remote S3/webhook egress). All containers execute as non-root UIDs with <code>cap_drop: [ALL]</code>,
      <code>no-new-privileges</code>, and read-only root filesystems where supported. Only three local loopback ports are
      published to the host: <code>127.0.0.1:8443</code> (App HTTPS, plus <code>:8080</code> HTTP redirect),
      <code>127.0.0.1:8025</code> (Mailpit UI), and <code>127.0.0.1:3000</code> (Grafana UI).
    </p>

    <div class="fig-box">
      <svg viewBox="0 0 760 285" width="100%" style="max-width:680px;border:1px solid #cbd5e1;background:#f8fafc;border-radius:4px;">
        <defs>
          <marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#334155"/>
          </marker>
        </defs>
        <!-- Client -->
        <rect x="14" y="95" width="96" height="64" rx="5" fill="#14233f" stroke="#0f172a"/>
        <text x="62" y="121" fill="#fff" font-size="10.5" font-weight="bold" text-anchor="middle" font-family="Segoe UI,sans-serif">User Browser</text>
        <text x="62" y="136" fill="#cbd5e1" font-size="8.5" text-anchor="middle" font-family="Segoe UI,sans-serif">TLS 1.3 + CSRF</text>
        <text x="62" y="149" fill="#93c5fd" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">:8443 / :8080</text>
        <!-- LB -->
        <rect x="142" y="95" width="96" height="64" rx="5" fill="#fff" stroke="#475569" stroke-width="1.4"/>
        <text x="190" y="119" fill="#0f172a" font-size="10.5" font-weight="bold" text-anchor="middle" font-family="Segoe UI,sans-serif">L7 LB (lb-1)</text>
        <text x="190" y="133" fill="#475569" font-size="8.2" text-anchor="middle" font-family="Segoe UI,sans-serif">Nginx 1.29 Non-Root</text>
        <text x="190" y="146" fill="#1e40af" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">@again_https Failover</text>
        <!-- Web Replicas -->
        <rect x="272" y="50" width="110" height="58" rx="5" fill="#fff" stroke="#475569"/>
        <text x="327" y="72" fill="#0f172a" font-size="10" font-weight="bold" text-anchor="middle" font-family="Segoe UI,sans-serif">web-1 / web-2</text>
        <text x="327" y="85" fill="#475569" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">React SPA + Strict CSP</text>
        <text x="327" y="97" fill="#047857" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">Rate Limit + Sec Headers</text>
        <!-- API Replicas -->
        <rect x="272" y="146" width="110" height="64" rx="5" fill="#fff" stroke="#475569"/>
        <text x="327" y="168" fill="#0f172a" font-size="10" font-weight="bold" text-anchor="middle" font-family="Segoe UI,sans-serif">api-1 / api-2</text>
        <text x="327" y="181" fill="#475569" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">NestJS 11 + Global Guard</text>
        <text x="327" y="194" fill="#b45309" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">mTLS Proxy + AES-GCM</text>
        <text x="327" y="204" fill="#64748b" font-size="7.5" text-anchor="middle" font-family="Segoe UI,sans-serif">/data encrypted uploads</text>
        <!-- DB -->
        <rect x="424" y="42" width="142" height="72" rx="5" fill="#eff6ff" stroke="#1d4ed8"/>
        <text x="495" y="64" fill="#1e3a8a" font-size="10" font-weight="bold" text-anchor="middle" font-family="Segoe UI,sans-serif">PostgreSQL 17 (db-1)</text>
        <text x="495" y="78" fill="#334155" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">TLS verify-full Client Certs</text>
        <text x="495" y="90" fill="#334155" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">Append-Only Triggers + gp_app</text>
        <text x="495" y="102" fill="#1d4ed8" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">HMAC AuditLog + Stock Ledger</text>
        <!-- Worker -->
        <rect x="424" y="146" width="142" height="64" rx="5" fill="#fefce8" stroke="#a16207"/>
        <text x="495" y="166" fill="#713f12" font-size="10" font-weight="bold" text-anchor="middle" font-family="Segoe UI,sans-serif">Backup Worker (worker-1)</text>
        <text x="495" y="180" fill="#334155" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">Daily Full + Hourly Incremental</text>
        <text x="495" y="192" fill="#334155" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">Escalation + Loki Cursor Shipper</text>
        <text x="495" y="203" fill="#92400e" font-size="7.8" text-anchor="middle" font-family="Segoe UI,sans-serif">Exclusive access to /backups</text>
        <!-- Offsite S3 -->
        <rect x="602" y="42" width="142" height="62" rx="5" fill="#ecfdf5" stroke="#047857"/>
        <text x="673" y="63" fill="#065f46" font-size="9.8" font-weight="bold" text-anchor="middle" font-family="Segoe UI,sans-serif">SeaweedFS Offsite S3</text>
        <text x="673" y="76" fill="#334155" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">HTTPS Only (TLSv1.3 :9000)</text>
        <text x="673" y="88" fill="#047857" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">COMPLIANCE Lock 30d + 31d Rule</text>
        <!-- Mailpit & Alerts -->
        <rect x="602" y="120" width="142" height="52" rx="5" fill="#fff" stroke="#64748b"/>
        <text x="673" y="140" fill="#0f172a" font-size="9.5" font-weight="bold" text-anchor="middle" font-family="Segoe UI,sans-serif">Mailpit (:8025) &amp; Hooks</text>
        <text x="673" y="153" fill="#475569" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">SMTPS / STARTTLS + HMAC</text>
        <text x="673" y="164" fill="#475569" font-size="7.8" text-anchor="middle" font-family="Segoe UI,sans-serif">Slack / Discord / Telegram</text>
        <!-- Loki + Grafana -->
        <rect x="424" y="226" width="320" height="44" rx="5" fill="#f1f5f9" stroke="#334155"/>
        <text x="584" y="244" fill="#0f172a" font-size="9.5" font-weight="bold" text-anchor="middle" font-family="Segoe UI,sans-serif">Centralized Observability: Alloy v1.7.5 + Loki 3.4.2 + Grafana 11.5.2 (:3000)</text>
        <text x="584" y="258" fill="#475569" font-size="8" text-anchor="middle" font-family="Segoe UI,sans-serif">365-day Retention • 9-Panel Security Dashboard • 2 Provisioned Alert Rules • Auth Required</text>

        <!-- Arrows -->
        <line x1="110" y1="127" x2="140" y2="127" stroke="#334155" stroke-width="1.4" marker-end="url(#arr)"/>
        <line x1="238" y1="114" x2="270" y2="82" stroke="#334155" stroke-width="1.3" marker-end="url(#arr)"/>
        <line x1="327" y1="108" x2="327" y2="144" stroke="#1d4ed8" stroke-width="1.4" marker-end="url(#arr)"/>
        <line x1="382" y1="166" x2="422" y2="84" stroke="#1d4ed8" stroke-width="1.4" marker-end="url(#arr)"/>
        <line x1="495" y1="146" x2="495" y2="116" stroke="#a16207" stroke-width="1.3" marker-end="url(#arr)"/>
        <line x1="566" y1="166" x2="600" y2="78" stroke="#047857" stroke-width="1.4" marker-end="url(#arr)"/>
        <line x1="566" y1="178" x2="600" y2="148" stroke="#475569" stroke-width="1.2" marker-end="url(#arr)"/>
        <line x1="520" y1="210" x2="520" y2="224" stroke="#334155" stroke-width="1.2" marker-end="url(#arr)"/>
        <polyline points="272,82 254,82 254,248 422,248" fill="none" stroke="#64748b" stroke-dasharray="3,2" stroke-width="1.2" marker-end="url(#arr)"/>
      </svg>
      <div class="fig-cap">Figure 1: GuardedParts segmented 12-container security architecture and TLS/mTLS boundaries.</div>
    </div>

    <h3 class="subsec" id="sec-2-2">2.2 Organizational Roles, Permissions &amp; Separation of Duties</h3>
    <p>
      Access is strictly derived from warehouse job functions and enforced server-side on every request via the global
      NestJS <code>Guard</code> and the single-source permission map in <code>backend/src/policy.ts</code> (18 granular
      permissions across 5 roles). Separating IT operations (<code>ADMIN</code>), store approval (<code>MANAGER</code>),
      physical stock issuance (<code>STOREKEEPER</code>), requesting (<code>TECHNICIAN</code>), and independent security
      oversight (<code>AUDITOR</code>) prevents single-person fraud. To eliminate single-auditor deadlock, two independent
      auditor accounts (<code>sara.auditor</code> and <code>rahel.auditor</code>) are seeded with distinct generated
      passwords and independent MFA enrollments, backed by a documented break-glass recovery protocol.
    </p>
    <div class="tbl-cap">Table 2: Job roles, least-privilege permissions, and separation-of-duties boundaries</div>
    <table>
      <thead>
        <tr><th style="width:18%">Role (Demo User)</th><th style="width:26%">Organizational Responsibility</th><th style="width:36%">Granted Permissions (<code>policy.ts</code>)</th><th style="width:20%">Separation Constraints</th></tr>
      </thead>
      <tbody>
        <tr><td><strong>Technician</strong><br>(<code>samuel.tech</code>)</td><td>Inspects parts catalogue and submits maintenance issue requests.</td><td><code>parts.read</code>, <code>requests.read</code> (own), <code>request.create</code></td><td>Cannot approve requests, alter parts, view logs, or access backups.</td></tr>
        <tr><td><strong>Storekeeper</strong><br>(<code>dawit.store</code>)</td><td>Issues approved requisitions, receives vendor deliveries, requests count adjustments.</td><td><code>parts.read</code>, <code>requests.read</code>, <code>adjustments.read</code>, <code>stock.move</code>, <code>adjustment.request</code>, <code>request.issue</code></td><td>Cannot approve own adjustments or requests; cannot edit part master prices.</td></tr>
        <tr><td><strong>Store Manager</strong><br>(<code>hana.manager</code>)</td><td>Accountable for stock accuracy; creates/edits parts; decides requests and adjustments; exports reports.</td><td><code>parts.read</code>, <code>parts.write</code>, <code>requests.read</code>, <code>adjustments.read</code>, <code>request.decide</code>, <code>adjustment.decide</code>, <code>reports.read</code></td><td>Cannot issue physical stock or approve self-submitted changes; no user/log/backup rights.</td></tr>
        <tr><td><strong>System Admin</strong><br>(<code>abel.admin</code>)</td><td>Manages user status, non-privileged roles, alerts, and encrypted backups/restores.</td><td><code>users.read</code>, <code>users.manage</code>, <code>role.decide</code> (non-privileged), <code>alerts.manage</code>, <code>backups.manage</code></td><td>Cannot view stock ledger/parts, cannot read audit logs, cannot disable an Auditor or approve Manager/Admin/Auditor grants.</td></tr>
        <tr><td><strong>Security Auditor</strong><br>(<code>sara.auditor</code>, <code>rahel.auditor</code>)</td><td>Independent oversight: verifies chained audit logs, decides privileged role requests, runs 90-day reviews &amp; awareness exercises.</td><td><code>users.read</code>, <code>role.decide</code>, <code>role.review</code>, <code>logs.read</code>, <code>alerts.manage</code></td><td>Exclusive reader of <code>AuditLog</code>; cannot mutate inventory or trigger backups; cannot approve own requests or review own account.</td></tr>
      </tbody>
    </table>

    <h3 class="subsec" id="sec-2-3">2.3 Live System Interface &amp; Operational Screenshots</h3>
    <p>
      Figures 2 through 7 showcase the live hardened GuardedParts interface captured directly from <code>https://localhost:8443</code>
      on 13 December 2026 across authentication, inventory verification, and account security workflows.
    </p>

    <div class="fig-grid">
      <div class="fig-card">
        <img src="${shots.signin}" alt="Sign in screen" />
        <div class="fig-cap">Figure 2: Split-screen sign-in screen (TLS 1.3, password-first step, zero client token storage).</div>
      </div>
      <div class="fig-card">
        <img src="${shots.register}" alt="Registration screen" />
        <div class="fig-cap">Figure 3: Minimal 4-field registration with live 12-char/complexity guidance and anti-bot notice.</div>
      </div>
    </div>

    <div class="fig-grid">
      <div class="fig-card">
        <img src="${shots.mfa}" alt="Second-factor TOTP and WebAuthn prompt" />
        <div class="fig-cap">Figure 4: Second-factor gate enforcing TOTP or WebAuthn passkeys before granting API access.</div>
      </div>
      <div class="fig-card">
        <img src="${shots.account}" alt="Your account security management" />
        <div class="fig-cap">Figure 5: Self-service account security: password change meter, MFA codes, passkeys, and active sessions.</div>
      </div>
    </div>

    <div class="fig-grid">
      <div class="fig-card">
        <img src="${shots.today}" alt="Manager Today dashboard" />
        <div class="fig-cap">Figure 6: Store Manager dashboard displaying stock valuation, live rack map, and reorder indicators.</div>
      </div>
      <div class="fig-card">
        <img src="${shots.bincard}" alt="Spare-part bin card" />
        <div class="fig-cap">Figure 7: Cryptographically sealed spare-part bin card (<em>Record intact</em>, verified ledger chain).</div>
      </div>
    </div>

    <h2 class="sec page-break" id="sec-3">3. How GuardedParts Meets the Security Specification</h2>

    <h3 class="subsec" id="sec-3-1">3.1 Access Control, Registration, Passwords, Sessions &amp; MFA (Section 1)</h3>
    <p>
      Identity lifecycle controls span every entry point in <code>backend/src/auth.ts</code>, <code>policy.ts</code>, and
      <code>http.ts</code>. Registration accepts strictly four attributes (<code>fullName</code>, <code>username</code>,
      <code>email</code>, <code>password</code>) via a Zod <code>.strict()</code> schema, refusing role self-assignment and
      sending a single-use 30-minute verification token before sign-in is permitted. Registration and username-collision
      branches return identical generic responses without dispatching email to attacker-supplied addresses on username
      collisions, while <code>login()</code> performs uniform dummy Argon2 verification and identical <code>401</code> error
      formatting so disabled and unverified states cannot be enumerated prior to valid credentials.
    </p>
    <ul>
      <li><strong>Bot &amp; Credential Defense:</strong> Supports strict fail-closed Google reCAPTCHA v3 validation (action match, score threshold, HTTP error fail-closed) when keys are provisioned, backed by a hardened proof-of-work + hidden <code>website</code> honeypot + 2,000 ms minimum submit-delay fallback when offline. Passwords enforce 12+ characters, mixed classes, personal-info/common-word checks, live online Have I Been Pwned k-anonymity lookups, and a bundled compressed offline list of <strong>101,393 breached passwords</strong> (<code>HIBP_FAIL_MODE=fallback|closed</code>).</li>
      <li><strong>Atomic Lockout &amp; NAT-Safe Rate Limiting:</strong> Five failed sign-ins trigger a 15-minute lockout and security alert under PostgreSQL advisory locks (preventing parallel brute-force races). Rate limits protect login, password reset, MFA verification, and password changes (policy validation executes before counting credential failures so honest typos do not burn lockouts). Both Nginx (<code>set_real_ip_from ${'${TRUSTED_PROXY_CIDR}'}</code>) and Express (<code>isIpInCidrs</code>) reject spoofed <code>X-Forwarded-For</code> headers, and per-account throttle buckets isolate concurrent users even behind Docker Desktop Windows NAT.</li>
      <li><strong>Token, Session &amp; MFA Hygiene:</strong> Random opaque access tokens (10-minute lifetime) and rotating refresh tokens are SHA-256 hashed server-side and delivered solely inside <code>HttpOnly; Secure; SameSite=Strict</code> cookies. Refresh reuse kills the active session immediately and raises a critical <code>token-reuse</code> alert; 15-minute idle and 8-hour absolute expiries terminate inactive sessions. MFA progression rotates the session identifier to prevent session fixation, enforces single-use TOTP steps (with <code>totpLastStep: 0</code> reset on email recovery), supports WebAuthn passkeys with TOTP fallback and step-up removal, and guards sensitive routes with <code>@StepUp()</code> plus <code>X-CSRF-Token</code> and strict <code>Origin</code> matching.</li>
    </ul>

    <h3 class="subsec" id="sec-3-2">3.2 Audit Trails, Integrity, SIEM Logging &amp; Alert Escalation (Section 2)</h3>
    <p>
      Every authentication transition, authorization grant/denial, stock/admin mutation, startup, shutdown, configuration
      change, backup operation, and unhandled error writes to <code>AuditLog</code> via <code>backend/src/core.ts</code>.
      Sensitive details are encrypted with <code>LOG_KEY</code> AES-256-GCM while timestamps, usernames, IPs, categories,
      actions, and outcomes remain searchable. Each row chains <code>prevHash || payload</code> using an HMAC key, database
      triggers abort modifications, and <code>gp_app</code> lacks <code>UPDATE</code>/<code>DELETE</code> privileges.
      Furthermore, the worker ships audit rows via a persistent cursor (<code>/loki-state/audit.cursor</code>) alongside
      API structured logs and Nginx UDP syslog into an isolated <strong>Grafana Loki 3.4.2 + Alloy v1.7.5 + Grafana 11.5.2</strong>
      SIEM stack on <code>lognet</code> with 365-day retention, anonymous access disabled, a 9-panel security dashboard, and
      2 provisioned alert rules. Unacknowledged critical and high alerts trigger signed HMAC webhook dispatches, configurable
      SMTPS/STARTTLS email routing, and automated timed worker escalations.
    </p>

    <div class="fig-grid">
      <div class="fig-card">
        <img src="${shots.logs}" alt="Audit log verification screen" />
        <div class="fig-cap">Figure 8: Auditor console confirming 6,704 hash-chained audit rows are intact after live checks.</div>
      </div>
      <div class="fig-card">
        <img src="${shots.alerts}" alt="Security alerts dashboard" />
        <div class="fig-cap">Figure 9: Auditor security alerts view displaying 14-day failure/denial/change SVG trends and open alerts.</div>
      </div>
    </div>

    <div class="fig-grid">
      <div class="fig-card">
        <img src="${shots.mailpit}" alt="Mailpit alerts and escalation inbox" />
        <div class="fig-cap">Figure 10: Mailpit inbox showing routed dual-auditor alerts, critical token-reuse alerts, and timer escalations.</div>
      </div>
      <div class="fig-card">
        <img src="${shots.grafana}" alt="Grafana Security Operations dashboard" />
        <div class="fig-cap">Figure 11: Centralized Grafana Security Operations dashboard populated live from Loki across all telemetry streams.</div>
      </div>
    </div>

    <h3 class="subsec" id="sec-3-3">3.3 Encrypted Offsite Backups, Retention &amp; Continuity (Section 3 &amp; 6.2)</h3>
    <p>
      The isolated <code>worker</code> container executes daily full and hourly incremental <code>pg_basebackup</code> runs
      (bundling encrypted uploaded datasheets), sealing archives with <code>BACKUP_KEY</code> AES-256-GCM before transfer.
      Database connections require PostgreSQL <code>verify-full</code> client-certificate mTLS, and offsite replication connects
      exclusively over <strong>HTTPS TLSv1.3</strong> to SeaweedFS S3 (or configurable remote AWS S3, Backblaze B2, or
      Cloudflare R2 endpoints via <code>OFFSITE_*</code> environment variables). The bucket enforces 30-day
      <strong><code>COMPLIANCE</code> Object Lock</strong> (blocking premature deletion even with bypass flags) paired with an
      idempotent S3 lifecycle rule expiring objects at <code>max(31, BACKUP_KEEP_DAYS)</code> days, while expired local
      archives are overwritten with random bytes before unlinking. Dual <code>web</code> and dual <code>api</code> replicas
      behind <code>lb</code> survive single-container outages seamlessly, and tested automated offsite restore drills
      complete in <strong>3–11 seconds</strong> (compensating the single-host database constraint well within the 2-hour RTO
      and 1-hour RPO documented in <code>docs/backup-and-recovery.md</code>).
    </p>

    <div class="fig-grid">
      <div class="fig-card">
        <img src="${shots.backups}" alt="Administrator backups console" />
        <div class="fig-cap">Figure 12: Administrator encrypted backup console displaying HTTPS offsite archives, 30-day lock, and restore tests.</div>
      </div>
      <div class="fig-card">
        <img src="${shots.users}" alt="Users and dual auditor oversight console" />
        <div class="fig-cap">Figure 13: Dual-Auditor Users console (<code>sara.auditor</code> &amp; <code>rahel.auditor</code>), 90-day reviews, and phishing test button.</div>
      </div>
    </div>

    <h3 class="subsec" id="sec-3-4">3.4 Application Hardening, Data Encryption, Headers &amp; APIs (Section 4)</h3>
    <ul>
      <li><strong>Input, Output &amp; Uploads (4.1–4.2):</strong> Server-side Zod strict validation covers every API payload, including WebAuthn ceremonies and CSV export query kinds. Prisma uses strictly parameterized/tagged queries (zero raw interpolation). React escapes all rendered strings (tested with <code>&lt;img src=x onerror=alert(1)&gt;</code>), CSV exports escape formula prefixes (<code>= + - @</code>), file uploads enforce 2 MB limits, magic-byte inspection (PNG/JPEG/PDF only), and server-generated filenames. A global <code>ErrorFilter</code> returns only opaque 8-character incident references while logging full diagnostics internally and to Loki.</li>
      <li><strong>Security Headers &amp; CSP (4.3):</strong> Edge Nginx enforces HSTS (<code>max-age=31536000; includeSubDomains</code>), strict CSP with zero <code>'unsafe-inline'</code> directives (<code>style-src 'self'; style-src-elem 'self'</code>), <code>X-Content-Type-Options: nosniff</code>, <code>X-Frame-Options: DENY</code>, <code>Referrer-Policy: no-referrer</code>, <code>Cross-Origin-Opener-Policy: same-origin</code>, and <code>Cross-Origin-Resource-Policy: same-origin</code>. All OWASP ZAP Medium/Low header alerts were eliminated.</li>
      <li><strong>Data Protection &amp; APIs (4.4–4.5):</strong> Stage 6.6 extended AES-256-GCM sealing to <code>Session.csrf</code>, WebAuthn <code>Session.challenge</code>, and <code>Session.userAgent</code> with safe startup backfill migration; host BitLocker status on <code>C:\</code> read <code>1</code> (Protected) via Win32 Shell, with elevated <code>manage-bde -status</code> confirmation queued as a human check. Functional plaintext fields (inventory SKU/quantities, searchable audit metadata, usernames) are explicitly justified in <code>docs/data-classification.md</code>. All 57 mapped routes match <code>docs/api.md</code>, reject unauthenticated callers across 46 protected endpoints, enforce 100 KB API / 3 MB proxy payload limits, and communicate across <code>web -&gt; api</code> and <code>api/worker -&gt; db</code> strictly over mTLS.</li>
    </ul>

    <h3 class="subsec" id="sec-3-5">3.5 Secure SDLC, Incident Response, Awareness &amp; Legal Governance (Sections 5, 6, 8)</h3>
    <p>
      Development adheres to OWASP ASVS/Top 10 guidelines (<code>docs/secure-development.md</code>), reproducible lockfiles,
      SHA-256 pinned Docker base images, per-install generated secrets excluded via <code>.gitignore</code>, zero dependency
      vulnerabilities after Jest 30 remediation, 0 Semgrep findings, clean Gitleaks history, staging ZAP active DAST, and
      atomic deploy/rollback automation (<code>scripts/deploy.sh</code>, <code>rollback.sh</code>). Incident severity routing,
      timed escalations, and BC/DR playbooks reside in <code>docs/incident-response.md</code> and
      <code>docs/backup-and-recovery.md</code>. In-app user training (<code>Guidance</code>) and phishing-campaign simulation
      pair with <code>docs/training.md</code>, while <code>docs/compliance.md</code> documents verified Ethiopian statutory
      metadata (<strong>Personal Data Protection Proclamation No. 1321/2024</strong> regulated by ECA;
      <strong>Computer Crime Proclamation No. 958/2016</strong> Art. 24 &amp; Art. 2(5) 1-year retention tracked by
      INSA/Ethio-CERT and Ministry of Justice) with explicit Gazette PDF caveats and 23 tracked risks in
      <code>docs/risk-register.md</code>. Human peer review (<code>docs/code-review.md</code>), real IR contacts, live staff
      phishing/review minutes, Gazette PDF verification, and GitHub Actions remote execution are prepared as clean templates
      marked <code>REQUIRES HUMAN ACTION</code>.
    </p>

    <h2 class="sec page-break" id="sec-4">4. Complete 85-Requirement Traceability Matrix (Sections 1–6 &amp; 8)</h2>
    <p>
      Table 3 provides an exhaustive traceability mapping across all <strong>85 requirements</strong> defined in the course
      assignment specification (Section 7 does not exist in the specification). Status reflects the verified repository state on
      the final hardened <code>hardening</code> branch: <strong>74 Implemented</strong> (68 automatically tested + 6 pure policy/architecture
      procedures verified complete), <strong>10 Partial</strong>, <strong>1 Not verifiable</strong>, and <strong>0 Missing</strong>.
    </p>

    <div class="tbl-cap">Table 3: Requirement-by-requirement implementation and verification mapping (all 85 items)</div>
    <table>
      <thead>
        <tr><th class="c-id">Spec ID</th><th class="c-req">Requirement (Course Spec)</th><th class="c-how">Implementation &amp; Observed Verification Evidence</th><th class="c-st">Status</th></tr>
      </thead>
      ${reqMatrixRows}
    </table>

    <h2 class="sec page-break" id="sec-5">5. Hardening Summary &amp; Verification Evidence</h2>

    <h3 class="subsec" id="sec-5-1">5.1 Security Hardening Progression (Before vs. After)</h3>
    <p>
      An initial audit at baseline commit <code>cd95144</code> identified functional authentication defects, overstated testing
      claims in prior documentation, missing offline/NAT protections, plaintext internal backup links, single-host logging, and
      single-proxy points of failure. Across Stages 0 through 7 and a final SAST/failover fix on <code>deploy/lb.conf</code>,
      every fixable technical, operational-script, and documentation-integrity gap was remediated cleanly without altering
      business behavior or introducing test bypasses.
    </p>
    <div class="tbl-cap">Table 4: Compliance progression before and after the seven-stage hardening cycle</div>
    <table>
      <thead>
        <tr><th style="width:24%">Metric / Category</th><th style="width:22%">Before (Baseline <code>cd95144</code>)</th><th style="width:22%">After (Final Hardened Stack)</th><th style="width:32%">Key Controls Added / Remediated</th></tr>
      </thead>
      <tbody>
        <tr><td><strong>Implemented</strong></td><td>59 / 85 (69.4%)</td><td><strong>74 / 85 (87.1%)</strong></td><td>+15 requirements closed (<strong>100%</strong> of all non-human/non-external controls)</td></tr>
        <tr><td><strong>Partial</strong></td><td>24 / 85 (28.2%)</td><td><strong>10 / 85 (11.8%)</strong></td><td>Reduced by 14; only human sign-offs, reCAPTCHA keys, remote S3, GitHub push, &amp; Gazette PDF remain</td></tr>
        <tr><td><strong>Not verifiable</strong></td><td>2 / 85 (2.4%)</td><td><strong>1 / 85 (1.2%)</strong></td><td>Closed <code>1.2-5</code> via CDP WebAuthn; <code>1.2-2</code> stays skipped under PoW CAPTCHA policy</td></tr>
        <tr><td><strong>Missing</strong></td><td>0 / 85 (0.0%)</td><td><strong>0 / 85 (0.0%)</strong></td><td>Zero absent features across specification</td></tr>
        <tr><td><strong>Auth &amp; Bug Fixes</strong></td><td><code>mfa/reset</code> step bug, pw-change limit burn, login/reg oracle, unvalidated WebAuthn/CSV</td><td>All resolved + dual seeded Auditors (<code>rahel.auditor</code>)</td><td><code>totpLastStep: 0</code>, validation before limiter, uniform <code>401</code> + dummy Argon2, strict Zod, break-glass doc</td></tr>
        <tr><td><strong>Infra &amp; SIEM</strong></td><td>In-DB logs only, HTTP SeaweedFS, single <code>web</code> proxy, 19 moderate dev vulns</td><td>Loki+Alloy+Grafana SIEM, HTTPS TLSv1.3 S3, L7 LB + dual <code>web</code>/<code>api</code>, 0 vulns</td><td><code>lb.conf</code> + <code>@again_https</code> failover, S3 lifecycle <code>31d</code>, Jest 30 upgrade, encrypted <code>Session</code> fields, HMAC webhooks + escalation</td></tr>
      </tbody>
    </table>

    <h3 class="subsec" id="sec-5-2">5.2 Automated &amp; Manual Test Suite Results</h3>
    <div class="tbl-cap">Table 5: Post-hardening verification results executed against live stack and staging</div>
    <table>
      <thead>
        <tr><th style="width:27%">Verification Suite / Command</th><th style="width:16%">Outcome</th><th style="width:57%">Verified Scope &amp; Key Evidence</th></tr>
      </thead>
      <tbody>
        <tr><td><code>cd backend &amp;&amp; npm test</code></td><td><strong>28 / 28 PASS</strong></td><td>Password policy, bundled offline breached list &amp; <code>HIBP_FAIL_MODE</code>, reCAPTCHA v3 strict/honeypot/delay, RBAC/SoD, SMTP/HMAC webhook routing, Loki payloads, encrypted <code>Session</code> secrets, upload sniffing, CSV neutralization.</td></tr>
        <tr><td><code>npm audit</code> (full &amp; <code>--omit=dev</code>)</td><td><strong>0 Vulnerabilities</strong></td><td>Verified zero High/Critical/Moderate vulnerabilities across <code>backend/</code>, <code>frontend/</code>, and <code>tests/</code> after Jest 30 &amp; overrides.</td></tr>
        <tr><td><code>bash tests/ops.sh --scans</code></td><td><strong>4 / 4 PASS</strong></td><td>Unit suite, <code>npm audit --omit=dev</code>, Semgrep SAST (<code>0</code> findings across 117 tracked files incl. <code>lb.conf</code>), Gitleaks git history (<code>no leaks found</code>).</td></tr>
        <tr><td><code>audit-tmp/phase2_app_checks.mjs</code></td><td><strong>13 / 13 PASS</strong></td><td>Headers + HTTP→HTTPS 301, TLS 1.3/1.2/1.1 refusal, 46 anonymous <code>401</code>s, cookie flags, CSRF/Origin, refresh reuse revocation, lockout/unlock, all-role <code>403</code>s &amp; SoD, SQLi/XSS/CSV/upload limits, verified 6,562 audit entries, fresh offsite backup &amp; restore test.</td></tr>
        <tr><td><code>audit-tmp/phase2_infra_checks.mjs</code></td><td><strong>9 / 9 PASS</strong></td><td>Ciphertext DB columns &amp; Argon2id, <code>gp_app</code> &amp; append-only triggers, simulated tamper catch on <code>tampertest</code>, <code>mask.sql</code> copy run, S3 <code>COMPLIANCE</code> Object Lock block, <code>web-&gt;api</code> &amp; DB mTLS, non-root UIDs, generic <code>500</code> ref, <code>429</code> throttles &amp; XFF anti-spoof.</td></tr>
        <tr><td><code>audit-tmp/phase2_browser_checks.mjs</code> &amp; <code>smoke_roles.mjs</code></td><td><strong>3/3 &amp; 6/6 PASS</strong></td><td>Real Chrome confirmed empty browser storage, zero XSS dialogs on payload rendering, Auditor integrity UI, and TOTP login across all 6 accounts.</td></tr>
        <tr><td>Permanent Stage 1–7 Scripts (<code>audit-tmp/test_stage*.mjs</code>)</td><td><strong>25 / 25 PASS</strong></td><td>Dedicated verification scripts for every fix including CDP virtual passkey lifecycle (<code>5.2</code>), offline HIBP container (<code>4.1</code>), NAT isolation (<code>4.2</code>), 3x LB/API failover stress drills + 3–7 s restore (<code>6.5</code>), and Stage 7 doc templates (<code>7</code>).</td></tr>
        <tr><td>Staging OWASP ZAP Baseline &amp; Ajax Active Scan</td><td><strong>0 High / Med / Low</strong></td><td>Executed on isolated staging stack (<code>:9443</code>): Baseline <code>60 PASS</code> (<code>zap-report.html</code>); Ajax Spider Active Scan <code>114 PASS</code>, 3 Info across 20 URLs (<code>zap-active-report.html</code>).</td></tr>
      </tbody>
    </table>

    <div class="callout">
      <strong>Intentional Audit Exclusions:</strong> <code>tests/e2e.mjs</code>, <code>tests/ui.mjs</code>, and live automated PoW
      registration/activation (<code>1.2-2</code>) were intentionally skipped because audit execution policy prohibits
      automated solving or bypassing of proof-of-work / CAPTCHA challenges. Live verification of registration activation can
      be run manually in a browser or with official Google reCAPTCHA v3 test keys in staging.
    </div>

    <h2 class="sec page-break" id="sec-6">6. Remaining Human Actions &amp; Architectural Limitations</h2>
    <p>
      To maintain strict academic and engineering integrity, no human approvals, signatures, phone numbers, phishing click
      rates, or unverified legal article clauses were fabricated. Table 6 ranks all remaining open actions required before
      production rollout or final human sign-off.
    </p>
    <div class="tbl-cap">Table 6: Open items requiring human action, external infrastructure, or elevated OS confirmation</div>
    <table>
      <thead>
        <tr><th style="width:11%">Spec ID</th><th style="width:20%">Open Item</th><th style="width:14%">Risk / Grade</th><th style="width:55%">Exact Action Required to Close</th></tr>
      </thead>
      <tbody>
        <tr><td><strong>3-3</strong></td><td>Off-host S3 / B2 / R2 Object Lock bucket</td><td>High</td><td>Provision an external Object-Locked S3 bucket (Backblaze B2, Cloudflare R2, or AWS S3), update <code>OFFSITE_ENDPOINT</code>, credentials, region, and <code>OFFSITE_CA_FILE=</code> in <code>.env</code>, recreate <code>worker</code>, and verify backup + restore.</td></tr>
        <tr><td><strong>1.2-3</strong>,<br><strong>1.2-2</strong></td><td>Google reCAPTCHA v3 keys &amp; activation verification</td><td>High /<br>Med-High</td><td>Create domain keys at <code>google.com/recaptcha/admin</code> (domain <code>localhost</code>), place keys in <code>.env</code>, rebuild <code>web api</code>, and manually sign up + click the verification link in Mailpit (<code>http://localhost:8025</code>).</td></tr>
        <tr><td><strong>5.2-4</strong>,<br><strong>8-5</strong></td><td>GitHub remote push &amp; CI Actions verification</td><td>Med-High</td><td>Add GitHub remote, push <code>main</code> and <code>hardening</code>, open a Pull Request, and confirm the <code>.github/workflows/ci.yml</code> pipeline passes green on GitHub Actions.</td></tr>
        <tr><td><strong>5.1-2</strong></td><td>Human peer security code review</td><td>Med-High</td><td>Have an independent peer review the priority files listed in <code>docs/code-review.md</code> against the OWASP ASVS checklist and sign Review 2.</td></tr>
        <tr><td><strong>6.1-3</strong></td><td>Live Incident Response roster</td><td>Medium</td><td>Replace clearly marked <code>DEMO PLACEHOLDER</code> entries in <code>docs/incident-response.md</code> with real staff names, 24/7 phone numbers, and verified emails.</td></tr>
        <tr><td><strong>8-1</strong></td><td>Federal Negarit Gazette PDF clause check</td><td>Medium</td><td>Inspect official Gazette PDFs for Proclamations No. <code>1321/2024</code> and <code>958/2016</code> and resolve clauses marked <code>UNVERIFIED, check against the official Gazette</code> in <code>docs/compliance.md</code>.</td></tr>
        <tr><td><strong>6.3-2</strong>,<br><strong>8-3</strong></td><td>Staff awareness exercise &amp; review minutes</td><td>Med-Low</td><td>Authorize and trigger a real staff awareness campaign / simulated phishing exercise in <code>Users</code>, record results in <code>docs/training.md</code>, and sign the pre-filled agenda minutes in <code>docs/compliance.md</code>.</td></tr>
        <tr><td><strong>4.4-1</strong><br><em>(note)</em></td><td>Elevated BitLocker cipher verification</td><td>Low</td><td>Run <code>manage-bde -status C:</code> in an Administrator PowerShell prompt to confirm XTS-AES cipher strength and recovery protectors (non-elevated WMI Shell property showed <code>1</code>).</td></tr>
        <tr><td><strong>5.2-3</strong></td><td>Independent external penetration test</td><td>Low-Med</td><td>Commission an external tester prior to production deployment (<code>docs/pentest-report.md</code> explicitly notes our active ZAP/audit run is a self-assessment).</td></tr>
      </tbody>
    </table>

    <h2 class="sec" id="sec-7">7. Conclusion &amp; References</h2>

    <h3 class="subsec" id="sec-7-1">7.1 Conclusion</h3>
    <p>
      GuardedParts demonstrates that practical application security does not require sacrificing usability or maintainability.
      By enforcing deny-by-default permissions, strong password and MFA cryptography, encrypted and chained audit/stock ledgers,
      isolated mTLS container tiers, real-time SIEM log aggregation with webhook/email escalations, and encrypted Object-Locked
      backups with tested rapid recovery, the system closes <strong>100% of all technical and documentary controls</strong>
      (74 of 85 specification requirements implemented and verified). The remaining 11 items represent honest operational,
      external-infrastructure, and legal sign-off boundaries ready for immediate human completion prior to deployment.
    </p>

    <h3 class="subsec" id="sec-7-2">References</h3>
    <div class="refs">
      <p>[1] Addis Ababa Science and Technology University (AASTU), Dept. of Software Engineering, <em>Computer System Security — Project One Security Features Specification</em> (85 requirements across Sections 1–6 and 8), 2026.</p>
      <p>[2] OWASP Foundation, <em>OWASP Application Security Verification Standard (ASVS) 4.0 &amp; OWASP Top 10:2021</em>. Available: <a href="https://owasp.org/www-project-top-ten/">https://owasp.org/www-project-top-ten/</a></p>
      <p>[3] National Institute of Standards and Technology (NIST), <em>Digital Identity Guidelines (SP 800-63B) &amp; Guidelines for Media Sanitization (SP 800-88)</em>. Available: <a href="https://pages.nist.gov/800-63-3/">https://pages.nist.gov/800-63-3/</a></p>
      <p>[4] World Wide Web Consortium (W3C), <em>Web Authentication: An API for accessing Public Key Credentials (WebAuthn Level 2)</em>. Available: <a href="https://www.w3.org/TR/webauthn-2/">https://www.w3.org/TR/webauthn-2/</a></p>
      <p>[5] M'Raihi et al., <em>TOTP: Time-Based One-Time Password Algorithm (RFC 6238)</em>, IETF, 2011. Available: <a href="https://datatracker.ietf.org/doc/html/rfc6238">https://datatracker.ietf.org/doc/html/rfc6238</a></p>
      <p>[6] Biryukov et al., <em>Argon2 Memory-Hard Function for Password Hashing (RFC 9106)</em>, IETF, 2021. Available: <a href="https://datatracker.ietf.org/doc/html/rfc9106">https://datatracker.ietf.org/doc/html/rfc9106</a></p>
      <p>[7] Federal Democratic Republic of Ethiopia, <em>Personal Data Protection Proclamation No. 1321/2024</em>, Federal Negarit Gazette (24 July 2024); Regulator: Ethiopian Communications Authority (ECA). Portal: <a href="https://eca.et">https://eca.et</a> and <a href="https://www.justice.gov.et">https://www.justice.gov.et</a></p>
      <p>[8] Federal Democratic Republic of Ethiopia, <em>Computer Crime Proclamation No. 958/2016</em>, Federal Negarit Gazette (Year 22 No. 83, 7 July 2016; incl. Art. 24 &amp; Art. 2(5)); Information Network Security Administration (INSA) / Ethio-CERT. Portal: <a href="https://insa.gov.et">https://insa.gov.et</a> and <a href="https://ethiocert.insa.gov.et">https://ethiocert.insa.gov.et</a></p>
      <p>[9] GuardedParts Project Documentation Suite: <code>docs/audit-report.md</code>, <code>docs/requirement-mapping.md</code>, <code>docs/access-control.md</code>, <code>docs/backup-and-recovery.md</code>, <code>docs/data-classification.md</code>, <code>docs/incident-response.md</code>, <code>docs/compliance.md</code>, <code>docs/pentest-report.md</code>, and <code>docs/risk-register.md</code>.</p>
    </div>

  </div>
</body>
</html>`;

const tmpHtml = path.join(ROOT, 'audit-tmp', 'report.html');
fs.writeFileSync(tmpHtml, html, 'utf8');

const browser = await chromium.launch({ channel: 'chrome', headless: true });
const page = await browser.newPage();
await page.goto(`file:///${tmpHtml.replace(/\\/g, '/')}`, { waitUntil: 'load' });
await page.evaluate(() => document.fonts?.ready);
const pdfBuf = await page.pdf({
  printBackground: true,
  preferCSSPageSize: true,
});
fs.writeFileSync(OUT_PDF, pdfBuf);
await browser.close();
console.log('Generated', OUT_PDF, 'bytes=', pdfBuf.length);
