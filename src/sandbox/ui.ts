import { createHash } from 'node:crypto';

const styles = `
  :root { color-scheme: dark; font: 15px/1.55 system-ui, sans-serif; color: #eef3f8; background: #101519;
    --surface: #192125; --line: #344348; --muted: #a7b8bc; --accent: #a8efce; --fail: #ffb2a6; }
  * { box-sizing: border-box; }
  body { margin: 0; }
  header, main { width: min(100% - 2rem, 1080px); margin: auto; }
  header { padding: 1.6rem 0 1rem; }
  h1, h2, h3, p { margin: 0; }
  h1 { font-size: clamp(2rem, 5vw, 3.5rem); line-height: 1.15; letter-spacing: -.045em; }
  h2 { font-size: 1.15rem; }
  h3 { font-size: 1rem; margin-bottom: .4rem; }
  header p { margin-top: .5rem; color: var(--muted); }
  form, section { background: var(--surface); border: 1px solid var(--line); border-radius: .8rem; padding: 1rem; }
  form { display: grid; grid-template-columns: 2fr 1fr 1fr .8fr; gap: .75rem; align-items: end; }
  label { display: grid; gap: .3rem; color: var(--muted); min-width: 0; }
  select, input, button, textarea { font: inherit; border-radius: .4rem; }
  select, input, textarea { border: 1px solid var(--line); color: inherit; background: #101619; width: 100%; }
  select, input, button { min-height: 2.7rem; padding: .4rem .65rem; }
  button { border: 1px solid var(--line); background: #101619; color: var(--accent); font-weight: 650; cursor: pointer; }
  #compare { background: var(--accent); color: #10231b; border-color: transparent; }
  button:disabled, input:disabled { opacity: .55; cursor: default; }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
  .actions { display: flex; flex-wrap: wrap; gap: .55rem; align-items: center; }
  .form-actions { grid-column: 1 / -1; }
  #message { min-height: 2.5rem; padding: .45rem .1rem; color: var(--muted); }
  #message[data-tone="error"] { color: var(--fail); }
  #results { padding-bottom: 2rem; }
  .result-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .85rem; margin-bottom: .85rem; }
  [hidden] { display: none !important; }
  .summary, .contract { display: grid; gap: .3rem; margin-top: .4rem; color: var(--muted); overflow-wrap: anywhere; }
  .summary p:first-child { font-size: 1.2rem; font-weight: 700; }
  .summary[data-verdict="pass"] p:first-child { color: var(--accent); }
  .summary[data-verdict="fail"] p:first-child, .summary[data-verdict="error"] p:first-child { color: var(--fail); }
  .comparison-card:has(.summary[data-verdict="fail"]) { background: #282023; border-color: #93534b; }
  .comparison-card:has(.summary[data-verdict="pass"]) { background: #172723; border-color: #4a7f69; }
  .delivery-badge { display: inline-block; margin: .45rem 0 .25rem; padding: .25rem .55rem;
    background: #101619; border: 1px solid var(--line); border-radius: .4rem; font-weight: 650; }
  .contract-heading { margin-top: .75rem; }
  .table { overflow: auto; }
  table { width: 100%; margin-top: .5rem; border-collapse: collapse; text-align: left; white-space: nowrap; }
  th, td { padding: .5rem .4rem; border-bottom: 1px solid var(--line); }
  th { font-weight: 500; color: var(--muted); }
  td { font: .88rem ui-monospace, monospace; }
  .artifact { border-bottom: 1px solid var(--line); padding: .65rem 0; }
  .artifact:last-child { border: 0; padding-bottom: 0; }
  details { margin-top: .45rem; }
  summary { cursor: pointer; }
  .copy-status { color: var(--muted); }
  textarea { display: block; min-height: 12rem; margin-top: .45rem; padding: .75rem; resize: vertical;
    font: .85rem/1.5 ui-monospace, monospace; }
  @media (max-width: 700px) { form { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .scenario-field { grid-column: 1 / -1; } }
  @media (max-width: 620px) { .result-grid { grid-template-columns: 1fr; } }
`;

const script = `
  const byId = (id) => document.getElementById(id);
  const scenario = byId('scenario');
  const mode = byId('mode');
  const seed = byId('seed');
  const message = byId('message');
  const results = byId('results');
  const run = byId('run');
  const compare = byId('compare');

  function syncMode(reset) {
    const ordered = scenario.value === 'out-of-order';
    if (reset) mode.value = ordered ? 'scheduled' : scenario.value === 'duplicate-delivery' ? 'concurrent' : 'sequential';
    mode.disabled = ordered;
    seed.disabled = mode.value !== 'scheduled';
  }
  scenario.addEventListener('change', () => syncMode(true));
  mode.addEventListener('change', () => syncMode(false));
  syncMode(true);

  function line(parent, value) {
    const element = document.createElement('p');
    element.textContent = value;
    parent.append(element);
  }

  function renderInvariant(summary, invariant) {
    summary.replaceChildren();
    summary.dataset.verdict = invariant.verdict;
    const labels = { pass: 'PASSED', fail: 'FAILED', error: 'ERROR' };
    line(summary, labels[invariant.verdict] + ' Business Invariant');
    const expected = JSON.stringify(invariant.expected);
    const actual = JSON.stringify(invariant.actual) ?? 'unavailable';
    line(summary, invariant.verdict === 'pass' ? 'Expected = Actual · ' + actual :
      'Expected ' + expected + ' · Actual ' + actual);
    if (invariant.reason) line(summary, invariant.reason);
  }

  function renderContract(section, diff) {
    section.hidden = !diff;
    const contract = section.querySelector('.contract');
    contract.replaceChildren();
    if (!diff) return;
    if (diff.status) {
      line(contract, 'HTTP expected ' + diff.status.expected + ' · Actual ' + (diff.status.actual ?? 'unavailable'));
    } else line(contract, 'HTTP status matches');
    if (!diff.diffs.length) line(contract, 'No JSON shape differences');
    for (const change of diff.diffs) line(contract, (change.pointer || '/') + ' · ' + change.reason);
  }

  function renderSingle(data) {
    const rows = byId('attempts');
    rows.replaceChildren();
    for (const attempt of data.attempts) {
      const row = rows.insertRow();
      const duration = (attempt.endTimeMs - attempt.startTimeMs).toFixed(1) + ' ms';
      for (const value of [attempt.sequence + 1, attempt.eventId, attempt.status ?? attempt.failureReason, duration]) {
        row.insertCell().textContent = value;
      }
    }
    renderInvariant(byId('invariant'), data.invariants[0]);
    renderContract(byId('contract-section'), data.contractDiff);
  }

  function renderComparison(data) {
    for (const receiver of ['buggy', 'fixed']) {
      const result = data[receiver];
      const card = byId(receiver);
      const counts = Object.entries(result.statusCounts);
      const badges = counts.map(([status, count]) => count + '× HTTP ' + status);
      const failures = result.attempts.length - counts.reduce((sum, [, count]) => sum + count, 0);
      if (failures) badges.push(failures + ' without HTTP response');
      const looksOk = receiver === 'buggy' && !failures && counts.every(([status]) => status >= 200 && status < 300);
      card.querySelector('.delivery-badge').textContent = badges.join(' · ') + (looksOk ? ' — Looks OK' : '');
      renderInvariant(card.querySelector('.summary'), result.invariants[0]);
      renderContract(card.querySelector('.contract-section'), result.contractDiff);
    }
  }

  async function execute(isCompare) {
    run.disabled = compare.disabled = true;
    results.hidden = true;
    message.dataset.tone = '';
    message.textContent = isCompare ? 'Comparing receivers…' : 'Running experiment…';
    const input = isCompare ? { scenario: scenario.value, deliveryMode: mode.value } :
      { scenario: scenario.value, receiver: byId('receiver').value, mode: mode.value };
    if (!isCompare && !seed.disabled) input.seed = seed.valueAsNumber;
    try {
      const response = await fetch(isCompare ? '/api/compare' : '/api/run', {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error);
      if (isCompare) renderComparison(data);
      else renderSingle(data);
      const result = isCompare ? data.buggy : data;
      for (const [name, source] of Object.entries(result.repro)) byId(name).value = source;
      byId('artifact-heading').textContent = isCompare ? 'Buggy Receiver Repro Artifacts' : 'Exported Repro Artifacts';
      byId('comparison-results').hidden = !isCompare;
      byId('single-result').hidden = isCompare;
      results.hidden = false;
      const schedule = result.seed === null ? '' : ' · Seed ' + result.seed;
      message.textContent = (isCompare ? result.attempts.length + ' signed deliveries per receiver' :
        result.attempts.length + ' deliveries · ' + result.receiver + ' receiver') + schedule;
    } catch (error) {
      message.dataset.tone = 'error';
      message.textContent = error.message || 'Experiment could not run';
    } finally {
      run.disabled = compare.disabled = false;
    }
  }

  byId('experiment').addEventListener('submit', (event) => {
    event.preventDefault();
    if (!run.disabled) void execute(false);
  });
  compare.addEventListener('click', () => void execute(true));

  for (const button of document.querySelectorAll('[data-copy]')) {
    const field = byId(button.dataset.copy);
    const status = button.parentElement.querySelector('.copy-status');
    let resetFeedback;
    button.addEventListener('click', async () => {
      status.textContent = '';
      try {
        await navigator.clipboard.writeText(field.value);
        button.textContent = 'Copied';
      } catch {
        button.textContent = 'Copy';
        field.closest('details').open = true;
        field.focus();
        field.select();
        status.textContent = 'Clipboard unavailable. Press Ctrl+C or ⌘C to copy.';
      }
      clearTimeout(resetFeedback);
      resetFeedback = setTimeout(() => {
        button.textContent = 'Copy';
        status.textContent = '';
      }, 2500);
    });
  }
  for (const button of document.querySelectorAll('[data-download]')) {
    button.addEventListener('click', () => {
      const url = URL.createObjectURL(new Blob([byId(button.dataset.download).value], { type: 'text/plain;charset=utf-8' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = button.dataset.filename;
      try {
        link.click();
      } finally {
        URL.revokeObjectURL(url);
      }
    });
  }
`;

function hash(source: string): string {
  return "'sha256-" + createHash('sha256').update(source).digest('base64') + "'";
}

function comparisonCard(receiver: string, title: string) {
  return `<section id="${receiver}" class="comparison-card">
        <h2>${title}</h2>
        <p class="delivery-badge"></p>
        <div class="summary"></div>
        <div class="contract-section" hidden>
          <h3 class="contract-heading">Contract Diff</h3><div class="contract"></div>
        </div>
      </section>`;
}

function artifact(id: string, title: string, filename: string) {
  return `<div class="artifact">
        <h3>${title}</h3>
        <div class="actions">
          <button type="button" data-copy="${id}" aria-label="Copy ${title}">Copy</button>
          <button type="button" data-download="${id}" data-filename="${filename}" aria-label="Download ${title}">Download</button>
          <span class="copy-status" role="status"></span>
        </div>
        <details><summary>Preview</summary><textarea id="${id}" aria-label="${title}" readonly spellcheck="false"></textarea></details>
      </div>`;
}

export const sandboxCsp = ["default-src 'none'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'",
  "connect-src 'self'", 'style-src ' + hash(styles), 'script-src ' + hash(script)].join('; ');

export const sandboxHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>FaultReplay Sandbox</title>
  <style>${styles}</style>
</head>
<body>
  <header>
    <h1>When 200 OK lies</h1>
    <p>FaultReplay Sandbox · Replay signed webhooks and see how successful deliveries can corrupt business state.</p>
  </header>
  <main>
    <form id="experiment">
      <div class="actions form-actions">
        <button id="compare" type="button">Compare Buggy vs. Fixed</button>
        <button id="run" type="submit">Run experiment</button>
      </div>
      <label class="scenario-field">Scenario <select id="scenario">
        <option value="duplicate-delivery">Duplicate Delivery Idempotency</option>
        <option value="out-of-order">Out-of-Order Delivery</option>
        <option value="signature-timestamp">Signature &amp; Timestamp Skew Check</option>
      </select></label>
      <label>Single-run receiver <select id="receiver"><option value="buggy">Buggy</option><option value="fixed">Fixed</option></select></label>
      <label>Replay mode <select id="mode">
        <option value="sequential">Sequential</option><option value="concurrent">Concurrent</option>
        <option value="scheduled">Scheduled</option>
      </select></label>
      <label>Single-run seed <input id="seed" type="number" min="0" max="4294967295" step="1" value="42" required></label>
    </form>
    <p id="message" role="status"></p>
    <div id="results" hidden>
      <div id="comparison-results" class="result-grid" hidden>
        ${comparisonCard('buggy', 'Buggy Receiver')}
        ${comparisonCard('fixed', 'Fixed Receiver')}
      </div>
      <div id="single-result" class="result-grid" hidden>
        <section>
          <h2>HTTP deliveries</h2>
          <div class="table"><table>
            <thead><tr><th scope="col">Delivery</th><th scope="col">Event ID</th><th scope="col">HTTP</th><th scope="col">Duration</th></tr></thead>
            <tbody id="attempts"></tbody>
          </table></div>
        </section>
        <section>
          <h2>Business Invariant Verdict</h2>
          <div id="invariant" class="summary"></div>
          <div id="contract-section" hidden>
            <h3 class="contract-heading">Contract Diff</h3><div class="contract"></div>
          </div>
        </section>
      </div>
      <section>
        <h2 id="artifact-heading">Exported Repro Artifacts</h2>
        ${artifact('nodeTest', 'Node test', 'faultreplay-repro.test.mjs')}
        ${artifact('curl', 'POSIX shell / cURL script', 'faultreplay-repro.sh')}
        ${artifact('agentFixBriefMarkdown', 'Markdown Agent Fix Brief', 'faultreplay-fix-brief.md')}
      </section>
    </div>
  </main>
  <script>${script}</script>
</body>
</html>`;
