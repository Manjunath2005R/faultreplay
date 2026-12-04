import { createHash } from 'node:crypto';

const styles = `
  :root { color-scheme: dark; font: 15px/1.55 system-ui, sans-serif; color: #eef3f8; background: #101519;
    --surface: #192125; --line: #344348; --text-muted: #a7b8bc; --accent: #a8efce; --fail: #ffb2a6; }
  * { box-sizing: border-box; }
  body { margin: 0; }
  header, main { width: min(100% - 2.5rem, 1080px); margin: auto; }
  header { padding: 3rem 0 1.6rem; }
  h1, h2, p { margin: 0; }
  h1 { font-size: clamp(2rem, 5vw, 3.5rem); line-height: 1.15; letter-spacing: -.045em; }
  h2 { font-size: 1.1rem; letter-spacing: -.015em; }
  header p { margin-top: .65rem; color: var(--text-muted); }
  form, section { background: var(--surface); border: 1px solid var(--line); border-radius: .8rem; padding: 1.25rem; }
  form { display: grid; grid-template-columns: 2fr 1fr 1.05fr .8fr auto; gap: .85rem; align-items: end; }
  label { display: grid; gap: .35rem; color: var(--text-muted); min-width: 0; }
  select, input, button, textarea { font: inherit; border-radius: .4rem; }
  select, input, textarea { border: 1px solid var(--line); color: inherit; background: #101619; width: 100%; }
  select, input, button { min-height: 2.7rem; padding: .45rem .65rem; }
  button { border: 1px solid transparent; background: var(--accent); color: #10231b; font-weight: 650; cursor: pointer; }
  button:disabled, input:disabled { opacity: .55; cursor: default; }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
  #message { min-height: 2.7rem; padding: .55rem .1rem; color: var(--text-muted); }
  #message[data-tone="error"] { color: var(--fail); }
  #results { display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr); gap: 1rem; padding-bottom: 2.5rem; }
  [hidden] { display: none !important; }
  .artifacts { grid-column: 1 / -1; }
  .summary, #contract { display: grid; gap: .45rem; margin-top: .6rem; color: var(--text-muted); }
  .summary p:first-child { font-size: 1.4rem; font-weight: 700; text-transform: uppercase; }
  .summary[data-verdict="pass"] p:first-child { color: var(--accent); }
  .summary[data-verdict="fail"] p:first-child, .summary[data-verdict="error"] p:first-child { color: var(--fail); }
  .contract-heading { margin-top: 1.15rem; }
  .table { overflow: auto; }
  table { width: 100%; margin-top: .6rem; border-collapse: collapse; text-align: left; white-space: nowrap; }
  th, td { padding: .6rem .45rem; border-bottom: 1px solid var(--line); }
  th { font-weight: 500; color: var(--text-muted); }
  td { font: .88rem ui-monospace, monospace; }
  details { border-bottom: 1px solid var(--line); padding: .75rem 0; }
  details:last-child { border: 0; padding-bottom: 0; }
  summary { cursor: pointer; }
  textarea { display: block; min-height: 13rem; margin-top: .65rem; padding: .85rem; resize: vertical;
    font: .85rem/1.5 ui-monospace, monospace; }
  details button { margin-top: .65rem; min-height: 2.25rem; border-color: var(--line); background: transparent; color: var(--accent); }
  @media (max-width: 840px) { form { grid-template-columns: 1fr 1fr; } }
  @media (max-width: 620px) { #results { grid-template-columns: 1fr; } header { padding-top: 2rem; }
    form { grid-template-columns: 1fr; } }
`;

const script = String.raw`
  const byId = (id) => document.getElementById(id);
  const scenario = byId('scenario');
  const mode = byId('mode');
  const seed = byId('seed');
  const message = byId('message');
  const results = byId('results');
  const run = byId('run');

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

  function render(data) {
    const rows = byId('attempts');
    rows.replaceChildren();
    for (const attempt of data.attempts) {
      const row = rows.insertRow();
      const duration = (attempt.endTimeMs - attempt.startTimeMs).toFixed(1) + ' ms';
      for (const value of [attempt.sequence + 1, attempt.eventId, attempt.status ?? attempt.failureReason, duration]) {
        row.insertCell().textContent = value;
      }
    }
    const summary = byId('invariant');
    summary.replaceChildren();
    const invariant = data.invariants[0];
    summary.dataset.verdict = invariant.verdict;
    line(summary, invariant.verdict);
    line(summary, 'Expected ' + JSON.stringify(invariant.expected) + ' · Actual ' + JSON.stringify(invariant.actual));
    if (invariant.reason) line(summary, invariant.reason);

    const contract = byId('contract');
    contract.replaceChildren();
    const diff = data.contractDiff;
    byId('contract-section').hidden = !diff;
    if (diff) {
      if (diff.status) {
        line(contract, 'HTTP expected ' + diff.status.expected + ' · Actual ' + (diff.status.actual ?? 'unavailable'));
      } else line(contract, 'HTTP status matches');
      if (!diff.diffs.length) line(contract, 'No JSON shape differences');
      for (const change of diff.diffs) line(contract, (change.pointer || '/') + ' · ' + change.reason);
    }
    for (const [name, source] of Object.entries(data.repro)) byId(name).value = source;
    for (const button of document.querySelectorAll('[data-copy]')) button.textContent = 'Copy';
    results.hidden = false;
  }

  byId('experiment').addEventListener('submit', async (event) => {
    event.preventDefault();
    run.disabled = true;
    results.hidden = true;
    message.dataset.tone = '';
    message.textContent = 'Running experiment…';
    const input = { scenario: scenario.value, receiver: byId('receiver').value, mode: mode.value };
    if (!seed.disabled) input.seed = seed.valueAsNumber;
    try {
      const response = await fetch('/api/run', { method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify(input) });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error);
      render(data);
      const schedule = data.seed === null ? '' : ' · Seed ' + data.seed;
      message.textContent = data.attempts.length + ' deliveries · ' + data.receiver + ' receiver' + schedule;
    } catch (error) {
      message.dataset.tone = 'error';
      message.textContent = error.message || 'Experiment could not run';
    } finally {
      run.disabled = false;
    }
  });

  for (const button of document.querySelectorAll('[data-copy]')) {
    button.addEventListener('click', async () => {
      const field = byId(button.dataset.copy);
      try {
        await navigator.clipboard.writeText(field.value);
        button.textContent = 'Copied';
      } catch {
        field.focus();
        field.select();
        button.textContent = document.execCommand('copy') ? 'Copied' : 'Selected for copying';
      }
    });
  }
`;

function hash(source: string): string {
  return "'sha256-" + createHash('sha256').update(source).digest('base64') + "'";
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
    <h1>FaultReplay Sandbox</h1>
    <p>Replay signed webhook deliveries and verify the receiver’s business state.</p>
  </header>
  <main>
    <form id="experiment">
      <label>Scenario <select id="scenario">
        <option value="duplicate-delivery">Duplicate Delivery Idempotency</option>
        <option value="out-of-order">Out-of-Order Delivery</option>
        <option value="signature-timestamp">Signature &amp; Timestamp Skew Check</option>
      </select></label>
      <label>Receiver <select id="receiver"><option value="buggy">Buggy</option><option value="fixed">Fixed</option></select></label>
      <label>Replay mode <select id="mode">
        <option value="sequential">Sequential</option><option value="concurrent">Concurrent</option>
        <option value="scheduled">Scheduled</option>
      </select></label>
      <label>Seed <input id="seed" type="number" min="0" max="4294967295" step="1" value="42" required></label>
      <button id="run" type="submit">Run experiment</button>
    </form>
    <p id="message" role="status"></p>
    <div id="results" hidden>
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
          <h2 class="contract-heading">Contract Diff</h2><div id="contract"></div>
        </div>
      </section>
      <section class="artifacts">
        <h2>Exported Repro Artifacts</h2>
        <details><summary>Node test</summary><textarea id="nodeTest" aria-label="Node test" readonly spellcheck="false"></textarea>
          <button type="button" data-copy="nodeTest" aria-label="Copy Node test">Copy</button></details>
        <details><summary>POSIX shell / cURL script</summary><textarea id="curl" aria-label="POSIX shell and cURL script" readonly spellcheck="false"></textarea>
          <button type="button" data-copy="curl" aria-label="Copy POSIX shell and cURL script">Copy</button></details>
        <details><summary>Markdown Agent Fix Brief</summary><textarea id="agentFixBriefMarkdown" aria-label="Markdown Agent Fix Brief" readonly spellcheck="false"></textarea>
          <button type="button" data-copy="agentFixBriefMarkdown" aria-label="Copy Markdown Agent Fix Brief">Copy</button></details>
      </section>
    </div>
  </main>
  <script>${script}</script>
</body>
</html>`;
