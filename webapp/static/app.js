// Front end for the pwguess website. Plain JS, no libraries.

const COLORS = { baseline: '#E69F00', pcfg: '#0072B2', targeted: '#009E73', brute: '#888888' };

const FIGURES = {
  'fig1_guessing_curve.png': ['Guessing curve (H1)', 'Percent of the test set cracked as the number of guesses goes up. The two are about even until around 100k guesses, then the PCFG keeps climbing while the rules run out of good guesses.'],
  'fig2_crackrate_bar.png': ['Crack rate at 1M guesses (H1)', 'Crack rate at the full budget with 95% bootstrap confidence intervals. The intervals do not overlap.'],
  'fig3_unique_cracks.png': ['Unique cracks', 'How many passwords only the PCFG got, only the baseline got, or both got. Most of the PCFG win comes from passwords the rules never reach.'],
  'fig4_guessrank_box.png': ['Guess ranks on shared cracks (H2)', 'For passwords both methods cracked, how many guesses each one needed. The baseline is a little faster here, so H2 is not supported as written.'],
  'fig5_targeted.png': ['Targeted attack (H3)', 'With a hint for the user, the targeted model cracks more passwords in a few hundred guesses than the generic attacks do in 5 million.'],
};

let ready = false;
let compareLoaded = false;
let figureSet = 'phpbb';

// ---------- helpers ----------

function $(id) { return document.getElementById(id); }

function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function fmtNum(n) {
  if (n === null || n === undefined) return '-';
  if (n >= 1e15) return n.toExponential(2).replace('e+', ' x 10^');
  return Math.round(n).toLocaleString();
}

function fmtPct(x) {
  if (x === null || x === undefined) return '-';
  return (x * 100).toFixed(x < 0.01 ? 2 : 1) + '%';
}

function fmtTime(sec) {
  if (sec < 1e-3) return 'instantly';
  if (sec < 1) return 'under a second';
  const units = [['year', 31557600], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];
  const years = sec / 31557600;
  if (years >= 1e6) return years.toExponential(1).replace('e+', ' x 10^') + ' years';
  for (const [name, size] of units) {
    if (sec >= size) {
      const v = sec / size;
      const shown = v < 10 ? v.toFixed(1) : Math.round(v).toLocaleString();
      return `${shown} ${name}${shown === '1.0' ? '' : 's'}`;
    }
  }
  return sec.toFixed(1) + ' seconds';
}

function testLabel(name) {
  return { phpbb: 'phpBB', myspace: 'MySpace', phpbb_sample: 'phpBB sample' }[name] || esc(name);
}

async function getJson(url, opts) {
  const r = await fetch(url, opts);
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

// ---------- tabs ----------

document.querySelectorAll('.tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('.panel').forEach(p => p.classList.add('hidden'));
    $(btn.dataset.tab).classList.remove('hidden');
    if (btn.dataset.tab === 'compare') loadCompare();
    if (btn.dataset.tab === 'graphs') loadFigures();
  });
});

// ---------- waiting for the models ----------

async function pollStatus() {
  try {
    const s = await getJson('/api/status');
    $('loadStep').textContent = s.error ? 'error: ' + s.error : s.step;
    if (s.ready) {
      ready = true;
      $('loading').classList.add('hidden');
      $('checkBtn').disabled = false;
      if (s.targetedBudget && !$('budget').value) $('budget').value = s.targetedBudget;
      if (s.mode === 'sample') $('sampleNote').classList.remove('hidden');
      if (!$('compare').classList.contains('hidden')) loadCompare();
      return;
    }
  } catch (e) {
    $('loadStep').textContent = 'waiting for the server...';
  }
  setTimeout(pollStatus, 1000);
}

// ---------- test a password ----------

$('checkForm').addEventListener('submit', e => {
  e.preventDefault();
  runCheck();
});

document.querySelectorAll('.examples a').forEach(a => {
  a.addEventListener('click', e => {
    e.preventDefault();
    $('pw').value = a.dataset.pw;
    $('hint').value = a.dataset.hint || '';
    if (ready) runCheck();
  });
});

async function runCheck() {
  const pw = $('pw').value;
  if (!pw) return;
  $('result').innerHTML = '<div class="card">Checking...</div>';
  try {
    const r = await getJson('/api/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: pw, hint: $('hint').value, targetedBudget: $('budget').value }),
    });
    showResult(r);
  } catch (e) {
    $('result').innerHTML = `<div class="card">Error: ${esc(e.message)}</div>`;
  }
}

function timesTable(times) {
  if (!times) return '';
  let rows = times.map(t => `<tr><td>${esc(t.setup)}</td><td class="num">${fmtTime(t.seconds)}</td></tr>`).join('');
  return `<table><tr><th>Attacker hardware</th><th class="num">Time to reach it</th></tr>${rows}</table>`;
}

function summaryLine(r) {
  const pw = `<code>${esc(r.password)}</code>`;
  if (!r.winner) {
    return `None of the attacks would guess ${pw}. A brute force over its characters would need about ${fmtNum(r.bruteForce.guesses / 2)} guesses on average.`;
  }
  const inBudget = r.winner.rank <= r.budget;
  let s = `${pw} gets guessed first by the <b>${esc(r.winner.method)}</b> attack at guess #${fmtNum(r.winner.rank)}.`;
  if (inBudget) {
    s += ` That is inside our ${fmtNum(r.budget)} guess budget, so in our experiment it would be cracked.`;
  } else {
    s += ` That is past our ${fmtNum(r.budget)} guess budget, but a real attacker with a GPU could still get there.`;
  }
  return s;
}

function baselineCard(b, budget) {
  let body;
  if (!b.found) {
    body = `<div class="big">Never</div>
      <p class="verdict no">Not in the baseline's guess list at all</p>
      <p class="small">The list is every rule on every dictionary word, ${fmtNum(b.listSize)} guesses in total. This password isn't any of them, so the baseline can't crack it no matter how long it runs.</p>`;
  } else {
    body = `<div class="big">#${fmtNum(b.rank)} <span class="tag exact">exact</span></div>
      <p class="verdict ${b.inBudget ? 'yes' : 'no'}">${b.inBudget ? 'Cracked within the budget' : 'Past the budget'}</p>
      <p>How: dictionary word <code>${esc(b.word)}</code>, then rule <code>${esc(b.rule)}</code> (${esc(b.ruleText)}).</p>
      <p class="small">By this many guesses the baseline had cracked ${fmtPct(b.pctTest)} of the test set.</p>
      ${timesTable(b.times)}`;
  }
  return `<div class="card method baseline"><h2>Baseline (rules)</h2>${body}<p class="small">Exact guess number.</p></div>`;
}

function pcfgCard(p, budget) {
  let pieces = p.parts.map(x => {
    if (x.p === null) return `<div class="piece missing"><code>${esc(x.piece)}</code> ${x.type}<br>never seen</div>`;
    return `<div class="piece"><code>${esc(x.piece)}</code> ${x.type}<br>#${fmtNum(x.rank)}, p=${x.p.toPrecision(2)}</div>`;
  }).join('');
  let how = `<p>Structure <code>${esc(p.structure)}</code>` +
    (p.structureRank ? ` (#${p.structureRank} of ${fmtNum(p.numStructures)}, p=${p.structureP.toPrecision(2)})` : '') +
    `</p><div class="pieces">${pieces}</div>`;

  let body;
  if (!p.found) {
    body = `<div class="big">Never</div>
      <p class="verdict no">The PCFG can't make this password</p>
      <p class="small">Reason: ${esc(p.reason)}.</p>${how}`;
  } else {
    body = `<div class="big">${p.exact ? '' : '~'}#${fmtNum(p.rank)} ${p.exact ? '<span class="tag exact">exact</span>' : '<span class="tag est">estimated</span>'}</div>
      <p class="verdict ${p.inBudget ? 'yes' : 'no'}">${p.inBudget ? 'Cracked within the budget' : 'Past the budget'}</p>
      ${how}
      <p class="small">Probability under the model: ${p.probability.toPrecision(3)}.
      ${p.inBudget ? `By this many guesses the PCFG had cracked ${fmtPct(p.pctTest)} of the test set.` : ''}</p>
      ${timesTable(p.times)}`;
  }
  let note = p.found && !p.exact
    ? 'Estimated guess number (Monte Carlo, past the first ' + fmtNum(budget) + ' guesses).'
    : 'Exact guess number.';
  return `<div class="card method pcfg"><h2>PCFG (learned)</h2>${body}<p class="small">${note}</p></div>`;
}

function targetedCard(t) {
  if (!t) {
    return `<div class="card method targeted"><h2>Targeted (learned + hint)</h2>
      <p>Type a hint above (like a name or a word the person likes) to see how fast the targeted model guesses the password from it.</p></div>`;
  }
  let list = t.firstGuesses.map(g => `<li>${esc(g)}</li>`).join('');
  let body = t.rank
    ? `<div class="big">#${fmtNum(t.rank)} <span class="tag exact">exact</span></div><p class="verdict yes">Cracked from the hint</p>${timesTable(t.times)}`
    : `<div class="big">Not in ${fmtNum(t.budget)}</div><p class="verdict no">Not one of the first ${fmtNum(t.budget)} variations of "${esc(t.hint)}"</p>`;
  return `<div class="card method targeted"><h2>Targeted (learned + hint)</h2>${body}
    <h3>First guesses from "${esc(t.hint)}"</h3><ol class="guessList">${list}</ol></div>`;
}

function showResult(r) {
  const info = r.info;
  const bf = r.bruteForce;
  let html = `<div class="summaryLine">${summaryLine(r)}</div>`;

  html += `<div class="card"><h2>Password characteristics</h2>
    <div class="stats">
      <div><b>${info.length}</b>characters</div>
      <div><b>${info.lower}</b>lowercase</div>
      <div><b>${info.upper}</b>uppercase</div>
      <div><b>${info.digits}</b>digits</div>
      <div><b>${info.symbols}</b>symbols</div>
      <div><b>${esc(info.structure)}</b>structure (L/D/S runs)</div>
      <div><b>${bf.bits.toFixed(1)} bits</b>brute force strength</div>
    </div>
    <p class="small">Brute force strength assumes every character is random from a ${bf.charset} character set. Real people don't pick that way, which is why the attacks below are much faster.</p>
  </div>`;

  html += `<div class="card"><h2>Guesses needed (log scale)</h2>${guessChart(r)}
    <p class="small">Exact means we know the real guess number because we made those guesses (every baseline guess, the first ${fmtNum(r.budget)} PCFG guesses${r.targeted ? `, and the ${fmtNum(r.targeted.budget)} targeted guesses` : ''}). Estimated means the PCFG would get there past ${fmtNum(r.budget)} guesses, so we estimate it with Monte Carlo sampling instead of running it.</p></div>`;
  html += `<div class="grid3">${baselineCard(r.baseline, r.budget)}${pcfgCard(r.pcfg, r.budget)}${targetedCard(r.targeted)}</div>`;
  html += `<div class="card"><h2>Compared to brute force</h2>
    <p>Trying every combination would take about ${fmtNum(bf.guesses / 2)} guesses on average:</p>${timesTable(bf.times)}</div>`;
  $('result').innerHTML = html;
}

// horizontal bars on a log scale, one per method
function guessChart(r) {
  const bars = [];
  // 4th value: exact or estimated, shown next to the number
  bars.push(['Baseline (rules)', r.baseline.found ? r.baseline.rank : null, COLORS.baseline, 'exact']);
  bars.push(['PCFG (learned)', r.pcfg.found ? r.pcfg.rank : null, COLORS.pcfg, r.pcfg.exact ? 'exact' : 'estimated']);
  if (r.targeted) bars.push(['Targeted (hint)', r.targeted.rank, COLORS.targeted, 'exact']);
  bars.push(['Brute force (avg)', r.bruteForce.guesses / 2, COLORS.brute, '']);

  const maxExp = Math.max(7, Math.ceil(Math.log10(Math.max(...bars.map(b => b[1] || 1)))));
  const W = 900, left = 150, right = 110, rowH = 34, top = 10;
  const H = top + bars.length * rowH + 30;
  const x = v => left + (Math.log10(Math.max(v, 1)) / maxExp) * (W - left - right);

  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%">`;
  // budget line
  const bx = x(r.budget);
  svg += `<line x1="${bx}" y1="${top - 4}" x2="${bx}" y2="${H - 26}" stroke="#b3261e" stroke-dasharray="4 3"/>`;
  svg += `<text x="${bx + 4}" y="${H - 30}" font-size="11" fill="#b3261e">budget ${fmtNum(r.budget)}</text>`;
  bars.forEach((b, i) => {
    const y = top + i * rowH;
    svg += `<text x="${left - 8}" y="${y + 18}" text-anchor="end" font-size="13">${b[0]}</text>`;
    if (b[1]) {
      svg += `<rect x="${left}" y="${y + 5}" width="${Math.max(x(b[1]) - left, 2)}" height="18" fill="${b[2]}" rx="2"/>`;
      svg += `<text x="${x(b[1]) + 6}" y="${y + 18}" font-size="12">${fmtNum(b[1])}${b[3] ? ' (' + b[3] + ')' : ''}</text>`;
    } else {
      svg += `<text x="${left + 4}" y="${y + 18}" font-size="12" fill="#5b6475">never guessed</text>`;
    }
  });
  // axis
  const axisY = H - 18;
  svg += `<line x1="${left}" y1="${axisY - 6}" x2="${W - right}" y2="${axisY - 6}" stroke="#ccc"/>`;
  const step = maxExp > 14 ? 3 : (maxExp > 9 ? 2 : 1);
  for (let e = 0; e <= maxExp; e += step) {
    svg += `<text x="${x(10 ** e)}" y="${axisY + 8}" font-size="11" text-anchor="middle" fill="#5b6475">10^${e}</text>`;
  }
  return svg + '</svg>';
}

// ---------- rules vs model ----------

async function loadCompare() {
  if (compareLoaded || !ready) return;
  try {
    const c = await getJson('/api/compare');
    compareLoaded = true;
    showCompare(c);
  } catch (e) {
    $('compareBody').innerHTML = `<p>Error: ${esc(e.message)}</p>`;
  }
}

function showCompare(c) {
  let html = `<div class="grid2">
    <div class="card method baseline"><h2>Baseline: dictionary + rules</h2>
      <p>The top ${fmtNum(c.dictSize)} RockYou passwords, each run through ${c.numRules} hand-written rules (based on hashcat's best64): capitalize, add numbers/years/symbols, leetspeak, doubling, reversing. Goes rule by rule. ${fmtNum(c.baselineListSize)} unique guesses total, then it's out.</p>
      <h3>First guesses</h3><ol class="guessList">${c.firstGuesses.baseline.map(g => `<li>${esc(g)}</li>`).join('')}</ol>
    </div>
    <div class="card method pcfg"><h2>PCFG: learned from data</h2>
      <p>Learns how common each structure is (like L6D2 = 6 letters then 2 digits) and which strings fill each part, from RockYou. Guesses in order of probability. Uses ${fmtNum(c.numStructures)} structures and never runs out of guesses.</p>
      <h3>First guesses</h3><ol class="guessList">${c.firstGuesses.pcfg.map(g => `<li>${esc(g)}</li>`).join('')}</ol>
    </div>
  </div>`;

  html += `<div class="card"><h2>Live race on ${testLabel(c.testName)}</h2>
    <p>Both attacks against the ${fmtNum(c.race.total)} ${testLabel(c.testName)} hashes, counting cracks as the guess count goes up.</p>
    <button class="btn" id="raceBtn">Start race</button>
    <div id="raceChart">${raceChart(c.race, c.race.points.length)}</div>
    <div class="stats" id="raceStats"></div>
  </div>`;

  // phpBB first. H3 uses the made-up hint set so it's the same for both, only show it once
  for (const name of ['phpbb', 'myspace']) {
    if (c.summaries[name]) html += resultsCard(name, c.summaries[name], name === 'phpbb');
  }
  $('compareBody').innerHTML = html;
  $('raceBtn').addEventListener('click', () => runRace(c.race));
  showRaceStats(c.race, c.race.points.length);
}

function resultsCard(name, s, showH3) {
  const e1 = s.E1_H1_coverage, e2 = s.E2_H2_efficiency, u = s.unique_cracks, e3 = s.E3_H3_targeted;
  const label = name === 'phpbb' ? 'phpBB (main test set)' : 'MySpace (backup test set)';
  return `<div class="card"><h2>Experiment results: ${label}</h2>
    <p class="small">${fmtNum(s.test.n_unique)} test passwords, budget N = ${fmtNum(e1.budget)} guesses, MD5.</p>
    <table>
      <tr><th></th><th class="num">Baseline (rules)</th><th class="num">PCFG (learned)</th></tr>
      <tr><td>H1: crack rate at N</td><td class="num">${fmtPct(e1.baseline.crack_rate)}</td><td class="num"><b>${fmtPct(e1.pcfg.crack_rate)}</b></td></tr>
      <tr><td>95% confidence interval</td><td class="num">${fmtPct(e1.baseline.ci95[0])} - ${fmtPct(e1.baseline.ci95[1])}</td><td class="num">${fmtPct(e1.pcfg.ci95[0])} - ${fmtPct(e1.pcfg.ci95[1])}</td></tr>
      <tr><td>Passwords cracked</td><td class="num">${fmtNum(e1.baseline.cracked)}</td><td class="num">${fmtNum(e1.pcfg.cracked)}</td></tr>
      <tr><td>Only this method cracked</td><td class="num">${fmtNum(u.only_baseline)}</td><td class="num"><b>${fmtNum(u.only_pcfg)}</b></td></tr>
      <tr><td>H2: median guess # on shared cracks (${fmtNum(e2.n_shared_cracks)})</td><td class="num"><b>${fmtNum(e2.median_rank_baseline)}</b></td><td class="num">${fmtNum(e2.median_rank_pcfg)}</td></tr>
    </table>
    ${showH3 ? `<h3>H3: targeted attack (${fmtNum(e3.n_pairs)} hint/password pairs)</h3>
    <table>
      <tr><th>Method</th><th class="num">Guesses</th><th class="num">Crack rate</th><th class="num">Median guess #</th></tr>
      <tr><td>Targeted (learned + hint)</td><td class="num">${fmtNum(e3.targeted_budget_per_hint)} per hint</td><td class="num"><b>${fmtPct(e3.targeted.crack_rate)}</b></td><td class="num"><b>${fmtNum(e3.targeted.median_rank)}</b></td></tr>
      <tr><td>Generic baseline</td><td class="num">${fmtNum(e3.generic_budget)}</td><td class="num">${fmtPct(e3.generic_baseline.crack_rate)}</td><td class="num">${fmtNum(e3.generic_baseline.median_rank)}</td></tr>
      <tr><td>Generic PCFG</td><td class="num">${fmtNum(e3.generic_budget)}</td><td class="num">${fmtPct(e3.generic_pcfg.crack_rate)}</td><td class="num">${fmtNum(e3.generic_pcfg.median_rank)}</td></tr>
    </table>
    <p class="small">H3 uses our synthetic hint/password set (built from RockYou words), so it doesn't change with the test set.</p>` : ''}
  </div>`;
}

// line chart of cracks vs guesses, only the first n points drawn
function raceChart(race, n) {
  const pts = race.points;
  const W = 900, H = 320, left = 60, right = 20, top = 15, bottom = 40;
  const maxB = pts[pts.length - 1].budget;
  const maxY = Math.max(...pts.map(p => Math.max(p.baseline, p.pcfg))) * 1.08 || 1;
  const x = b => left + (Math.log10(b) - 1) / (Math.log10(maxB) - 1) * (W - left - right);
  const y = v => H - bottom - v / maxY * (H - top - bottom);

  let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%">`;
  for (let i = 0; i <= 4; i++) {
    const v = maxY * i / 4;
    svg += `<line x1="${left}" x2="${W - right}" y1="${y(v)}" y2="${y(v)}" stroke="#eee"/>`;
    svg += `<text x="${left - 6}" y="${y(v) + 4}" font-size="11" text-anchor="end" fill="#5b6475">${fmtPct(v / race.total)}</text>`;
  }
  for (let e = 1; 10 ** e <= maxB; e++) {
    svg += `<text x="${x(10 ** e)}" y="${H - bottom + 16}" font-size="11" text-anchor="middle" fill="#5b6475">10^${e}</text>`;
  }
  svg += `<text x="${(left + W - right) / 2}" y="${H - 6}" font-size="12" text-anchor="middle" fill="#5b6475">number of guesses (log scale)</text>`;

  const shown = pts.slice(0, n);
  for (const key of ['baseline', 'pcfg']) {
    if (shown.length) {
      const d = shown.map((p, i) => `${i ? 'L' : 'M'}${x(p.budget).toFixed(1)},${y(p[key]).toFixed(1)}`).join(' ');
      svg += `<path d="${d}" fill="none" stroke="${COLORS[key]}" stroke-width="3"/>`;
    }
  }
  svg += `<rect x="${left + 10}" y="${top + 5}" width="14" height="4" fill="${COLORS.pcfg}"/><text x="${left + 30}" y="${top + 11}" font-size="12">PCFG (learned)</text>`;
  svg += `<rect x="${left + 10}" y="${top + 22}" width="14" height="4" fill="${COLORS.baseline}"/><text x="${left + 30}" y="${top + 28}" font-size="12">Baseline (rules)</text>`;
  return svg + '</svg>';
}

function showRaceStats(race, n) {
  const p = race.points[n - 1];
  $('raceStats').innerHTML = `
    <div><b>${fmtNum(p.budget)}</b>guesses so far</div>
    <div><b style="color:${COLORS.baseline}">${fmtNum(p.baseline)} (${fmtPct(p.baseline / race.total)})</b>baseline cracked</div>
    <div><b style="color:${COLORS.pcfg}">${fmtNum(p.pcfg)} (${fmtPct(p.pcfg / race.total)})</b>PCFG cracked</div>`;
}

function runRace(race) {
  const btn = $('raceBtn');
  btn.disabled = true;
  let n = 1;
  const timer = setInterval(() => {
    $('raceChart').innerHTML = raceChart(race, n);
    showRaceStats(race, n);
    n++;
    if (n > race.points.length) {
      clearInterval(timer);
      btn.disabled = false;
      btn.textContent = 'Run again';
    }
  }, 180);
}

// ---------- graphs ----------

document.querySelectorAll('.pill').forEach(p => {
  p.addEventListener('click', () => {
    document.querySelectorAll('.pill').forEach(x => x.classList.remove('active'));
    p.classList.add('active');
    figureSet = p.dataset.set;
    loadFigures();
  });
});

async function loadFigures() {
  const all = await getJson('/api/figures');
  const list = all[figureSet] || [];
  if (!list.length) {
    $('figureList').innerHTML = '<div class="card">No graphs found. Run scripts/make_figures.py first.</div>';
    return;
  }
  $('figureList').innerHTML = list.map(f => {
    const info = FIGURES[f] || [f, ''];
    return `<div class="card figure"><h2>${esc(info[0])}</h2>
      <img src="/figures/${figureSet}/${encodeURIComponent(f)}" alt="${esc(info[0])}">
      <p class="small">${esc(info[1])}</p></div>`;
  }).join('');
}

pollStatus();
