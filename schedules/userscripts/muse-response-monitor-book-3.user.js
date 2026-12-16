// ==UserScript==
// @name         Muse Response Monitor
// @namespace    a-elite-estrangeira
// @version      2.4.0
// @description  Fully automatic Muse response monitor: fills the draft, auto-sends when armed with the continue marker, copies each response and saves a checkpoint per cycle. Shows the last recognized response and a countdown to the next send. The panel can be dragged by its title bar and remembers its position. When the cycle ends it sends an end message instead of leaving the next draft filled. Checkpoints are stored locally and downloaded as a single schedule CSV (Time, Duration, Block, Location, Project Officer, Ticket, Press, Note) only when you click Download after the run ends. Fields update and save live as you type. Stops on block markers or max cycles. v2.2: prefixes each auto-sent draft with the step number ("Step N: ") and names the CSV after the run name. v2.4.0: pre-configured for book-3 (2 checkpoints, 20 pages each, direct mode, own storage namespace) so values from earlier books saved in the browser do not leak in.
// @match        https://muse.ai/*
// @match        https://*.muse.ai/*
// @grant        none
// @run-at       document-idle
// @noframes
// ==/UserScript==

(() => {
  'use strict';

  if (document.getElementById('muse-response-monitor-v2')) return;

  const STORE = {
    enabled: 'museMonitor.book3.enabled',
    armed: 'museMonitor.book3.armed',
    nextPrompt: 'museMonitor.book3.nextPrompt',
    continueMarker: 'museMonitor.book3.continueMarker',
    endMessage: 'museMonitor.book3.endMessage',
    location: 'museMonitor.book3.location',
    officer: 'museMonitor.book3.officer',
    runStartedAt: 'museMonitor.book3.runStartedAt',
    panelPos: 'museMonitor.book3.panelPos',
    maxCycles: 'museMonitor.book3.maxCycles',
    runName: 'museMonitor.book3.runName',
    stableSeconds: 'museMonitor.book3.stableSeconds',
    cycles: 'museMonitor.book3.cycles',
    lastHash: 'museMonitor.book3.lastHash',
    lastText: 'museMonitor.book3.lastText',
    lastPrepared: 'museMonitor.book3.lastPrepared',
    checkpoints: 'museMonitor.book3.checkpoints'
  };

  const STOP_MARKERS = ['[BLOCK]', '[APPROVAL_REQUIRED]'];

  const storedStable = Number(localStorage.getItem(STORE.stableSeconds));
  const stableSecs = (Number.isFinite(storedStable) && storedStable >= 1 && storedStable <= 10) ? storedStable : 1;

  const config = {
    enabled: localStorage.getItem(STORE.enabled) !== 'false',
    armed: localStorage.getItem(STORE.armed) === 'true',
    nextPrompt: localStorage.getItem(STORE.nextPrompt) || 'Book-3, checkpoint de 20 páginas (2 no total): leia o próximo bloco de 20 páginas do livro enviado e o repositório inteiro antes de aplicar, respeitando a read blacklist do schedules/evolution/evolution.md, sem deixar nada para trás. Aplique o conteúdo direto no código onde couber, modo direto sem dryrun, sem citar fonte, curso ou serviço no GitHub, sem comentários no código. Poste primeiro o commit do código do checkpoint, commit curto em inglês, verbo primeiro, diferente a cada Step, e verifique no main. Depois atualize schedules/books/book-3.md, schedules/runs/2026/12/16.md e schedules/census/census.md com a linha do checkpoint: Time em Brasilia time, Checkpoint em caixa alta nomeando o que o ciclo fez, Location A Elite Estrangeira Institute, Project Officer Kauã Silbershlach Parodes, Press Closed e Open só no último checkpoint, Budget $0.00, Note curta terminando com o hyperlink do commit do código entre parênteses ([commit abc1234](url do commit)), e poste essa atualização em commit próprio, porque a linha nunca linka o commit que a contém. Mantenha o fecho RON: A Elite Estrangeira Institute. Responda começando pelo resultado curto com o hyperlink do commit entre parênteses e termine com [CONTINUE] se o checkpoint concluiu, ou [BLOCK] se bloqueou.',
    continueMarker: localStorage.getItem(STORE.continueMarker) || '[CONTINUE]',
    endMessage: localStorage.getItem(STORE.endMessage) || 'Book-3 checkpoints concluídos.',
    location: localStorage.getItem(STORE.location) || 'A Elite Estrangeira Institute',
    officer: localStorage.getItem(STORE.officer) || 'Kauã Silbershlach Parodes',
    maxCycles: Math.max(1, Number(localStorage.getItem(STORE.maxCycles) || '2')),
    runName: localStorage.getItem(STORE.runName) || 'book-3',
    stableMs: stableSecs * 1000
  };

  localStorage.removeItem(STORE.cycles);
  let cycles = 0;
  let endSent = false;
  let cycleEnded = false;
  let runStartedAt = localStorage.getItem(STORE.runStartedAt) || '';
  let lastHash = localStorage.getItem(STORE.lastHash) || '';
  let lastText = localStorage.getItem(STORE.lastText) || '';
  let lastPrepared = localStorage.getItem(STORE.lastPrepared) || '';
  let pendingText = '';
  let pendingHash = '';
  let stableTimer = null;
  let sending = false;

  const panel = document.createElement('div');
  panel.id = 'muse-response-monitor-v2';
  panel.style.cssText = [
    'position:fixed', 'right:16px', 'bottom:96px', 'z-index:2147483647',
    'width:300px', 'padding:12px', 'border-radius:14px',
    'background:rgba(20,20,20,.92)', 'color:#fff', 'font:13px system-ui,sans-serif',
    'box-shadow:0 12px 32px rgba(0,0,0,.35)'
  ].join(';');
  panel.innerHTML = `
    <div id="mrm-header" style="font-weight:700;margin-bottom:6px;cursor:move;user-select:none">Muse Response Monitor</div>
    <div id="mrm-status" style="opacity:.85;margin-bottom:8px">watching</div>
    <div id="mrm-last" style="opacity:.85;margin-bottom:8px">Last response: none yet</div>
    <div id="mrm-countdown" style="opacity:.85;margin-bottom:8px">Next send: —</div>
    <label style="display:block;margin-bottom:6px">Next draft
      <input id="mrm-next" style="width:100%;margin-top:3px;padding:6px;border-radius:8px;border:1px solid #555;background:#111;color:#fff">
    </label>
    <label style="display:block;margin-bottom:6px">Continue marker
      <input id="mrm-marker" style="width:100%;margin-top:3px;padding:6px;border-radius:8px;border:1px solid #555;background:#111;color:#fff">
    </label>
    <label style="display:block;margin-bottom:6px">End message
      <input id="mrm-end" style="width:100%;margin-top:3px;padding:6px;border-radius:8px;border:1px solid #555;background:#111;color:#fff">
    </label>
    <label style="display:block;margin-bottom:6px">Max cycles
      <input id="mrm-max" type="number" min="1" max="100" style="width:100%;margin-top:3px;padding:6px;border-radius:8px;border:1px solid #555;background:#111;color:#fff">
    </label>
    <label style="display:block;margin-bottom:6px">Run name
      <input id="mrm-run" style="width:100%;margin-top:3px;padding:6px;border-radius:8px;border:1px solid #555;background:#111;color:#fff">
    </label>
    <label style="display:block;margin-bottom:8px">Stable seconds
      <input id="mrm-stable" type="number" min="1" max="10" style="width:100%;margin-top:3px;padding:6px;border-radius:8px;border:1px solid #555;background:#111;color:#fff">
    </label>
    <label style="display:block;margin-bottom:6px">Location
      <input id="mrm-location" style="width:100%;margin-top:3px;padding:6px;border-radius:8px;border:1px solid #555;background:#111;color:#fff">
    </label>
    <label style="display:block;margin-bottom:6px">Project Officer
      <input id="mrm-officer" style="width:100%;margin-top:3px;padding:6px;border-radius:8px;border:1px solid #555;background:#111;color:#fff">
    </label>
    <label style="display:flex;gap:6px;align-items:center;margin-bottom:8px">
      <input id="mrm-arm" type="checkbox"> Arm auto-send (only on continue marker)
    </label>
    <div id="mrm-checkpoint" style="opacity:.85;margin-top:8px">Last checkpoint: none yet</div>
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">
      <button id="mrm-download" disabled style="padding:6px 10px;border-radius:8px;border:1px solid #555;background:#222;color:#fff;cursor:pointer">Download schedule (.csv)</button>
    </div>
    <div style="opacity:.7;margin-top:6px">Automatic: fills the draft, sends when armed + marker, copies the response and saves a checkpoint each cycle. When the cycle ends it sends the end message instead of leaving the next draft filled. Checkpoints are stored locally; download the run as a single schedule CSV when it ends. Stops on [BLOCK] or [APPROVAL_REQUIRED].</div>
  `;
  document.body.appendChild(panel);

  try {
    const savedPos = JSON.parse(localStorage.getItem(STORE.panelPos) || 'null');
    if (savedPos && savedPos.left && savedPos.top) {
      const x = Math.max(0, Math.min(window.innerWidth - 100, parseInt(savedPos.left, 10) || 0));
      const y = Math.max(0, Math.min(window.innerHeight - 40, parseInt(savedPos.top, 10) || 0));
      panel.style.left = x + 'px';
      panel.style.top = y + 'px';
      panel.style.right = 'auto';
      panel.style.bottom = 'auto';
    }
  } catch {}

  const statusEl = panel.querySelector('#mrm-status');
  const nextEl = panel.querySelector('#mrm-next');
  const markerEl = panel.querySelector('#mrm-marker');
  const endEl = panel.querySelector('#mrm-end');
  const maxEl = panel.querySelector('#mrm-max');
  const stableEl = panel.querySelector('#mrm-stable');
  const runEl = panel.querySelector('#mrm-run');
  const locationEl = panel.querySelector('#mrm-location');
  const officerEl = panel.querySelector('#mrm-officer');
  const armEl = panel.querySelector('#mrm-arm');
  nextEl.value = config.nextPrompt;
  markerEl.value = config.continueMarker;
  endEl.value = config.endMessage;
  maxEl.value = String(config.maxCycles);
  stableEl.value = String(config.stableMs / 1000);
  runEl.value = config.runName;
  locationEl.value = config.location;
  officerEl.value = config.officer;

  let dragState = null;
  const headerEl = panel.querySelector('#mrm-header');
  headerEl.addEventListener('mousedown', (e) => {
    if (e.button !== 0) return;
    const rect = panel.getBoundingClientRect();
    panel.style.left = rect.left + 'px';
    panel.style.top = rect.top + 'px';
    panel.style.right = 'auto';
    panel.style.bottom = 'auto';
    dragState = { dx: e.clientX - rect.left, dy: e.clientY - rect.top };
    e.preventDefault();
  });
  document.addEventListener('mousemove', (e) => {
    if (!dragState) return;
    const w = panel.offsetWidth;
    let x = e.clientX - dragState.dx;
    let y = e.clientY - dragState.dy;
    x = Math.max(-w + 80, Math.min(window.innerWidth - 80, x));
    y = Math.max(0, Math.min(window.innerHeight - 40, y));
    panel.style.left = x + 'px';
    panel.style.top = y + 'px';
  });
  document.addEventListener('mouseup', () => {
    if (!dragState) return;
    dragState = null;
    try {
      localStorage.setItem(STORE.panelPos, JSON.stringify({ left: panel.style.left, top: panel.style.top }));
    } catch {}
  });
  armEl.checked = config.armed;

  function saveConfig() {
    config.nextPrompt = nextEl.value.trim() || 'Book-3, checkpoint de 20 páginas (2 no total): leia o próximo bloco de 20 páginas do livro enviado e o repositório inteiro antes de aplicar, respeitando a read blacklist do schedules/evolution/evolution.md, sem deixar nada para trás. Aplique o conteúdo direto no código onde couber, modo direto sem dryrun, sem citar fonte, curso ou serviço no GitHub, sem comentários no código. Poste primeiro o commit do código do checkpoint, commit curto em inglês, verbo primeiro, diferente a cada Step, e verifique no main. Depois atualize schedules/books/book-3.md, schedules/runs/2026/12/16.md e schedules/census/census.md com a linha do checkpoint: Time em Brasilia time, Checkpoint em caixa alta nomeando o que o ciclo fez, Location A Elite Estrangeira Institute, Project Officer Kauã Silbershlach Parodes, Press Closed e Open só no último checkpoint, Budget $0.00, Note curta terminando com o hyperlink do commit do código entre parênteses ([commit abc1234](url do commit)), e poste essa atualização em commit próprio, porque a linha nunca linka o commit que a contém. Mantenha o fecho RON: A Elite Estrangeira Institute. Responda começando pelo resultado curto com o hyperlink do commit entre parênteses e termine com [CONTINUE] se o checkpoint concluiu, ou [BLOCK] se bloqueou.';
    config.continueMarker = markerEl.value.trim() || '[CONTINUE]';
    config.endMessage = endEl.value.trim() || 'Book-3 checkpoints concluídos.';
    config.location = locationEl.value.trim() || 'A Elite Estrangeira Institute';
    config.officer = officerEl.value.trim() || 'Kauã Silbershlach Parodes';
    const max = Number(maxEl.value);
    if (Number.isFinite(max) && max >= 1) config.maxCycles = Math.floor(max);
    const stable = Number(stableEl.value);
    if (Number.isFinite(stable) && stable >= 1) config.stableMs = Math.max(500, stable * 1000);
    config.armed = armEl.checked;
    config.runName = (runEl.value.trim() || 'book-3').replace(/[^a-z0-9_-]+/gi, '-').toLowerCase();
    localStorage.setItem(STORE.nextPrompt, config.nextPrompt);
    localStorage.setItem(STORE.continueMarker, config.continueMarker);
    localStorage.setItem(STORE.endMessage, config.endMessage);
    localStorage.setItem(STORE.location, config.location);
    localStorage.setItem(STORE.officer, config.officer);
    localStorage.setItem(STORE.maxCycles, String(config.maxCycles));
    localStorage.setItem(STORE.runName, config.runName);
    localStorage.setItem(STORE.stableSeconds, String(config.stableMs / 1000));
    localStorage.setItem(STORE.armed, String(config.armed));
  }

  function setStatus(text) {
    statusEl.textContent = `${text} · cycles ${cycles}/${config.maxCycles}${config.armed ? ' · armed' : ''}`;
  }

  function hashText(text) {
    let hash = 5381;
    for (let i = 0; i < text.length; i += 1) {
      hash = ((hash << 5) + hash) + text.charCodeAt(i);
      hash >>>= 0;
    }
    return String(hash);
  }

  function normalize(text) {
    return (text || '').replace(/\s+/g, ' ').trim();
  }

  function findComposer() {
    return document.querySelector('textarea[data-hatch-composer-prehydration-input="true"]')
      || document.querySelector('textarea[aria-label="Message"]')
      || document.querySelector('[data-hatch-composer-input-row="true"] textarea')
      || document.querySelector('textarea');
  }

  function fillComposer() {
    saveConfig();
    const composer = findComposer();
    if (!composer) {
      setStatus('composer not found');
      return false;
    }
    const current = composer.value || '';
    if (current.trim() && current !== lastPrepared) {
      setStatus('composer has user text; not overwritten');
      return false;
    }
    const stepNo = cycles + 1;
    const prepared = 'Step ' + stepNo + ': ' + config.nextPrompt;
    const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value')?.set;
    if (setter) setter.call(composer, prepared);
    else composer.value = prepared;
    composer.dispatchEvent(new Event('input', { bubbles: true }));
    composer.dispatchEvent(new Event('change', { bubbles: true }));
    composer.focus();
    lastPrepared = prepared;
    localStorage.setItem(STORE.lastPrepared, lastPrepared);
    setStatus('draft prepared (Step ' + stepNo + ')');
    return true;
  }

  function findSendButton() {
    const compact = (value) => (value || '').toLowerCase().replace(/[^a-z0-9]+/g, '');
    const SEND_LABELS = new Set(['send', 'sendprompt', 'sendmessage', 'enviar', 'enviarprompt', 'submit']);
    let button = document.querySelector('button[data-testid="send-button"]')
      || [...document.querySelectorAll('button, [role="button"]')].find((btn) =>
        SEND_LABELS.has(compact(btn.getAttribute('aria-label')))
        || SEND_LABELS.has(compact(btn.getAttribute('title'))))
      || document.querySelector('[data-hatch-composer-action="send"] button')
      || document.querySelector('[data-hatch-composer-action="send"]');
    if (button) return button;
    const composer = findComposer();
    if (!composer) return null;
    let scope = composer;
    for (let level = 0; level < 6 && scope && !button; level += 1) {
      const visible = (el) => el && el.getClientRects().length && !el.disabled && el.getAttribute('aria-disabled') !== 'true';
      const candidates = [...scope.querySelectorAll('button, [role="button"], div, span')]
        .filter((el) => visible(el) && el.querySelector('svg'));
      button = candidates[candidates.length - 1] || null;
      scope = scope.parentElement;
    }
    return button;
  }

  function pressEnter(composer) {
    composer.focus();
    composer.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, bubbles: true, cancelable: true }));
    composer.dispatchEvent(new KeyboardEvent('keyup', { key: 'Enter', code: 'Enter', keyCode: 13, bubbles: true, cancelable: true }));
  }

  function clickSend(done) {
    let attempt = 0;
    const tryOnce = () => {
      attempt += 1;
      const button = findSendButton();
      const composer = findComposer();
      if (button && !button.disabled && button.getAttribute('aria-disabled') !== 'true') {
        button.click();
        setTimeout(() => done(true), 600);
        return;
      }
      if (composer && attempt >= 3) {
        pressEnter(composer);
        setTimeout(() => done(true), 600);
        return;
      }
      if (attempt < 10) {
        setTimeout(tryOnce, 500);
        return;
      }
      done(false);
    };
    tryOnce();
  }

  function sendEndMessage() {
    if (endSent) return;
    endSent = true;
    cycleEnded = true;
    stopCountdown();
    config.armed = false;
    armEl.checked = false;
    saveConfig();
    const composer = findComposer();
    if (!composer) {
      setStatus('max cycles reached');
      return;
    }
    saveConfig();
    const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value')?.set;
    if (setter) setter.call(composer, config.endMessage);
    else composer.value = config.endMessage;
    composer.dispatchEvent(new Event('input', { bubbles: true }));
    composer.dispatchEvent(new Event('change', { bubbles: true }));
    composer.focus();
    lastPrepared = config.endMessage;
    localStorage.setItem(STORE.lastPrepared, lastPrepared);
    setStatus('cycle ended — sending end message');
    sending = true;
    clickSend((ok) => {
      sending = false;
      setStatus(ok ? 'cycle ended' : 'max cycles reached');
      refreshDownloadButton();
    });
  }

  function trySend() {
    if (cycles >= config.maxCycles) {
      sendEndMessage();
      return;
    }
    if (!fillComposer()) return;
    sending = true;
    clickSend((ok) => {
      sending = false;
      if (ok) {
        cycles += 1;
        setStatus('sent');
      } else {
        setStatus('send failed');
      }
    });
  }

  let lastShown = '';
  function updateLast(found) {
    const lastEl = panel.querySelector('#mrm-last');
    if (!lastEl) return;
    const shown = found.text
      ? `Last response (${found.count} finished): ${found.text.slice(0, 140)}`
      : 'Last response: none yet';
    if (shown === lastShown) return;
    lastShown = shown;
    lastEl.textContent = shown;
  }

  function findLastResponse() {
    const finished = [...document.querySelectorAll('.prose[data-hatch-markdown-streaming="false"]')];
    if (finished.length) {
      const text = normalize(finished[finished.length - 1].textContent || '');
      if (text) return { text, count: finished.length };
    }
    const bubbles = [...document.querySelectorAll('.hatch-chat-groupable-bubble')];
    const agentBubbles = bubbles.filter((el) => String(el.className || '').includes('hatch-agent-bubble-bg'));
    const candidates = agentBubbles.length ? agentBubbles : bubbles;
    for (let i = candidates.length - 1; i >= 0; i -= 1) {
      const el = candidates[i].querySelector('[data-hatch-markdown-streaming="false"]');
      if (!el) continue;
      const text = normalize(el.textContent || '');
      if (text) return { text, count: candidates.length };
    }
    return { text: '', count: finished.length };
  }

  function latestAssistantText() {
    return findLastResponse().text;
  }

  function hasMarker(text, marker) {
    return text.includes(marker) || text.toUpperCase().includes(marker.toUpperCase());
  }

  function readCheckpoints() {
    try {
      return JSON.parse(localStorage.getItem(STORE.checkpoints) || '[]');
    } catch { return []; }
  }

  function refreshDownloadButton() {
    const downloadEl = panel.querySelector('#mrm-download');
    if (!downloadEl) return;
    const hasLog = readCheckpoints().length > 0;
    downloadEl.disabled = !(hasLog && !config.armed);
    downloadEl.style.opacity = downloadEl.disabled ? '.45' : '1';
  }

  function fmtClock(iso) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    const p = (n) => String(n).padStart(2, '0');
    return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  function fmtDur(ms) {
    const total = Math.max(0, Math.round(ms / 1000));
    const h = Math.floor(total / 3600);
    const m = Math.floor((total % 3600) / 60);
    const s = total % 60;
    const p = (n) => String(n).padStart(2, '0');
    return `${p(h)}:${p(m)}:${p(s)}`;
  }

  function csvCell(value) {
    const text = String(value ?? '');
    if (/[",\n]/.test(text)) return '"' + text.replace(/"/g, '""') + '"';
    return text;
  }

  function downloadSchedule() {
    const log = readCheckpoints();
    if (!log.length) return;
    const startIso = runStartedAt || log[0].savedAt;
    const startMs = new Date(startIso).getTime();
    const lines = [];
    lines.push(['Time', 'Duration', 'Block', 'Location', 'Project Officer', 'Ticket', 'Press', 'Note'].map(csvCell).join(','));
    let prevMs = startMs;
    log.forEach((entry) => {
      const endMs = new Date(entry.savedAt).getTime();
      const dur = (Number.isFinite(endMs) && Number.isFinite(prevMs)) ? endMs - prevMs : 0;
      const block = 'Step ' + entry.cycles;
      const note = normalize(entry.lastText || '').slice(0, 500) || ('Step ' + entry.cycles + ' completed');
      lines.push([
        fmtClock(entry.savedAt),
        fmtDur(dur),
        block,
        config.location,
        config.officer,
        block,
        'pending',
        note
      ].map(csvCell).join(','));
      if (Number.isFinite(endMs)) prevMs = endMs;
    });
    const lastMs = new Date(log[log.length - 1].savedAt).getTime();
    const totalMs = (Number.isFinite(lastMs) && Number.isFinite(startMs)) ? lastMs - startMs : 0;
    lines.push([
      fmtClock(log[log.length - 1].savedAt),
      fmtDur(totalMs),
      'TOTAL',
      config.location,
      config.officer,
      '',
      '',
      'Run completed: ' + log.length + ' checkpoints'
    ].map(csvCell).join(','));
    const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'muse-response-schedule-' + (config.runName || 'run') + '.csv';
    a.click();
    URL.revokeObjectURL(url);
  }

  function saveCheckpoint() {
    const entry = {
      savedAt: new Date().toISOString(),
      cycles,
      maxCycles: config.maxCycles,
      nextPrompt: config.nextPrompt,
      continueMarker: config.continueMarker,
      armed: config.armed,
      lastHash,
      lastText
    };
    try {
      const log = readCheckpoints();
      log.push(entry);
      localStorage.setItem(STORE.checkpoints, JSON.stringify(log.slice(-50)));
    } catch {}
    const cpEl = panel.querySelector('#mrm-checkpoint');
    if (cpEl) cpEl.textContent = `Last checkpoint: cycle ${cycles} · ${new Date().toLocaleTimeString()}`;
    refreshDownloadButton();
  }

  let countdownTimer = null;
  let countdownDeadline = 0;
  function stopCountdown() {
    if (countdownTimer) {
      clearInterval(countdownTimer);
      countdownTimer = null;
    }
    const cdEl = panel.querySelector('#mrm-countdown');
    if (cdEl) cdEl.textContent = 'Next send: —';
  }
  function startCountdown(ms) {
    stopCountdown();
    countdownDeadline = Date.now() + ms;
    const cdEl = panel.querySelector('#mrm-countdown');
    const tick = () => {
      const left = Math.max(0, countdownDeadline - Date.now()) / 1000;
      if (cdEl) cdEl.textContent = `Next send in ${left.toFixed(1)}s`;
      if (left <= 0 && countdownTimer) {
        clearInterval(countdownTimer);
        countdownTimer = null;
      }
    };
    tick();
    countdownTimer = setInterval(tick, 100);
  }

  function handleStableResponse(text, hash) {
    stopCountdown();
    if (cycleEnded) return;
    if (!config.enabled || hash === lastHash || sending) return;
    lastHash = hash;
    lastText = text;
    localStorage.setItem(STORE.lastHash, lastHash);
    localStorage.setItem(STORE.lastText, lastText);
    saveCheckpoint();
    if (navigator.clipboard?.writeText) navigator.clipboard.writeText(text).catch(() => {});
    if (STOP_MARKERS.some((marker) => hasMarker(text, marker))) {
      config.armed = false;
      armEl.checked = false;
      saveConfig();
      refreshDownloadButton();
      setStatus('stopped: block marker');
      return;
    }
    setStatus('response detected');
    if (config.armed && hasMarker(text, config.continueMarker)) {
      trySend();
      return;
    }
    fillComposer();
  }

  function scan() {
    if (!config.enabled) {
      setStatus('paused');
      return;
    }
    if (config.armed && cycles >= config.maxCycles) {
      sendEndMessage();
      return;
    }
    const found = findLastResponse();
    updateLast(found);
    const text = found.text;
    if (!text) return;
    const hash = hashText(text);
    if (hash === pendingHash) return;
    pendingText = text;
    pendingHash = hash;
    clearTimeout(stableTimer);
    stableTimer = setTimeout(() => handleStableResponse(pendingText, pendingHash), config.stableMs);
    if (config.armed && hasMarker(text, config.continueMarker)) startCountdown(config.stableMs);
    else stopCountdown();
  }

  [nextEl, markerEl, endEl, maxEl, stableEl, locationEl, officerEl, runEl].forEach((el) => {
    el.addEventListener('input', saveConfig);
    el.addEventListener('change', saveConfig);
  });
  armEl.addEventListener('change', () => {
    saveConfig();
    if (config.armed) {
      cycles = 0;
      endSent = false;
      cycleEnded = false;
      runStartedAt = new Date().toISOString();
      localStorage.setItem(STORE.runStartedAt, runStartedAt);
      lastHash = '';
      lastText = '';
      localStorage.setItem(STORE.lastHash, '');
      localStorage.setItem(STORE.lastText, '');
      localStorage.setItem(STORE.checkpoints, '[]');
      const cpEl = panel.querySelector('#mrm-checkpoint');
      if (cpEl) cpEl.textContent = 'Last checkpoint: none yet';
      refreshDownloadButton();
      setStatus('armed — starting');
      trySend();
    } else {
      stopCountdown();
      refreshDownloadButton();
      setStatus('disarmed');
    }
  });

  let scanTimer = null;
  const scheduleScan = () => {
    if (scanTimer) return;
    scanTimer = setTimeout(() => {
      scanTimer = null;
      scan();
    }, 500);
  };

  const start = () => {
    const observer = new MutationObserver(scheduleScan);
    observer.observe(document.body, { childList: true, subtree: true, characterData: true });
    setInterval(scan, 2000);
    panel.querySelector('#mrm-download').addEventListener('click', downloadSchedule);
    refreshDownloadButton();
    setStatus(document.getElementById('muse-response-monitor')
      ? 'warning: old v1 monitor also running — disable it'
      : 'watching');
    scan();
  };
  if (document.readyState === 'complete') start();
  else window.addEventListener('load', start, { once: true });
})();
