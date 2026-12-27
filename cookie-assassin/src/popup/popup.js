/**
 * Cookie-Assassin - Popup controller.
 *
 * Thin UI layer: every decision comes from window.CA (trust / classifier /
 * engine), so the popup and the service worker can never disagree about which
 * tier a host is in or which item may be deleted.
 *
 * References
 *  - chrome.i18n:      https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/i18n
 *  - chrome.tabs:      https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/tabs
 *  - chrome.cookies:   https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/cookies
 *  - chrome.scripting: https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/scripting
 */
'use strict';

const core = window.CA;
const SCAN_FILES = ['/src/core/classifier.js', '/src/content/content-scan.js'];

// ---- DOM references -------------------------------------------------------
const domainLabel = document.getElementById('domain-label');
const identityCard = document.getElementById('identity-card');
const identityStatus = document.getElementById('identity-status');
const autoNote = document.getElementById('auto-note');
const trustSelect = document.getElementById('trust-select');
const statBounty = document.getElementById('stat-bounty');
const statBlocked = document.getElementById('stat-blocked');
const statFreed = document.getElementById('stat-freed');
const btnScan = document.getElementById('btn-scan');
const stateInitial = document.getElementById('state-initial');
const stateScanning = document.getElementById('state-scanning');
const stateResult = document.getElementById('state-result');
const stateDone = document.getElementById('state-done');
const accordionEl = document.getElementById('accordion');
const btnClean = document.getElementById('btn-clean');
const btnBackResult = document.getElementById('btn-back-result');
const btnBackDone = document.getElementById('btn-back-done');
const doneText = document.getElementById('done-text');

// ---- State ----------------------------------------------------------------
let currentTab = null;
let currentUrl = '';
let currentHostname = '';
let currentItems = [];

// ---- Helpers --------------------------------------------------------------
function t(key, substitutions) {
  const message = chrome.i18n.getMessage(key, substitutions);
  return message || key;
}

function showState(name) {
  stateInitial.hidden = name !== 'initial';
  stateScanning.hidden = name !== 'scanning';
  stateResult.hidden = name !== 'result';
  stateDone.hidden = name !== 'done';
}

function truncate(value, max) {
  const text = value == null ? '' : String(value);
  return text.length > max ? text.slice(0, max) + '...' : text;
}

/** Safe DOM builder: textContent only, never innerHTML with page data. */
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

async function getActiveTab() {
  let tabs = [];
  try {
    tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  } catch (err) {
    tabs = [];
  }
  if (!tabs.length) {
    try {
      tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    } catch (err) {
      tabs = [];
    }
  }
  return tabs[0] || null;
}

// ---- Stats ----------------------------------------------------------------
async function getStats() {
  const data = await chrome.storage.local.get('stats');
  const stats = (data && data.stats) || {};
  return {
    bounty: Number(stats.bounty) || 0,
    blocked: Number(stats.blocked) || 0,
    freedKB: Number(stats.freedKB) || 0
  };
}

async function renderStats() {
  const stats = await getStats();
  statBounty.textContent = String(stats.bounty);
  statBlocked.textContent = String(stats.blocked);
  statFreed.textContent = stats.freedKB.toFixed(1) + ' KB';
}

async function addStats(delta) {
  const stats = await getStats();
  const next = {
    bounty: stats.bounty + delta.bounty,
    blocked: stats.blocked + delta.blocked,
    freedKB: stats.freedKB + delta.freedBytes / 1024
  };
  await chrome.storage.local.set({ stats: next });
  await renderStats();
}

// ---- Whitelist ------------------------------------------------------------
async function getKeptKeys(hostname) {
  const data = await chrome.storage.local.get('permanentWhitelist');
  const map = (data && data.permanentWhitelist) || {};
  return Array.isArray(map[hostname]) ? map[hostname] : [];
}

// ---- Trust ----------------------------------------------------------------
async function resolveIdentity(hostname) {
  let override = 'auto';
  try {
    const data = await chrome.storage.local.get('trustOverrides');
    const map = (data && data.trustOverrides) || {};
    override = map[hostname] || 'auto';
  } catch (err) {
    override = 'auto';
  }

  let cookies = [];
  try {
    cookies = await chrome.cookies.getAll({ url: 'https://' + hostname + '/' });
  } catch (err) {
    cookies = [];
  }

  return core.trust.resolveTier({
    hostname,
    override,
    hasSession: core.trust.hasSessionCookie(cookies)
  });
}

function renderIdentity(tier) {
  identityCard.className = 'identity-card ' + tier.tier;
  const labels = {
    fragmented: '🟢 ' + t('identityFragmented'),
    frozen: '🔒 ' + t('identityFrozen'),
    'high-trust': '🛡️ ' + t('identityHighTrust')
  };
  identityStatus.textContent = labels[tier.tier] || '—';
  // Automatic deletion is intentionally paused on trusted / signed-in sites.
  autoNote.hidden = tier.locked !== true;
  autoNote.textContent = t('autoCleanPaused');
}

async function refreshIdentity() {
  if (!currentHostname) return null;
  const tier = await resolveIdentity(currentHostname);
  renderIdentity(tier);
  return tier;
}

async function syncTrustSelect() {
  const data = await chrome.storage.local.get('trustOverrides');
  const map = (data && data.trustOverrides) || {};
  trustSelect.value = map[currentHostname] || 'auto';
}

// ---- Scanning -------------------------------------------------------------
async function scanCookies(url, keptKeys) {
  let cookies = [];
  if (/^https?:/i.test(url)) {
    cookies = await chrome.cookies.getAll({ url });
  }

  const items = [];
  for (const cookie of cookies) {
    const verdict = core.classifier.classify(cookie.name, cookie.value);
    if (verdict.category === 'none') continue;
    items.push(
      core.classifier.applyWhitelist(
        {
          id: 'cookie::' + cookie.name + '::' + (cookie.path || '/'),
          key: cookie.name,
          value: cookie.value,
          type: 'cookie',
          category: verdict.category,
          score: verdict.score,
          matchedRule: verdict.matchedRule,
          locked: verdict.locked,
          // Raw record: needed to remove exactly this cookie later.
          cookie
        },
        keptKeys
      )
    );
  }
  return { items, total: cookies.length };
}

async function scanStorage(keptKeys) {
  await chrome.scripting.executeScript({ target: { tabId: currentTab.id }, files: SCAN_FILES });
  const [result] = await chrome.scripting.executeScript({
    target: { tabId: currentTab.id },
    func: (keys) => window.__caScanStorage__(keys),
    args: [keptKeys]
  });
  const data = (result && result.result) || { items: [], totals: {} };
  return { items: data.items || [], totals: data.totals || {} };
}

async function runScan() {
  const tab = await getActiveTab();
  const url = tab && typeof tab.url === 'string' ? tab.url : '';
  if (!/^https?:/i.test(url)) throw new Error(t('restrictedPage'));

  currentTab = tab;
  currentUrl = url;
  currentHostname = new URL(url).hostname;
  domainLabel.textContent = currentHostname;

  await syncTrustSelect();
  await refreshIdentity();

  const keptKeys = await getKeptKeys(currentHostname);
  const cookieResult = await scanCookies(currentUrl, keptKeys);
  const storageResult = await scanStorage(keptKeys);

  const all = cookieResult.items.concat(storageResult.items);
  all.sort((a, b) => b.score - a.score || String(a.key).localeCompare(String(b.key)));
  currentItems = all;
}

// ---- Rendering ------------------------------------------------------------
const CATEGORY_META = {
  privacy: { icon: '🚨', nameKey: 'catPrivacy' },
  junk: { icon: '🗑️', nameKey: 'catJunk' },
  assets: { icon: '🛡️', nameKey: 'catAssets' }
};
const TYPE_LABEL_KEY = { cookie: 'typeCookie', localStorage: 'typeLocal', sessionStorage: 'typeSession' };
const TYPE_ICON = { cookie: '🍪', localStorage: '🗄️', sessionStorage: '📋' };

function syncCategory(section) {
  const boxes = Array.from(section.querySelectorAll('.item-check'));
  const header = section.querySelector('.cat-check');
  if (!boxes.length) {
    header.checked = false;
    header.indeterminate = false;
    return;
  }
  const checked = boxes.filter((box) => box.checked).length;
  header.checked = checked === boxes.length;
  header.indeterminate = checked > 0 && checked < boxes.length;
}

function renderAccordion() {
  accordionEl.textContent = '';
  const groups = { privacy: [], junk: [], assets: [] };
  currentItems.forEach((item) => {
    const bucket = groups[item.category] || groups.junk;
    bucket.push(item);
  });

  for (const category of ['privacy', 'junk', 'assets']) {
    const meta = CATEGORY_META[category];
    const entries = groups[category];
    if (!entries.length) continue;

    const section = el('section', 'category open');

    const head = el('div', 'cat-head');
    head.setAttribute('role', 'button');
    head.tabIndex = 0;
    head.setAttribute('aria-expanded', 'true');

    const headCheck = el('input', 'cat-check');
    headCheck.type = 'checkbox';
    headCheck.checked = category !== 'assets';
    headCheck.setAttribute('aria-label', t(meta.nameKey));

    head.appendChild(headCheck);
    head.appendChild(el('span', 'cat-name', meta.icon + ' ' + t(meta.nameKey)));
    head.appendChild(el('span', 'cat-count', String(entries.length)));
    section.appendChild(head);

    const body = el('div', 'cat-body');

    for (const item of entries) {
      const row = el('div', 'item');

      const box = el('input', 'item-check');
      box.type = 'checkbox';
      box.dataset.id = item.id;
      // Locked items are still selectable, but never pre-checked: deleting a
      // session cookie is always an explicit, per-item human decision.
      box.checked = !item.locked;
      box.setAttribute('aria-label', item.key);

      const bodyEl = el('div', 'item-body');
      const keyRow = el('div', 'item-key-row');
      keyRow.appendChild(el('span', 'type-badge', (TYPE_ICON[item.type] || '') + ' ' + t(TYPE_LABEL_KEY[item.type] || item.type)));
      keyRow.appendChild(el('span', 'item-key', item.key));
      bodyEl.appendChild(keyRow);
      bodyEl.appendChild(el('span', 'item-rule', item.matchedRule || '—'));
      if (item.value) bodyEl.appendChild(el('div', 'item-value', truncate(item.value, 60)));

      let warnEl = null;
      if (item.locked) {
        warnEl = el('div', 'item-warn', '⚠️ ' + t('warnManualOverride'));
        warnEl.hidden = true;
        bodyEl.appendChild(warnEl);
      }

      const scoreClass = item.locked ? 'locked' : item.score >= 60 ? 'high' : 'mid';
      row.appendChild(box);
      row.appendChild(bodyEl);
      row.appendChild(el('span', 'item-score ' + scoreClass, String(item.score)));
      body.appendChild(row);

      box.addEventListener('change', () => {
        if (warnEl) warnEl.hidden = !box.checked;
        syncCategory(section);
      });
    }

    section.appendChild(body);
    accordionEl.appendChild(section);

    headCheck.addEventListener('change', () => {
      body.querySelectorAll('.item-check').forEach((box) => {
        box.checked = headCheck.checked;
      });
      body.querySelectorAll('.item-warn').forEach((warn) => {
        warn.hidden = !headCheck.checked;
      });
      syncCategory(section);
    });

    const toggle = () => {
      const open = section.classList.toggle('open');
      head.setAttribute('aria-expanded', String(open));
    };
    head.addEventListener('click', (event) => {
      if (event.target === headCheck) return;
      toggle();
    });
    head.addEventListener('keydown', (event) => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      if (event.target === headCheck) return;
      event.preventDefault();
      toggle();
    });

    syncCategory(section);
  }
}

// ---- Deletion with post-verification -------------------------------------
async function deleteStorage(tabId, entries) {
  const [result] = await chrome.scripting.executeScript({
    target: { tabId },
    func: (list) =>
      list.map((entry) => {
        try {
          const store = entry.type === 'localStorage' ? window.localStorage : window.sessionStorage;
          store.removeItem(entry.key);
          return { key: entry.key, type: entry.type, deleted: store.getItem(entry.key) === null };
        } catch (err) {
          return { key: entry.key, type: entry.type, deleted: false };
        }
      }),
    args: [entries.map((entry) => ({ key: entry.key, type: entry.type }))]
  });
  return (result && result.result) || [];
}

function cookieUrl(cookie) {
  if (!cookie) return '';
  const host = String(cookie.domain || '').replace(/^\./, '');
  const path = typeof cookie.path === 'string' && cookie.path.charAt(0) === '/' ? cookie.path : '/';
  return (cookie.secure ? 'https' : 'http') + '://' + host + path;
}

async function cleanSelected() {
  const selectedIds = Array.from(document.querySelectorAll('.item-check'))
    .filter((box) => box.checked)
    .map((box) => box.dataset.id);

  const plan = core.engine.buildCleanPlan(currentItems, selectedIds);
  if (!plan.cookies.length && !plan.storage.length) return null;

  let blocked = 0;
  let bounty = 0;
  let freedBytes = 0;
  let failed = 0;

  for (const item of plan.cookies) {
    const url = cookieUrl(item.cookie);
    if (!url) {
      failed++;
      continue;
    }
    try {
      await chrome.cookies.remove({ url, name: item.name });
    } catch (err) {
      /* read-only or already gone */
    }
    const remaining = await chrome.cookies.get({ url, name: item.name });
    if (remaining) {
      failed++;
    } else {
      blocked++;
      bounty += item.score || 0;
      freedBytes += item.key.length + String(item.value || '').length;
    }
  }

  if (plan.storage.length) {
    const results = await deleteStorage(currentTab.id, plan.storage);
    for (const result of results) {
      if (result && result.deleted) {
        blocked++;
        const item = plan.storage.find((candidate) => candidate.key === result.key && candidate.type === result.type);
        if (item) {
          bounty += item.score || 0;
          freedBytes += item.key.length + String(item.value || '').length;
        }
      } else {
        failed++;
      }
    }
  }

  await addStats({ bounty, blocked, freedBytes });

  // Drop everything that is gone so a later "back" cannot resurrect it.
  const removed = new Set(plan.cookies.concat(plan.storage).map((item) => item.id));
  currentItems = currentItems.filter((item) => !removed.has(item.id));

  return { blocked, bounty, failed };
}

// ---- Events ---------------------------------------------------------------
btnScan.addEventListener('click', async () => {
  showState('scanning');
  try {
    await runScan();
    if (!currentItems.length) {
      doneText.textContent = t('noTrackers');
      showState('done');
      return;
    }
    renderAccordion();
    showState('result');
  } catch (err) {
    doneText.textContent = t('scanFailed', [err && err.message ? err.message : String(err)]);
    showState('done');
  }
});

btnClean.addEventListener('click', async () => {
  btnClean.disabled = true;
  try {
    const outcome = await cleanSelected();
    if (!outcome) return;
    let message = t('reaped', [String(outcome.blocked), String(outcome.bounty)]);
    if (outcome.failed > 0) message += ' ' + t('warningHttpOnly', [String(outcome.failed)]);
    doneText.textContent = message;
    showState('done');
  } catch (err) {
    doneText.textContent = t('reapFailed', [err && err.message ? err.message : String(err)]);
    showState('done');
  } finally {
    btnClean.disabled = false;
  }
});

btnBackResult.addEventListener('click', () => showState('initial'));
btnBackDone.addEventListener('click', () => {
  currentItems = [];
  showState('initial');
});

trustSelect.addEventListener('change', async () => {
  if (!currentHostname) return;
  const data = await chrome.storage.local.get('trustOverrides');
  const map = (data && data.trustOverrides) || {};
  map[currentHostname] = trustSelect.value;
  await chrome.storage.local.set({ trustOverrides: map });
  await refreshIdentity();
});

// ---- Init -----------------------------------------------------------------
function applyI18n() {
  document.querySelectorAll('[data-i18n]').forEach((node) => {
    node.textContent = t(node.getAttribute('data-i18n'));
  });
}

(async function init() {
  applyI18n();
  await renderStats();

  const tab = await getActiveTab();
  const url = tab && typeof tab.url === 'string' ? tab.url : '';
  if (!/^https?:/i.test(url)) {
    domainLabel.textContent = t('restrictedPage');
    autoNote.hidden = true;
    return;
  }

  currentTab = tab;
  currentUrl = url;
  currentHostname = new URL(url).hostname;
  domainLabel.textContent = currentHostname;
  await syncTrustSelect();
  await refreshIdentity();
})();
