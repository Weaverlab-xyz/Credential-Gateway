'use strict';
// Cache tab and the caching fields shared by the Safe, connector and CCP-account forms.
// Loaded before app.js; uses h(), api(), S, flash() from there at call time.

let cacheTimers = [];
function stopTimers() { cacheTimers.forEach(clearInterval); cacheTimers = []; }

function provByName(name) { return (S.providers || []).find(p => p.name === name); }

// Caching fields for a connector or CCP account. They override the Safe default; empty inherits.
function cacheBox(obj, getSafe) {
  const box = h('div');
  const get = k => (obj.cache && obj.cache[k]) || '';
  const set = (k, v) => {
    obj.cache = obj.cache || {};
    if (v.trim()) obj.cache[k] = v.trim(); else delete obj.cache[k];
    if (!Object.keys(obj.cache).length) delete obj.cache;
  };
  const inherited = () => {
    const sf = getSafe() || {};
    return { ttl: sf.cache_ttl || 'off', ahead: sf.cache_refresh_ahead || 'off', stale: sf.cache_stale_if_error || 'off', neg: sf.cache_negative_ttl || 'off' };
  };
  const draw = () => {
    const inh = inherited();
    const ttl = h('input', { value: get('ttl'), placeholder: 'inherits the Safe: ' + inh.ttl });
    const stale = h('input', { value: get('stale_if_error'), placeholder: 'inherits the Safe: ' + inh.stale });
    const neg = h('input', { value: get('negative_ttl'), placeholder: 'inherits the Safe: ' + inh.neg });
    const warm = h('input', { type: 'checkbox', style: 'width:auto' }); warm.checked = !!(obj.cache && obj.cache.warm);
    warm.addEventListener('change', () => { obj.cache = obj.cache || {}; if (warm.checked) obj.cache.warm = true; else delete obj.cache.warm; if (!Object.keys(obj.cache).length) delete obj.cache; });
    const ahead = h('input', { value: get('refresh_ahead'), placeholder: 'inherits the Safe: ' + inh.ahead });
    ttl.addEventListener('input', () => set('ttl', ttl.value));
    ahead.addEventListener('input', () => set('refresh_ahead', ahead.value));
    stale.addEventListener('input', () => set('stale_if_error', stale.value));
    neg.addEventListener('input', () => set('negative_ttl', neg.value));
    box.replaceChildren(h('details', { open: !!obj.cache },
      h('summary', {}, 'Caching (optional)'),
      h('div', {},
        h('p', { class: 'help' }, 'How long this connector may reuse a value read from the Safe, like 30s, 5m or 1h (max 24h). Enter off to always read the Safe. Empty uses the Safe default. A rotating password should not be cached longer than its rotation interval.'),
        h('label', {}, 'Cache TTL'), ttl,
        h('label', {}, 'Refresh ahead', h('div', { class: 'help' }, 'Refresh in the background when this much life is left, so requests rarely wait. Must be shorter than the TTL.')), ahead,
        h('label', {}, 'Serve stale if the Safe is unavailable', h('div', { class: 'help' }, 'Keep using a cached value this long past the TTL when the Safe cannot be reached or is rate limiting. Never covers a missing secret or a denied permission. Off by default.')), stale,
        h('label', {}, 'Remember "not found"', h('div', { class: 'help' }, 'Remember that the secret was not found this long (max 5m), so a client that keeps asking does not make the gateway ask the Safe each time. A secret created in the meantime stays hidden that long.')), neg,
        h('label', {}, h('span', {}, warm, ' Read into the cache at start'), h('div', { class: 'help' }, 'Reads this secret in the background when the gateway starts or its configuration changes, so the first request is served from the cache. Needs a cache TTL. For Password Safe it checks the account out like a request would.')))));
  };
  draw();
  return box;
}

// ---------- Cache tab ----------
function cacheView() {
  const root = h('div');
  const msg = h('div');
  let data = null;

  const clear = async (safe) => {
    if (!confirm(safe ? 'Clear the cache for ' + safe + '? Requests will read the Safe again.' : 'Clear the whole cache? Requests will read the Safes again.')) return;
    try {
      const r = await api('POST', '/api/cache/clear', safe ? { safe } : {});
      flash(msg, true, 'Cleared ' + r.cleared + ' cached ' + (r.cleared === 1 ? 'value' : 'values') + '.');
      await refresh();
    } catch (e) { flash(msg, false, e.message); }
  };

  const tile = (label, value, hint) => h('div', { class: 'card', style: 'flex:1 1 140px;margin:0' },
    h('div', { class: 'help' }, label), h('div', { style: 'font-size:22px;font-weight:700' }, String(value)), h('div', { class: 'help' }, hint));

  const refDesc = ref => Object.entries(ref || {}).filter(([k, v]) => v && k !== 'kind').map(([, v]) => v).join(' / ');
  const age = s => s < 90 ? s + 's' : Math.round(s / 60) + 'm';

  const draw = () => {
    if (!data) return root.replaceChildren(h('p', { class: 'sub' }, 'Loading...'));
    const st = data.stats, served = st.hits + st.revalidated, reads = st.misses;
    root.replaceChildren(
      h('p', { class: 'sub' }, 'Caching keeps a value in memory so applications are served without reading the Safe each time. That keeps you under the Safe\'s rate limits. Values are never written to disk and are wiped when cleared or removed.'),
      msg,
      h('div', { class: 'row2', style: 'margin-bottom:14px' },
        tile('Served from cache', served, 'hits ' + st.hits + ', confirmed unchanged ' + st.revalidated),
        tile('Read from the Safe', reads, 'full reads since start'),
        tile('Refreshed ahead', st.refreshed_ahead, 'background refreshes'),
        tile('Served stale', st.served_stale, 'cached value used while the Safe was unavailable'),
        tile('Not found, remembered', st.served_not_found, 'answered without asking the Safe'),
        tile('Errors', st.errors, 'failed reads')),
      h('div', { class: 'card' }, h('div', { class: 'row' },
        h('h2', {}, 'Cached values (' + st.entries.length + ')'),
        h('div', { class: 'fit' }, h('button', { class: 'btn danger', onclick: () => clear('') }, 'Clear all'))),
        st.entries.length ? h('table', {}, h('tr', {}, ['Safe', 'Secret', 'Age', 'Hits', 'Unchanged checks', 'Re-reads', 'Can revalidate', ''].map(t => h('th', {}, t))),
          ...st.entries.map(e => h('tr', {}, h('td', {}, e.safe), h('td', {}, refDesc(e.ref)), h('td', {}, age(e.age_seconds) + (e.lease_expires_in_seconds ? ' (lease ends in ' + age(e.lease_expires_in_seconds) + ')' : '')),
            h('td', {}, e.hits), h('td', {}, e.revalidated), h('td', {}, e.refetched), h('td', {}, e.has_change_marker ? 'yes' : 'no'),
            h('td', {}, h('button', { class: 'btn', onclick: () => clear(e.safe) }, 'Clear ' + e.safe)))))
          : h('p', { class: 'help' }, 'Nothing is cached right now. Values appear here after the first request for a Safe or connector that has a cache TTL.')),
      h('div', { class: 'card' }, h('h2', {}, 'Effective policies'),
        h('p', { class: 'help' }, 'What each Safe, connector and CCP account will actually do. An override replaces the Safe default for that connector or account.'),
        h('table', {}, h('tr', {}, ['', 'Name', 'Safe', 'TTL', 'Refresh ahead', 'Stale if error', 'Check marker first', 'Source'].map(t => h('th', {}, t))),
          ...data.safes.map(s => h('tr', {}, h('td', {}, 'safe'), h('td', {}, s.name), h('td', {}, ''), h('td', {}, s.ttl), h('td', {}, s.refresh_ahead), h('td', {}, s.stale_if_error), h('td', {}, s.conditional ? 'yes' : 'no'), h('td', {}, 'default'))),
          ...data.consumers.map(c => h('tr', {}, h('td', {}, c.kind), h('td', {}, c.name), h('td', {}, c.safe), h('td', {}, c.ttl), h('td', {}, c.refresh_ahead), h('td', {}, c.stale_if_error), h('td', {}, c.conditional ? 'yes' : 'no'), h('td', {}, c.overridden ? 'override' : 'Safe default')))),
        h('p', { class: 'help' }, 'Set a default on the Safe form, and an override on a connector or CCP account. "Check marker first" means that after the TTL the gateway asks the Safe whether the secret changed (a cheap request) instead of reading it again.'))
    );
  };

  const refresh = async () => { try { data = await api('GET', '/api/cache'); draw(); } catch (e) { flash(msg, false, e.message); } };
  draw();
  refresh();
  cacheTimers.push(setInterval(refresh, 5000));
  return root;
}

// Limits box for a connector: protects the destination and the gateway. Numbers only; empty = no limit.
function limitsBox(obj) {
  const get = k => (obj.limits && obj.limits[k] != null) ? String(obj.limits[k]) : '';
  const set = (k, v) => {
    obj.limits = obj.limits || {};
    const n = Number(v);
    if (v.trim() !== '' && isFinite(n) && n >= 0) obj.limits[k] = n; else delete obj.limits[k];
    if (!Object.keys(obj.limits).length) delete obj.limits;
  };
  const num = (k, label, ph) => { const el = h('input', { value: get(k), placeholder: ph, inputmode: 'decimal' }); el.addEventListener('input', () => set(k, el.value)); return h('div', {}, h('label', {}, label), el); };
  return h('details', { open: !!obj.limits },
    h('summary', {}, 'Limits (optional)'),
    h('div', {},
      h('p', { class: 'help' }, 'Protect the destination\'s quota and the gateway. A request over a limit is refused at once with 429 and a Retry-After; it is never queued. Rates are the whole fleet\'s budget in requests per second (each gateway instance takes its share, see fleet_size). Empty = no limit.'),
      num('rps', 'All callers together: requests per second', 'e.g. 20'),
      num('burst', 'Burst for the above', 'default: this instance\'s share'),
      num('caller_rps', 'Each caller: requests per second', 'e.g. 5'),
      num('caller_burst', 'Burst for each caller', 'default: this instance\'s share'),
      num('actor_rps', 'Each verified actor (an agent run, a pod): requests per second', 'e.g. 2'),
      num('actor_burst', 'Burst for each actor', 'default: this instance\'s share'),
      num('max_concurrent', 'Requests in flight at once (per instance)', 'e.g. 10'),
      num('max_request_bytes', 'Largest request body (bytes)', 'e.g. 1048576')));
}

// Approval box for a connector or CCP account: a person must approve before the credential is handed out.
function approvalBox(obj) {
  const get = k => (obj.approval && obj.approval[k] != null) ? String(obj.approval[k]) : '';
  const set = (k, v) => { obj.approval = obj.approval || {}; if (v === '' || v === false) delete obj.approval[k]; else obj.approval[k] = v; if (!Object.keys(obj.approval).length) delete obj.approval; };
  const req = h('input', { type: 'checkbox', style: 'width:auto' }); req.checked = !!(obj.approval && obj.approval.required);
  const ttl = h('input', { value: get('grant_ttl'), placeholder: '15m (default, up to 24h)' });
  const uses = h('input', { value: get('uses'), placeholder: 'any number within the time', inputmode: 'numeric' });
  const ext = h('input', { value: get('approver'), placeholder: 'empty = approve here in the console' });
  ext.addEventListener('input', () => set('approver', ext.value.trim()));
  req.addEventListener('change', () => set('required', req.checked));
  ttl.addEventListener('input', () => set('grant_ttl', ttl.value.trim()));
  uses.addEventListener('input', () => { const n = parseInt(uses.value, 10); set('uses', isFinite(n) && n > 0 ? n : ''); });
  return h('details', { open: !!obj.approval },
    h('summary', {}, 'Approval (optional)'),
    h('div', {},
      h('p', { class: 'help' }, 'A person approves in the Approvals tab before the credential is handed out. Needs the console in writable mode. Approvals are kept in memory on this gateway and are forgotten on restart.'),
      h('label', {}, h('span', {}, req, ' Require approval')),
      h('label', {}, 'Longest approval'), ttl,
      h('label', {}, 'Requests per approval'), uses,
      h('label', {}, 'External approver (name from the approvers list in config.yaml)'), ext,
      h('p', { class: 'help' }, 'With an external approver (for example ServiceNow) the approval is held there: it works across replicas and without this console, and "requests per approval" does not apply.')));
}

// CCP attributes of an account: what a CCP client may filter by, and what the response reports.
function ccpAttrBox(obj) {
  const one = (k, label, ph) => { const el = h('input', { value: obj[k] || '', placeholder: ph }); el.addEventListener('input', () => { if (el.value.trim()) obj[k] = el.value.trim(); else delete obj[k]; }); return h('div', {}, h('label', {}, label), el); };
  const any = ['username', 'address', 'database', 'policy_id', 'content_field'].some(k => obj[k]);
  return h('details', { open: any },
    h('summary', {}, 'CCP attributes (optional)'),
    h('div', {},
      h('p', { class: 'help' }, 'Applications written for a CCP API sometimes send UserName, Address, Database or PolicyID as extra filters. Declare the ones this account has: a request that supplies a filter the account does not declare is refused, and one with a different value is treated as not found. Declared values are also returned in the response when the secret has no such field.'),
      one('content_field', 'Secret field to return as Content', 'password (default), then text, then content'),
      one('username', 'UserName', 'svc-db'), one('address', 'Address', 'db01.example.com'), one('database', 'Database', 'orders'), one('policy_id', 'PolicyID', 'Linux-90d')));
}
