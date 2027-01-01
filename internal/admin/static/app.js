'use strict';
// All DOM is built with textContent / properties (never innerHTML) so values
// from the server or safes cannot inject markup.
const $app = document.getElementById('app');
let S = null;          // server state
let tab = null; // chosen on first render
let pendingConnector = null; // set by the Integrations tab to prefill the connector form

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v !== undefined && v !== null && v !== false) e.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) e.append(k.nodeType ? k : String(k));
  return e;
}

async function api(method, path, body, extraHeaders) {
  const r = await fetch(path, {
    method, credentials: 'same-origin',
    headers: Object.assign({ 'X-Requested-With': 'ccgw', 'Content-Type': 'application/json' }, extraHeaders || {}),
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== '/api/login') { S = null; render(); throw new Error('Session expired'); }
  if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
  return j;
}

function flash(host, ok, text) {
  host.replaceChildren(h('div', { class: 'msg ' + (ok ? 'ok' : 'bad') }, text));
}

// ---------- theme ----------
// The operator's colors come from the server (admin.theme), already validated there. They are checked
// again here and only ever reach a stylesheet as #RRGGBB, so a value can never carry CSS.
let BRAND = 'Credential Gateway';
const HEX = /^#[0-9a-fA-F]{6}$/;
function themeRules(c) {
  const v = (name, val) => (typeof val === 'string' && HEX.test(val)) ? '--' + name + ':' + val + ';' : '';
  c = c || {};
  return v('acc', c.primary) + v('on-acc', c.on_primary) + v('hdr-bg', c.header) + v('hdr-fg', c.on_header) + v('hl', c.accent);
}
function applyTheme(t) {
  if (!t || typeof t !== 'object') return;
  if (typeof t.product_name === 'string' && t.product_name) { BRAND = t.product_name; document.title = BRAND; }
  const light = themeRules(t.light), dark = themeRules(t.dark);
  if (!light && !dark) return;
  const el = document.getElementById('theme') || document.head.appendChild(h('style', { id: 'theme' }));
  el.textContent = ':root{' + light + '}' + (dark ? '@media (prefers-color-scheme:dark){:root{' + dark + '}}' : '');
}
async function loadTheme() {
  try { applyTheme(await (await fetch('/api/theme', { credentials: 'same-origin' })).json()); } catch (e) { /* the built-in look is fine */ }
}

async function load() { S = await api('GET', '/api/state'); }
async function saveConfig() {
  // Say which version of the configuration this edit started from: if someone else changed it since,
  // the server refuses (409) rather than undoing their change.
  try {
    await api('PUT', '/api/config', { providers: S.providers || [], callers: S.callers || [], ccp_accounts: S.ccp_accounts || [] },
      S.config_version ? { 'If-Match': S.config_version } : undefined);
  } catch (e) {
    if (/has changed since you loaded/.test(e.message)) {
      await load();
      throw new Error('The configuration was changed elsewhere since you loaded this page. It has been reloaded: review it and make your change again.');
    }
    throw e;
  }
  await load();
}

// ---------- login ----------
// Fixed messages for the ?error= codes the server redirects with (never echo IdP text).
const SSO_ERRORS = {
  denied: 'Your account signed in, but it is not authorized to administer this gateway. Ask an administrator to add you.',
  failed: 'Single sign-on could not be completed. Try again, and check the audit log if it keeps failing.',
  cancelled: 'Single sign-on was cancelled.',
};

function loginView() {
  const msg = h('div');
  const card = h('div', { id: 'login', class: 'card' },
    h('h2', {}, BRAND));
  const code = new URLSearchParams(location.search).get('error');
  if (code && SSO_ERRORS[code]) msg.replaceChildren(h('div', { class: 'msg bad' }, SSO_ERRORS[code]));
  api('GET', '/api/login-options').then(o => {
    const parts = [];
    if (o.sso) {
      parts.push(h('p', { class: 'sub' }, 'Sign in with your organization account.'),
        h('button', { class: 'btn pri', onclick: () => { location.href = '/auth/login'; } }, 'Sign in with SSO'));
    }
    if (o.token) {
      const tok = h('input', { type: 'password', autocomplete: 'off', placeholder: 'Admin token' });
      const go = async () => {
        try { await api('POST', '/api/login', { token: tok.value }); tok.value = ''; await load(); render(); }
        catch (e) { flash(msg, false, e.message); }
      };
      tok.addEventListener('keydown', e => e.key === 'Enter' && go());
      parts.push(h('p', { class: 'sub' }, o.sso ? 'Or use the break-glass admin token.' : 'Sign in with the admin token configured for this gateway (admin.token_env or admin.token_file).'),
        tok, h('p'), h('button', { class: o.sso ? 'btn' : 'btn pri', onclick: go }, 'Sign in with token'));
    }
    card.append(...parts, msg);
  }).catch(e => card.append(h('div', { class: 'msg bad' }, e.message)));
  return card;
}

// ---------- shared form pieces ----------
function typeSchema(type) { return S.schema.find(t => t.type === type); }
function provNames() { return (S.providers || []).map(p => p.name); }
function provType(name) { return (S.providers || []).find(p => p.name === name)?.type; }

function field(f, obj, onchange) {
  const wrap = h('div', {});
  const lab = h('label', {}, f.label + (f.required ? ' *' : ''), f.help ? h('div', { class: 'help' }, f.help) : null);
  let input;
  if (f.kind === 'secretref') {
    const kind = obj[f.key + '_file'] ? 'file' : 'env';
    const sel = h('select', { class: 'fit', style: 'flex:0 0 220px' },
      h('option', { value: 'env' }, 'Environment variable name'), h('option', { value: 'file' }, 'File path'));
    sel.value = kind;
    const txt = h('input', { value: obj[f.key + '_' + kind] || '', placeholder: kind === 'env' ? 'e.g. PS_API_KEY' : 'e.g. /run/secrets/ps_api_key' });
    const upd = () => {
      delete obj[f.key]; delete obj[f.key + '_env']; delete obj[f.key + '_file'];
      if (txt.value) obj[f.key + '_' + sel.value] = txt.value.trim();
      txt.placeholder = sel.value === 'env' ? 'e.g. PS_API_KEY' : 'e.g. /run/secrets/ps_api_key';
      onchange && onchange();
    };
    sel.addEventListener('change', upd); txt.addEventListener('input', upd);
    input = h('div', { class: 'row' }, sel, txt);
    wrap.append(lab, input, h('div', { class: 'help' }, 'The gateway stores only this reference, never the secret value.'));
    return wrap;
  }
  if (f.kind === 'bool') {
    input = h('input', { type: 'checkbox', style: 'width:auto' }); input.checked = !!obj[f.key];
    input.addEventListener('change', () => { obj[f.key] = input.checked; onchange && onchange(); });
  } else if (f.kind === 'select') {
    input = h('select', {}, f.options.map(o => h('option', { value: o }, o)));
    input.value = obj[f.key] || f.default || f.options[0];
    obj[f.key] = input.value;
    input.addEventListener('change', () => { obj[f.key] = input.value; onchange && onchange(true); });
  } else {
    const isNum = f.kind === 'int' || f.kind === 'float';
    input = h('input', { type: isNum ? 'number' : 'text', step: f.kind === 'float' ? 'any' : null, min: isNum ? '0' : null, value: obj[f.key] ?? f.default ?? '' });
    if (obj[f.key] === undefined && f.default) obj[f.key] = isNum ? Number(f.default) : f.default;
    input.addEventListener('input', () => {
      if (input.value === '') delete obj[f.key]; else obj[f.key] = isNum ? Number(input.value) : input.value;
      onchange && onchange();
    });
  }
  wrap.append(lab, input);
  return wrap;
}

function fields(list, obj) {
  const box = h('div');
  const draw = () => {
    box.replaceChildren(...list.filter(f => !f.when || f.when === (obj.auth || 'apikey'))
      .map(f => field(f, obj, again => again && draw())));
  };
  draw(); return box;
}

// ---------- safes ----------
function safesView() {
  const root = h('div');
  const draw = () => {
    root.replaceChildren(
      h('p', { class: 'sub' }, 'Connect the safes the gateway can read from. Credentials are entered as references to an environment variable or file, so the gateway never stores secrets.'),
      ...(S.providers || []).map((p, i) => h('div', { class: 'card' },
        h('div', { class: 'row' }, h('div', {}, h('h2', {}, p.name), h('span', { class: 'tag' }, typeSchema(p.type)?.title || p.type)),
          h('div', { class: 'fit' }, h('button', { class: 'btn', onclick: () => edit(i) }, 'Edit'), ' ',
            h('button', { class: 'btn danger', 'data-write': true, onclick: () => del(i) }, 'Delete'))))),
      h('div', { class: 'row' }, ...S.schema.map(t => h('button', { class: 'btn fit', onclick: () => edit(-1, t.type) }, '+ ' + t.title))));
  };
  async function del(i) {
    const p = S.providers[i];
    const used = (S.connectors || []).filter(c => c.provider === p.name).length + (S.ccp_accounts || []).filter(a => a.provider === p.name).length;
    if (used) return alert(used + ' connector(s)/account(s) still use this safe.');
    if (!confirm('Delete ' + p.name + '?')) return;
    S.providers.splice(i, 1);
    try { await saveConfig(); draw(); } catch (e) { alert(e.message); await load(); draw(); }
  }
  function edit(i, type) {
    const orig = i >= 0 ? S.providers[i] : { type, name: '' };
    const o = JSON.parse(JSON.stringify(orig));
    const ts = typeSchema(o.type);
    const msg = h('div');
    const name = h('input', { value: o.name, placeholder: 'e.g. ps-prod' });
    const testBtn = h('button', { class: 'btn', onclick: async () => {
      testBtn.disabled = true; msg.replaceChildren(h('div', { class: 'msg' }, 'Testing…'));
      try {
        const { name: _n, type: _t, ...opts } = o;
        const r = await api('POST', '/api/test/provider', { type: o.type, name: name.value || 'test', options: opts });
        flash(msg, r.ok, r.ok ? 'Connected and authenticated.' : r.error);
      } catch (e) { flash(msg, false, e.message); }
      testBtn.disabled = false;
    } }, 'Test connection');
    const yamlOut = h('div');
    const copyBtn = h('button', { class: 'btn', 'data-ro-only': true, onclick: () => { o.name = name.value.trim(); showYAML(yamlOut, '/api/preview', { providers: [o] }); } }, 'Copy YAML');
    const save = h('button', { class: 'btn pri', 'data-write': true, onclick: async () => {
      o.name = name.value.trim();
      if (!/^[a-z0-9][a-z0-9_-]*$/.test(o.name)) return flash(msg, false, 'Name: lowercase letters, digits, - and _.');
      const next = [...(S.providers || [])]; if (i >= 0) next[i] = o; else next.push(o);
      const prev = S.providers; S.providers = next;
      try { await saveConfig(); draw(); show(root); } catch (e) { S.providers = prev; flash(msg, false, e.message); }
    } }, 'Save');
    root.replaceChildren(h('div', { class: 'card' },
      h('h2', {}, (i >= 0 ? 'Edit ' : 'Add ') + ts.title), h('p', { class: 'sub' }, ts.blurb),
      h('label', {}, 'Name *', h('div', { class: 'help' }, 'Used by connectors and CCP accounts.')), name,
      fields(ts.fields.filter(f => !f.key.startsWith('cache_') && !f.key.startsWith('rate_limit_')), o),
      h('h2', { style: 'margin-top:16px' }, 'Caching'),
      h('p', { class: 'help' }, 'Caching reduces load on the Safe and avoids its rate limits. Cached values live only in memory. Connectors and CCP accounts can override these defaults.'),
      fields(ts.fields.filter(f => f.key.startsWith('cache_')), o),
      h('h2', { style: 'margin-top:16px' }, 'Rate limit'),
      h('p', { class: 'help' }, 'Keep the whole fleet under the Safe\'s API rate limit. The budget is split across gateway instances (fleet_size in the config). One Password Safe read is about 4 API calls.'),
      fields(ts.fields.filter(f => f.key.startsWith('rate_limit_')), o),
      msg, yamlOut, h('p'), h('div', { class: 'row' }, h('div'), copyBtn, testBtn, save, h('button', { class: 'btn', onclick: draw }, 'Cancel'))));
  }
  function show(el) { el.scrollIntoView(); }
  draw(); return root;
}

// ---------- connectors ----------
const INJECT = {
  basic: 'HTTP Basic (username + password)', bearer: 'Bearer token', header: 'Custom header',
  query: 'Query parameter', template: 'Header from template',
};

function connectorsView() {
  const root = h('div');
  const draw = () => {
    root.replaceChildren(
      h('p', { class: 'sub' }, 'A connector tells the proxy which outbound requests get which secret injected, and who may use it.'),
      ...(S.connectors || []).map(c => h('div', { class: 'card' },
        h('div', { class: 'row' }, h('div', {}, h('h2', {}, c.name),
          h('span', { class: 'tag' }, c.match.host + (c.match.path_prefix || '')), h('span', { class: 'tag' }, c.provider), h('span', { class: 'tag' }, INJECT[c.inject.type] || c.inject.type)),
          h('div', { class: 'fit' }, h('button', { class: 'btn', onclick: () => edit(c) }, 'Edit'), ' ',
            h('button', { class: 'btn danger', 'data-write': true, onclick: async () => {
              if (!confirm('Delete connector ' + c.name + '?')) return;
              try { await api('DELETE', '/api/connectors/' + c.name); await load(); draw(); } catch (e) { alert(e.message); }
            } }, 'Delete'))))),
      h('button', { class: 'btn pri', onclick: () => edit(null) }, '+ New connector'));
  };
  function edit(c, seed) {
    if (!(S.providers || []).length) return alert('Add a safe first.');
    const o = c ? JSON.parse(JSON.stringify(c)) : seed ? JSON.parse(JSON.stringify(seed)) : { name: '', match: { host: '' }, provider: provNames()[0], ref: {}, inject: { type: 'bearer' }, callers: [] };
    const from = o.__from; delete o.__from; // banner text only, never saved
    o.match = o.match || {}; o.ref = o.ref || {}; o.inject = o.inject || { type: 'bearer' }; o.callers = o.callers || [];
    const msg = h('div'), refBox = h('div'), injBox = h('div'), snip = h('pre');
    const name = h('input', { value: o.name, placeholder: 'e.g. billing-api', disabled: !!c });
    const host = h('input', { value: o.match.host || '', placeholder: 'api.example.com or host:port' });
    const pref = h('input', { value: o.match.path_prefix || '', placeholder: '/v1 (optional)' });
    const meth = h('input', { value: (o.match.methods || []).join(', '), placeholder: 'any (or e.g. GET, HEAD)' });
    const intl = h('input', { type: 'checkbox', style: 'width:auto' }); intl.checked = !!o.allow_internal_upstream;
    const scrub = h('input', { type: 'checkbox', style: 'width:auto' }); scrub.checked = !!o.scrub_response_body;
    o.reverse = o.reverse || {};
    const rev = h('input', { type: 'checkbox', style: 'width:auto' }); rev.checked = !!o.reverse.enabled;
    const revPath = h('input', { value: o.reverse.path || '', placeholder: '/pathfinder' });
    const revUp = h('input', { value: o.reverse.upstream_path || '', placeholder: 'path on the destination, e.g. /mcp (default: its path prefix)' });
    const oauth = h('input', { type: 'checkbox', style: 'width:auto' }); oauth.checked = !!o.reverse.oauth;
    const refresh = h('input', { type: 'checkbox', style: 'width:auto' }); refresh.checked = !!o.refresh_on_401;
    const applyExtras = () => {
      if (rev.checked) { o.reverse = { enabled: true, path: revPath.value.trim() }; if (revUp.value.trim()) o.reverse.upstream_path = revUp.value.trim(); if (oauth.checked) o.reverse.oauth = true; } else delete o.reverse;
      if (refresh.checked) o.refresh_on_401 = true; else delete o.refresh_on_401;
    };
    const provSel = h('select', {}, provNames().map(n => h('option', { value: n }, n))); provSel.value = o.provider;
    const drawRef = () => {
      const ts = typeSchema(provType(o.provider));
      refBox.replaceChildren(fields(ts.Ref || ts.ref, o.ref));
    };
    provSel.addEventListener('change', () => { o.provider = provSel.value; o.ref = {}; drawRef(); });
    const injSel = h('select', {}, Object.entries(INJECT).map(([k, v]) => h('option', { value: k }, v))); injSel.value = o.inject.type;
    const drawInj = () => {
      const i = o.inject; i.type = injSel.value;
      const inp = (key, label, ph) => h('div', {}, h('label', {}, label), h('input', { value: i[key] || '', placeholder: ph || '',
        oninput: e => { if (e.target.value) i[key] = e.target.value; else delete i[key]; } }));
      injBox.replaceChildren(...({
        basic: [h('p', { class: 'help' }, 'Uses the secret\'s username and password fields.')],
        bearer: [inp('field', 'Secret field', 'password (default)')],
        header: [inp('header', 'Header name', 'X-Api-Key'), inp('prefix', 'Value prefix', 'optional, e.g. "ApiKey "'), inp('field', 'Secret field', 'password (default)')],
        query: [inp('param', 'Parameter name', 'api_key'), inp('field', 'Secret field', 'password (default)')],
        template: [inp('header', 'Header name', 'Authorization'), inp('template', 'Template', 'Token {{.password}}')],
      }[i.type]));
    };
    injSel.addEventListener('change', () => { o.inject = { type: injSel.value }; drawInj(); });
    const checks = h('div', { class: 'checks' }, (S.callers || []).map(cl => {
      const cb = h('input', { type: 'checkbox' }); cb.checked = o.callers.includes(cl.name);
      cb.addEventListener('change', () => { o.callers = o.callers.filter(x => x !== cl.name); if (cb.checked) o.callers.push(cl.name); });
      return h('label', {}, cb, cl.name);
    }));
    const plain = h('input', { type: 'checkbox', style: 'width:auto' });
    plain.checked = o.upstream_scheme === 'http';
    const testRef = h('button', { class: 'btn', onclick: async () => {
      msg.replaceChildren(h('div', { class: 'msg' }, 'Reading from safe… (Password Safe will check the account out and back in)'));
      try {
        const r = await api('POST', '/api/test/ref', { provider: o.provider, ref: o.ref });
        flash(msg, r.ok, r.ok ? 'Found. Fields available: ' + r.fields.join(', ') + ' (values are never shown).' : r.error);
      } catch (e) { flash(msg, false, e.message); }
    } }, 'Test secret reference');
    const yamlOut = h('div');
    const gather = () => {
      o.name = name.value.trim(); o.match.host = host.value.trim().toLowerCase();
      if (pref.value) o.match.path_prefix = pref.value; else delete o.match.path_prefix;
      { const m = meth.value.split(',').map(x => x.trim().toUpperCase()).filter(Boolean); if (m.length) o.match.methods = m; else delete o.match.methods; }
      if (intl.checked) o.allow_internal_upstream = true; else delete o.allow_internal_upstream;
      if (scrub.checked) o.scrub_response_body = true; else { delete o.scrub_response_body; delete o.scrub_max_bytes; }
      if (plain.checked) { o.upstream_scheme = 'http'; o.allow_plaintext = true; } else { delete o.upstream_scheme; delete o.allow_plaintext; }
      applyExtras();
    };
    const copyBtn = h('button', { class: 'btn', 'data-ro-only': true, onclick: () => { gather(); showYAML(yamlOut, '/api/preview/connector', o); } }, 'Copy YAML');
    const save = h('button', { class: 'btn pri', 'data-write': true, onclick: async () => {
      o.name = name.value.trim(); o.match.host = host.value.trim().toLowerCase();
      if (pref.value) o.match.path_prefix = pref.value; else delete o.match.path_prefix;
      { const m = meth.value.split(',').map(x => x.trim().toUpperCase()).filter(Boolean); if (m.length) o.match.methods = m; else delete o.match.methods; }
      if (intl.checked) o.allow_internal_upstream = true; else delete o.allow_internal_upstream;
      if (plain.checked) { o.upstream_scheme = 'http'; o.allow_plaintext = true; } else { delete o.upstream_scheme; delete o.allow_plaintext; }
      applyExtras();
      try { await api('PUT', '/api/connectors/' + o.name, o); await load(); draw(); } catch (e) { flash(msg, false, e.message); }
    } }, 'Save');
    const upd = () => {
      snip.textContent = 'curl -x http://<gateway>:' + ((S.listeners.proxy || ':3128').split(':').pop()) + ' http://' + (host.value || 'host') + (pref.value || '/');
      if (rev.checked) {
        const port = (S.listeners.reverse || ':8444').split(':').pop();
        snip.textContent += '\n\n# MCP client (reverse proxy)' + (oauth.checked ? ': the client signs in with OIDC when it is asked to' : ', using this client\'s gateway token') + ':\n' + JSON.stringify({ mcpServers: { [name.value || 'name']: Object.assign({ url: 'https://<gateway>:' + port + (revPath.value || '/path') }, oauth.checked ? {} : { headers: { Authorization: 'Bearer <this client\'s gateway token>' } }) } }, null, 2);
        if (!S.listeners.reverse) snip.textContent += '\n# The reverse proxy listener is not enabled: set reverse.listen (or gateway.listeners.reverse in the chart).';
      }
    };
    host.addEventListener('input', upd); pref.addEventListener('input', upd); name.addEventListener('input', upd); revPath.addEventListener('input', upd); rev.addEventListener('change', upd); oauth.addEventListener('change', upd);
    drawRef(); drawInj(); upd();
    root.replaceChildren(h('div', { class: 'card' }, h('h2', {}, c ? 'Edit connector' : 'New connector'),
      from ? h('div', { class: 'tip' }, 'Prefilled from the "' + from + '" integration. Choose the Safe and the secret, tick the callers that may use it, and save.') : null,
      h('label', {}, 'Name *'), name,
      h('label', {}, 'Destination host *', h('div', { class: 'help' }, 'Clients request this host through the gateway.')), host,
      h('label', {}, 'Path prefix'), pref,
      h('label', {}, 'HTTP methods', h('div', { class: 'help' }, 'Leave empty for any. Two connectors on the same host and path can split by method, for example a read-only credential for GET and another for writes.')), meth,
      h('label', {}, 'Safe *'), provSel, refBox, testRef,
      h('label', {}, 'How to inject'), injSel, injBox,
      cacheBox(o, () => provByName(o.provider)),
      approvalBox(o),
      limitsBox(o),
      h('label', {}, 'Allowed callers *', h('div', { class: 'help' }, 'Default deny: only the callers ticked here can use this connector.')),
      (S.callers || []).length ? checks : h('p', { class: 'warn' }, 'Define callers first (Callers tab).'),
      h('label', {}, h('span', {}, plain, ' Send to the destination over plain HTTP (not recommended)')),
      h('label', {}, h('span', {}, scrub, ' Remove the credential from response bodies too (buffers responses up to 2 MiB; a larger response is refused, not passed on unscanned; not for streaming)')),
      h('label', {}, h('span', {}, intl, ' Allow this destination to be a loopback, link-local or cloud-metadata address (off unless you are sure)')),
      h('label', {}, h('span', {}, rev, ' Also serve on the reverse proxy (for MCP clients that can only be given a URL and a header)')),
      h('label', {}, 'Reverse proxy path', h('div', { class: 'help' }, 'Clients call the gateway at this path; the gateway adds the Safe\'s token and forwards to the destination.')), revPath,
      h('label', {}, 'Upstream path'), revUp,
      h('label', {}, h('span', {}, oauth, ' Let MCP clients sign in with OIDC (a client without a valid token is told where to sign in; reveals that this path exists)'),
        S.listeners.reverse_oauth === 'true' ? null : h('div', { class: 'help' }, 'Needs the reverse.oauth section (public_url and authorization_servers) in the gateway configuration.')),
      h('label', {}, h('span', {}, refresh, ' If the destination answers 401, read the credential again and retry once (for a rotated token)')),
      h('label', {}, 'How apps use it'), snip, msg, yamlOut, h('p'),
      h('div', { class: 'row' }, h('div'), copyBtn, save, h('button', { class: 'btn', onclick: draw }, 'Cancel'))));
  }
  draw();
  if (pendingConnector) { const seed = pendingConnector; pendingConnector = null; edit(null, seed); }
  return root;
}

// ---------- callers & CCP accounts ----------
function callersView() {
  const root = h('div'); const msg = h('div');
  const draw = () => {
    S.callers = S.callers || [];
    const cards = S.callers.map((c, i) => {
      const text = (k, ph, obj = c) => { const el = h('input', { value: obj[k] || '', placeholder: ph || '' }); el.addEventListener('input', () => { if (el.value.trim()) obj[k] = el.value.trim(); else delete obj[k]; }); return el; };
      const list = (k, ph, obj = c, rows = 2) => { const el = h('textarea', { rows: String(rows), placeholder: ph || '' }); el.value = (obj[k] || []).join('\n'); el.addEventListener('input', () => { const v = el.value.split(/[\n,]/).map(s => s.trim()).filter(Boolean); if (v.length) obj[k] = v; else delete obj[k]; }); return el; };
      const field = (label, el, help) => h('label', {}, label, help ? h('div', { class: 'help' }, help) : null, el);
      const nm = h('input', { value: c.name || '' }); nm.addEventListener('input', () => c.name = nm.value.trim());
      const j = () => { c.jwt = c.jwt || {}; return c.jwt; };
      const jwtText = (k, ph) => { const el = h('input', { value: (c.jwt || {})[k] || '', placeholder: ph || '' }); el.addEventListener('input', () => { if (el.value.trim()) j()[k] = el.value.trim(); else if (c.jwt) { delete c.jwt[k]; if (!Object.keys(c.jwt).length) delete c.jwt; } }); return el; };
      const sp = () => { c.spiffe = c.spiffe || {}; return c.spiffe; };
      const spList = (k, ph) => { const el = h('textarea', { rows: '2', placeholder: ph || '' }); el.value = ((c.spiffe || {})[k] || []).join('\n'); el.addEventListener('input', () => { const v = el.value.split(/[\n,]/).map(s => s.trim()).filter(Boolean); if (v.length) sp()[k] = v; else if (c.spiffe) { delete c.spiffe[k]; if (!Object.keys(c.spiffe).length) delete c.spiffe; } }); return el; };
      const jwtList = (k, ph) => { const el = h('textarea', { rows: '2', placeholder: ph || '' }); el.value = ((c.jwt || {})[k] || []).join('\n'); el.addEventListener('input', () => { const v = el.value.split(/[\n,]/).map(s => s.trim()).filter(Boolean); if (v.length) j()[k] = v; else if (c.jwt) { delete c.jwt[k]; if (!Object.keys(c.jwt).length) delete c.jwt; } }); return el; };
      const claims = h('textarea', { rows: '2', placeholder: 'namespace=billing' });
      claims.value = Object.entries((c.jwt || {}).claims || {}).map(([k, v]) => k + '=' + v).join('\n');
      claims.addEventListener('input', () => { const o = {}; claims.value.split('\n').forEach(l => { const p = l.indexOf('='); if (p > 0) o[l.slice(0, p).trim()] = l.slice(p + 1).trim(); }); if (Object.keys(o).length) j().claims = o; else if (c.jwt) { delete c.jwt.claims; if (!Object.keys(c.jwt).length) delete c.jwt; } });
      return h('div', { class: 'card' },
        h('div', { class: 'row' }, field('Name', nm), h('button', { class: 'btn danger fit', 'data-write': true, onclick: () => { S.callers.splice(i, 1); draw(); } }, 'Remove')),
        h('p', { class: 'sub' }, 'Every identifier you fill in must match. Leave the sections you do not need empty.'),
        h('h3', {}, 'Access window and kill switch'),
        (() => { const cb = h('input', { type: 'checkbox', style: 'width:auto' }); cb.checked = !!c.disabled; cb.addEventListener('change', () => { if (cb.checked) c.disabled = true; else delete c.disabled; });
          return h('label', {}, h('span', {}, cb, ' Suspended: this caller is refused at once (save to apply)')); })(),
        h('button', { class: 'btn danger', 'data-write': true, onclick: async () => {
          if (!c.name) return alert('Save the caller first.');
          if (!confirm('Take back what "' + c.name + '" may have been handed? Cached values of its secrets are dropped and their leases revoked. Other callers of the same secrets get a fresh value on their next request.')) return;
          try { const r = await api('POST', '/api/callers/' + encodeURIComponent(c.name) + '/revoke'); alert('Revoked: ' + r.secrets_revoked + ' cached secret(s).'); } catch (e) { alert(e.message); }
        } }, 'Revoke its secrets now'),
        field('Valid from (optional)', text('not_before', '2026-12-01T09:00:00Z'), 'RFC 3339 time. Before it, the caller is refused.'),
        field('Expires (optional)', text('expires', '2026-12-01T17:00:00Z'), 'RFC 3339 time. From it on, the caller is refused: a grant given to an agent for a job ends with the job.'),
        h('h3', {}, 'Network'),
        field('Source CIDRs', list('cidrs', '10.0.0.0/24\n10.1.0.5/32'), 'The client address. Behind a load balancer this is the balancer unless it is listed in trusted_proxies in config.yaml (see the caller identity guide).'),
        h('h3', {}, 'Client certificate (mutual TLS, CCP endpoint)'),
        field('Common name', text('cert_cn', 'billing-app')),
        field('DNS names (SAN)', list('cert_dns', 'billing.internal.example.com')),
        field('URIs (SAN, e.g. SPIFFE IDs)', list('cert_uri', 'spiffe://example.org/ns/billing/sa/api')),
        field('URI prefixes (must end in /)', list('cert_uri_prefix', 'spiffe://example.org/ns/billing/')),
        h('h3', {}, 'SPIFFE identity (X.509-SVID over mutual TLS, or JWT-SVID as the bearer token)'),
        field('SPIFFE IDs', spList('id', 'spiffe://example.org/agent/planner'), 'Needs the spiffe section in config.yaml (trust domains and where their bundles come from).'),
        field('SPIFFE ID prefixes (must end in /)', spList('id_prefix', 'spiffe://example.org/agent/')),
        h('h3', {}, 'Shared token'),
        field('Environment variable NAME', text('token_env', 'BILLING_TOKEN'), 'The name of a variable on the gateway that holds the token, never the token itself. Create one with: ccgateway gen-token. The application sends it as a Bearer token (proxy: as the proxy password).'),
        field('or token FILE path', text('token_file', '/run/secrets/billing-token'), 'One token per line, so you can rotate without downtime.'),
        h('h3', {}, 'Identity token (JWT): Kubernetes, cloud VM or container, CI'),
        field('Issuer', jwtText('issuer', 'https://oidc.eks.example/id/ABC...'), 'Must equal the token\'s iss claim.'),
        field('Audience', jwtText('audience', 'ccgateway'), 'The value the workload requests for its token.'),
        field('Subjects (exact)', jwtList('subject', 'system:serviceaccount:billing:api')),
        field('Subject prefixes', jwtList('subject_prefix', 'system:serviceaccount:billing:')),
        field('Other claims (key=value)', claims),
        field('Claims to record in the audit log', list('audit_claims', 'azp\nrun_id', c, 2), 'Names of verified token claims (an agent id, a run id) written to the audit log with every request this caller makes. Only the claims listed here are logged.'),
        field('Key set URL (optional)', jwtText('jwks_url', 'https://.../keys'), 'Default: the issuer\'s discovery document.'),
        field('Key set FILE (optional)', jwtText('jwks_file', '/etc/ccgateway/jwks.json'), 'For private clusters: export the key set into a mounted file.'),
        field('CA file for the issuer (optional)', jwtText('ca_file', '')),
        h('h3', {}, 'AppID (CCP only)'),
        field('AppID', text('app_id', 'billing'), 'A label the application sends. Never enough on its own: add a network range, certificate or token.'));
    });
    root.replaceChildren(
      h('p', { class: 'sub' }, 'A caller is an application. Every identifier you set must match (AND). Strongest first: client certificate, identity token, shared token, then network range. See the caller identity guide in the docs.'),
      ...cards,
      h('p'), h('button', { class: 'btn', 'data-write': true, onclick: () => { S.callers.push({ name: '' }); draw(); } }, '+ Add caller'),
      h('h2', {}, 'CCP accounts'),
      h('p', { class: 'sub' }, 'Maps a CCP request (AppID, Safe, Object) to a safe secret.'),
      ...(S.ccp_accounts = S.ccp_accounts || []).map((a, i) => acctCard(a, i, draw)),
      h('button', { class: 'btn', 'data-write': true, onclick: () => { if (!provNames().length) return alert('Add a safe first.'); S.ccp_accounts.push({ safe: '', object: '', provider: provNames()[0], ref: {}, callers: [] }); draw(); } }, '+ Add CCP account'),
      msg, h('p'), h('button', { class: 'btn', 'data-ro-only': true, onclick: () => showYAML(msg, '/api/preview', { callers: S.callers, ccp_accounts: S.ccp_accounts }) }, 'Copy YAML'), ' ', h('button', { class: 'btn pri', 'data-write': true, onclick: async () => {
        try { await saveConfig(); flash(msg, true, 'Saved and applied.'); draw(); } catch (e) { flash(msg, false, e.message); }
      } }, 'Save callers & accounts'));
  };
  draw(); return root;
}

function acctCard(a, i, redraw) {
  a.ref = a.ref || {}; a.callers = a.callers || [];
  const safe = h('input', { value: a.safe, oninput: e => a.safe = e.target.value });
  const obj = h('input', { value: a.object, oninput: e => a.object = e.target.value });
  const refBox = h('div'); const drawRef = () => { const ts = typeSchema(provType(a.provider)); refBox.replaceChildren(fields(ts.ref || ts.Ref, a.ref)); };
  const sel = h('select', {}, provNames().map(n => h('option', { value: n }, n))); sel.value = a.provider;
  sel.addEventListener('change', () => { a.provider = sel.value; a.ref = {}; drawRef(); });
  drawRef();
  const checks = h('div', { class: 'checks' }, (S.callers || []).map(cl => {
    const cb = h('input', { type: 'checkbox' }); cb.checked = a.callers.includes(cl.name);
    cb.addEventListener('change', () => { a.callers = a.callers.filter(x => x !== cl.name); if (cb.checked) a.callers.push(cl.name); });
    return h('label', {}, cb, cl.name);
  }));
  return h('div', { class: 'card' }, h('div', { class: 'row' }, h('div', {}, h('label', {}, 'Safe'), safe), h('div', {}, h('label', {}, 'Object'), obj), h('div', {}, h('label', {}, 'Safe'), sel),
    h('div', { class: 'fit' }, h('button', { class: 'btn danger', 'data-write': true, onclick: () => { S.ccp_accounts.splice(i, 1); redraw(); } }, 'Remove'))),
    refBox, cacheBox(a, () => provByName(a.provider)), approvalBox(a), ccpAttrBox(a), h('label', {}, 'Allowed callers'), checks);
}

// ---------- audit ----------
function auditView() {
  const root = h('div'); const msg = h('div');
  (async () => {
    const ev = await api('GET', '/api/audit');
    root.replaceChildren(
      h('p', { class: 'sub' }, S.audit_enabled ? 'Newest 300 events. Secret values are never logged.' : 'Set audit_file in the config to enable the audit log.'),
      h('div', { class: 'row' }, h('div'), h('button', { class: 'btn fit', onclick: async () => {
        const r = await api('POST', '/api/audit/verify'); flash(msg, r.ok, r.ok ? 'Hash chain intact (' + r.records + ' records).' : 'CHAIN BROKEN: ' + r.error);
      } }, 'Verify hash chain')), msg,
      h('div', { class: 'card' }, h('table', {}, h('tr', {}, ['Time', 'Kind', 'Outcome', 'Caller', 'Safe', 'Target', 'Detail'].map(t => h('th', {}, t))),
        ...ev.map(e => h('tr', {}, h('td', {}, e.ts.replace('T', ' ').slice(0, 19)), h('td', {}, e.kind), h('td', { class: e.outcome === 'ok' ? 'ok' : e.outcome === 'denied' ? 'warn' : 'bad' }, e.outcome),
          h('td', {}, e.caller || ''), h('td', {}, e.provider || ''), h('td', {}, e.connector || (e.ref ? Object.values(e.ref).filter(Boolean).join(' / ') : '')), h('td', {}, e.detail || ''))))));
  })().catch(e => flash(root, false, e.message));
  return root;
}

// ---------- shell ----------
// startView and helpView live in guide.js.
// ---------- approvals ----------
function approvalsView() {
  const root = h('div'); const msg = h('div');
  const ago = t => { const s = Math.max(0, Math.round((Date.now() - new Date(t).getTime()) / 1000)); return s < 90 ? s + 's ago' : Math.round(s / 60) + 'm ago'; };
  const until = t => { const m = Math.round((new Date(t).getTime() - Date.now()) / 60000); return m < 1 ? 'under a minute' : m + ' min'; };
  const act = async (method, path, body) => { try { await api(method, path, body); await draw(); } catch (e) { flash(msg, false, e.message); } };
  const draw = async () => {
    let d; try { d = await api('GET', '/api/approvals'); } catch (e) { return flash(msg, false, e.message); }
    const pend = d.pending.map(p => h('tr', {},
      h('td', {}, p.info.caller), h('td', {}, p.info.subject || ''), h('td', {}, p.info.target), h('td', {}, p.info.reason || ''), h('td', {}, ago(p.created)),
      h('td', {}, h('button', { class: 'btn pri', 'data-approve': true, onclick: () => act('POST', '/api/approvals/' + p.id + '/approve', {}) }, 'Approve up to ' + p.max_grant), ' ',
        h('button', { class: 'btn danger', 'data-approve': true, onclick: () => act('POST', '/api/approvals/' + p.id + '/deny') }, 'Deny'))));
    const gr = d.grants.map(g => h('tr', {},
      h('td', {}, g.info.caller), h('td', {}, g.info.subject || ''), h('td', {}, g.info.target), h('td', {}, g.approver), h('td', {}, until(g.expires) + (g.uses_left ? ', ' + g.uses_left + ' use(s) left' : '')),
      h('td', {}, h('button', { class: 'btn danger', 'data-approve': true, onclick: () => act('DELETE', '/api/approvals/grants/' + g.id) }, 'Revoke'))));
    root.replaceChildren(
      h('p', { class: 'sub' }, 'Some connectors and CCP accounts need a person to approve before a credential is handed out. A request waits here; approve it for a limited time and the caller\'s next request goes through. Requests nobody answers are dropped after an hour. Approvals live in this gateway\'s memory: a restart forgets them.'),
      h('h2', {}, 'Waiting for a decision'),
      h('div', { class: 'card' }, d.pending.length ? h('table', {}, h('tr', {}, ['Caller', 'Actor', 'What', 'Reason (as stated, unchecked)', 'Asked', ''].map(t => h('th', {}, t))), ...pend) : h('p', { class: 'help' }, 'Nothing is waiting.')),
      h('h2', {}, 'Approved'),
      h('div', { class: 'card' }, d.grants.length ? h('table', {}, h('tr', {}, ['Caller', 'Actor', 'What', 'Approved by', 'Ends in', ''].map(t => h('th', {}, t))), ...gr) : h('p', { class: 'help' }, 'No approvals in force.')),
      msg);
  };
  draw();
  const timer = setInterval(() => { if (!root.isConnected) return clearInterval(timer); draw(); }, 5000);
  return root;
}

const TABS = { start: ['Get started', startView], safes: ['Safes', safesView], integrations: ['Integrations', integrationsView], cache: ['Cache', cacheView], connectors: ['Connectors', connectorsView], callers: ['Callers & CCP', callersView], approvals: ['Approvals', approvalsView], audit: ['Audit', auditView], help: ['Help', helpView] };

function render() {
  if (typeof stopTimers === 'function') stopTimers(); // the Cache tab polls while it is open
  if (!S) return $app.replaceChildren(loginView());
  // New installs land on the checklist; once something is set up, on the Safes.
  if (!tab) tab = (S.providers || []).length && ((S.connectors || []).length || (S.ccp_accounts || []).length) ? 'safes' : 'start';
  const body = h('main');
  document.body.classList.toggle('ro', !!S.read_only || S.can_write === false);
  document.body.classList.toggle('noapprove', !!S.read_only || S.can_approve === false);
  if (S.theme_warnings && S.theme_warnings.length) body.append(h('div', { class: 'msg warn' }, 'Console colors are hard to read: ' + S.theme_warnings.join('; ') + '. Adjust admin.theme in the configuration.'));
  if (S.read_only) body.append(h('div', { class: 'msg warn' }, 'Read-only: this gateway\'s configuration is managed outside the console (for example a Kubernetes ConfigMap or Helm values). You can browse, test connections and secret references, and clear the cache. To change something, use Copy YAML on a form and apply it where your configuration is kept.'));
  if (!S.read_only && S.role && S.role !== 'administrator' && S.role !== 'access token') body.append(h('div', { class: 'msg warn' }, 'You are signed in as: ' + S.role + '. Buttons you cannot use are hidden.'));
  body.append(TABS[tab][1]());
  $app.replaceChildren(
    h('header', {}, h('h1', {}, BRAND),
      h('span', { class: 'help' }, S.me ? 'Signed in as ' + S.me + (S.role ? ' (' + S.role + ')' : '') : ''),
      h('button', { class: 'btn', onclick: async () => { await api('POST', '/api/logout'); S = null; render(); } }, 'Sign out')),
    h('nav', {}, Object.entries(TABS).map(([k, [t]]) => h('button', { class: k === tab ? 'on' : '', onclick: () => { tab = k; render(); } }, t))),
    body);
}

loadTheme().then(load).then(render).catch(() => { S = null; render(); });
