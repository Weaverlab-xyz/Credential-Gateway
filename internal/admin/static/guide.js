'use strict';
// In-console guidance: the "Get started" checklist (driven by real state) and Help.
// Loaded before app.js; it uses h(), api(), S, saveConfig() and tab/render() from there at call time.
// DOM is built with textContent only, never innerHTML.

const DOCS = 'https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/docs/';

// "127.0.0.1:3128" / ":3128" / "0.0.0.0:3128" -> host to show in examples
function hostPort(listen) {
  if (!listen) return '';
  const i = listen.lastIndexOf(':');
  let host = listen.slice(0, i), port = listen.slice(i + 1);
  if (host === '' || host === '0.0.0.0' || host === '[::]' || host === '::' || host === '127.0.0.1' || host === '[::1]') host = 'localhost';
  return host + ':' + port;
}

// A command block with a Copy button.
function cmd(text) {
  const pre = h('pre', {}, text);
  const btn = h('button', { class: 'btn copy', onclick: async () => {
    try { await navigator.clipboard.writeText(text); btn.textContent = 'Copied'; }
    catch (e) { const r = document.createRange(); r.selectNodeContents(pre); const s = getSelection(); s.removeAllRanges(); s.addRange(r); btn.textContent = 'Selected: press Ctrl+C'; }
    setTimeout(() => { btn.textContent = 'Copy'; }, 2000);
  } }, 'Copy');
  return h('div', {}, btn, pre);
}

function goto(t) { tab = t; render(); window.scrollTo(0, 0); }

// ---------- Get started ----------
function startView() {
  const root = h('div');
  const state = { tried: null }; // tried: has a request succeeded through the gateway yet? (unknown until the audit log is read)
  const draw = () => root.replaceChildren(...buildStart(state, draw));
  draw();
  if (S.audit_enabled) {
    api('GET', '/api/audit').then(ev => {
      state.tried = ev.some(e => (e.kind === 'proxy' || e.kind === 'ccp') && e.outcome === 'ok');
      draw();
    }).catch(() => {});
  }
  return root;
}

function buildStart(state, redraw) {
  const nSafes = (S.providers || []).length, nCallers = (S.callers || []).length;
  const nApps = (S.connectors || []).length + (S.ccp_accounts || []).length;
  const msg = h('div');
  const steps = [
    {
      title: 'Connect a Safe', done: nSafes > 0,
      why: 'A Safe is where the credentials live: Workload Credentials, Password Safe or Secrets Safe. The gateway reads from it; it never stores secrets itself.',
      action: ['Add a Safe', 'safes'],
      body: () => [
        h('div', { class: 'tip' }, 'You never type a secret here. For each credential you enter only the name of an environment variable or the path of a file that holds it.'),
        h('div', { class: 'row2' },
          h('div', { class: 'card' }, h('strong', {}, 'Workload Credentials'), h('p', { class: 'help' }, 'Best for non-human credentials. Needs your Site ID and a token file: a platform-issued workload-identity token (no secret to provision) or a Pathfinder Personal Access Token.')),
          h('div', { class: 'card' }, h('strong', {}, 'Password Safe'), h('p', { class: 'help' }, 'Managed accounts. Needs the server URL and an API Key Policy registration: key + RunAs user (plus a PAT if the registration requires it).')),
          h('div', { class: 'card' }, h('strong', {}, 'Secrets Safe'), h('p', { class: 'help' }, 'Credential, text and file secrets. Same server and registration as Password Safe.'))),
        h('p', { class: 'help' }, 'Use Test connection on the form before saving. It checks the URL, certificate and credential without reading any secret.'),
      ],
    },
    {
      title: 'Decide who may use the gateway', done: nCallers > 0,
      why: 'A caller is an application (or machine) allowed to ask for credentials, identified by network range, client certificate and/or AppID. Nothing is allowed by default.',
      action: ['Add a caller', 'callers'],
      body: () => [
        h('p', {}, 'Every identifier you set on a caller must match. An AppID is only a label, so pair it with a network range or a client certificate.'),
        h('div', { class: 'tip' }, 'Want to try it from this computer first? Add a test caller that only matches this machine:',
          h('div', { style: 'margin-top:8px' }, h('button', { class: 'btn', 'data-write': true, onclick: async () => {
            if ((S.callers || []).some(c => c.name === 'local-test')) return flash(msg, false, 'A caller named local-test already exists.');
            S.callers = [...(S.callers || []), { name: 'local-test', cidrs: ['127.0.0.1/32', '::1/128'] }];
            try { await saveConfig(); redraw(); } catch (e) { S.callers = S.callers.filter(c => c.name !== 'local-test'); flash(msg, false, e.message); }
          } }, 'Add test caller for this computer (127.0.0.1)'), msg)),
      ],
    },
    {
      title: 'Connect an application', done: nApps > 0,
      why: 'Start from a ready-made integration (GitHub, Slack, Jira, OpenAI and more) or build a connector from scratch. A CCP account does the same for apps that already call a CCP-style API.',
      action: ['Browse integrations', 'integrations'],
      body: () => [
        h('p', {}, h('strong', {}, 'Easiest: '), 'open Integrations, find your tool and click Use this integration. The connector form opens pre-filled; you only choose the Safe and the secret.'),
        h('p', {}, 'Or create one yourself: pick the destination host, the Safe and the secret, and how to inject it (Basic, Bearer, a header, a query parameter, or a template). Use Test secret reference to confirm the secret exists. It lists field names only, never values.'),
        h('p', { class: 'help' }, 'Then tick which callers may use it. If no caller is ticked, nobody can.'),
      ],
    },
    {
      title: 'Try it', done: state.tried === true,
      why: state.tried === null && S.audit_enabled ? 'Send a request through the gateway. This step turns green after the first successful one.'
        : S.audit_enabled ? 'Send a request through the gateway. This step turns green after the first successful one.'
          : 'Send a request through the gateway. (Turn on audit_file in the config to have this step tick automatically.)',
      action: ['See the audit log', 'audit'],
      body: () => tryItBody(),
    },
  ];
  const doneCount = steps.filter(s => s.done).length;
  const firstTodo = steps.findIndex(s => !s.done);

  return [
    h('div', { class: 'card' },
      h('h2', {}, doneCount === steps.length ? 'You are set up' : 'Get started in four steps'),
      h('p', { class: 'sub' }, doneCount === steps.length ? 'Applications can now receive credentials through the gateway.'
        : 'The gateway hands applications credentials from your Safes without the application ever storing them.'),
      h('div', { class: 'progress' }, h('div', { style: 'width:' + (doneCount * 100 / steps.length) + '%' })),
      h('span', { class: 'help' }, doneCount + ' of ' + steps.length + ' done')),
    ...steps.map((s, i) => h('div', { class: 'card step ' + (s.done ? 'done' : i === firstTodo ? 'todo' : '') },
      h('div', { class: 'num' }, s.done ? '✓' : String(i + 1)),
      h('div', { class: 'body' },
        h('h2', {}, s.title), h('p', { class: 'sub', style: 'margin-bottom:8px' }, s.why),
        h('div', { class: 'row', style: 'gap:8px;margin-bottom:6px' },
          h('div', { class: 'fit' }, h('button', { class: i === firstTodo ? 'btn pri' : 'btn', onclick: () => goto(s.action[1]) }, s.action[0])), h('div')),
        h('details', i === firstTodo ? { open: true } : {}, h('summary', {}, 'How'), h('div', {}, ...s.body()))))),
    whereCard(),
    h('div', { class: 'card' }, h('h2', {}, 'Next steps for a real deployment'),
      h('ul', {},
        h('li', {}, 'Run it as a service so it starts at boot: ', h('a', { href: DOCS + 'deployment.md', target: '_blank', rel: 'noopener' }, 'deployment guide (Linux systemd, Windows service, container)')),
        h('li', {}, 'Replace the self-signed certificate with one from your own CA, and keep the console on an admin-only network.'),
        h('li', {}, 'Sign admins in with single sign-on instead of the token: ', h('a', { href: DOCS + 'admin-guide.md', target: '_blank', rel: 'noopener' }, 'SSO setup')),
        h('li', {}, 'Applications that can only use an HTTPS proxy setting need HTTPS interception: see the admin guide.'),
        h('li', {}, 'Keep an eye on the Audit tab, and run ', h('code', {}, 'ccgateway -verify-audit'), ' on a schedule.'))),
  ];
}

function tryItBody() {
  const out = [];
  const proxy = hostPort(S.listeners && S.listeners.proxy), ccp = hostPort(S.listeners && S.listeners.ccp);
  const c = (S.connectors || [])[0], a = (S.ccp_accounts || [])[0];
  if (!c && !a) return [h('p', { class: 'help' }, 'Finish the steps above first; this will then show a command made from your own connector.')];
  if (c) {
    out.push(h('p', {}, h('strong', {}, 'Through the proxy'), ' (connector ' + c.name + '). The application sees the response; the credential is added for it:'));
    if (proxy) {
      const path = (c.match && c.match.path_prefix) || '/';
      const url = 'http://' + c.match.host + path;
      out.push(cmd('curl -x http://' + proxy + ' ' + url));
      out.push(h('p', { class: 'help' }, 'On Windows PowerShell use curl.exe (not the curl alias), or: ', h('code', {}, 'Invoke-WebRequest -Proxy http://' + proxy + ' ' + url)));
    } else {
      out.push(h('p', { class: 'help' }, 'The proxy is not enabled. Add a proxy section with a listen address to config.yaml and restart.'));
    }
  }
  if (a) {
    const caller = (S.callers || []).find(x => (a.callers || []).includes(x.name) && x.app_id);
    out.push(h('p', {}, h('strong', {}, 'Through the CCP-compatible API'), ' (account ' + a.safe + '/' + a.object + '):'));
    if (ccp) {
      out.push(cmd('curl -k "https://' + ccp + '/AIMWebService/api/Accounts?AppID=' + (caller ? caller.app_id : '<AppID>') + '&Safe=' + encodeURIComponent(a.safe) + '&Object=' + encodeURIComponent(a.object) + '"'));
      out.push(h('p', { class: 'help' }, '-k skips certificate checking for the self-signed test certificate; applications should trust the real certificate.'));
    } else {
      out.push(h('p', { class: 'help' }, 'The CCP endpoint is not enabled. Add a ccp section with a listen address to config.yaml and restart.'));
    }
  }
  out.push(h('div', { class: 'tip' }, 'Getting 403? The request must come from an address that matches a caller allowed on the connector or account (the console tells you nothing more on purpose). Check the Audit tab for the reason.'));
  return out;
}

function whereCard() {
  const row = (k, v) => [h('span', {}, k), h('span', {}, v)];
  const L = S.listeners || {};
  return h('div', { class: 'card' }, h('h2', {}, 'Where things are'),
    h('div', { class: 'kv' },
      ...row('Console', location.origin),
      ...row('Proxy', L.proxy ? 'http://' + hostPort(L.proxy) : 'not enabled'),
      ...row('CCP endpoint', L.ccp ? 'https://' + hostPort(L.ccp) : 'not enabled'),
      ...row('Version', S.version || ''),
      ...row('Signed in as', S.me || '')));
}

// ---------- Help ----------
function helpView() {
  const sec = (title, ...kids) => h('details', {}, h('summary', {}, title), h('div', {}, ...kids));
  const code = t => h('code', {}, t);
  const link = (t, f) => h('a', { href: DOCS + f, target: '_blank', rel: 'noopener' }, t);
  return h('div', {},
    h('div', { class: 'card' }, h('h2', {}, 'Help'),
      h('p', { class: 'sub' }, 'Short answers here; the full guides are in the repository docs: ', link('admin guide', 'admin-guide.md'), ', ', link('deployment', 'deployment.md'), ', ', link('getting started', 'getting-started.md'), '.'),
      sec('The four ideas',
        h('p', {}, h('strong', {}, 'Safe'), ': a BeyondTrust source the gateway reads from (Workload Credentials, Password Safe, Secrets Safe).'),
        h('p', {}, h('strong', {}, 'Connector'), ': "requests to this destination get this secret injected this way, for these callers".'),
        h('p', {}, h('strong', {}, 'Caller'), ': an application allowed to use the gateway, matched by network range, client certificate and/or AppID.'),
        h('p', {}, h('strong', {}, 'CCP account'), ': a mapping from a CCP request (AppID, Safe, Object) to a secret, for apps that already use a CCP-style API.')),
      sec('How an application uses the proxy',
        h('p', {}, 'Point the application at the gateway as its HTTP proxy and have it call the destination with an ', code('http://'), ' URL. The gateway adds the credential and connects to the destination over HTTPS for you.'),
        cmd('curl -x http://gateway:3128 http://api.example.com/v1/things'),
        h('p', {}, 'Environment variable (many tools honor it):'), cmd('export HTTP_PROXY=http://gateway:3128'),
        h('p', {}, 'Windows PowerShell:'), cmd('Invoke-WebRequest -Proxy http://gateway:3128 http://api.example.com/v1/things'),
        h('p', {}, 'Python requests: ', code('requests.get(url, proxies={"http": "http://gateway:3128"})'), '. Java: ', code('-Dhttp.proxyHost=gateway -Dhttp.proxyPort=3128'), '. .NET: ', code('new HttpClient(new HttpClientHandler { Proxy = new WebProxy("http://gateway:3128") })'), '.'),
        h('p', { class: 'help' }, 'Clients that can only use an HTTPS proxy setting send CONNECT; that needs HTTPS interception with a CA the client trusts (see the admin guide).')),
      sec('How an application uses the CCP-compatible API',
        cmd('curl "https://gateway:8443/AIMWebService/api/Accounts?AppID=billing&Safe=Prod&Object=db-reader"'),
        h('p', {}, 'Response:'), cmd('{ "Content": "<the password>", "UserName": "svc-db", "Address": "db01", "Name": "db-reader", "Folder": "Prod" }'),
        h('p', { class: 'help' }, 'Existing CCP integrations only change the base URL. The credential is returned with Cache-Control: no-store.')),
      sec('Where do the Safe credentials come from?',
        h('p', {}, h('strong', {}, 'Workload Credentials'), ' can use workload identity: your platform issues a short-lived token (audience = your site ID) into a file and you enter only that path. No secret is provisioned. A Personal Access Token in a file is the fallback.'),
        h('p', {}, h('strong', {}, 'Password Safe / Secrets Safe'), ' use an API Key Policy registration (key + RunAs user, plus a PAT if the registration requires it) or an OAuth client (API Access Policy registration). A PAT is an extra factor; it cannot be used on its own.'),
        h('p', {}, 'Secrets are never typed into this console. Supply them as an environment variable or file (Docker/Kubernetes secret, systemd credential, a file only the service account can read) and enter only the name or path.')),
      sec('Ways to inject a credential',
        h('p', {}, h('strong', {}, 'Basic'), ': Authorization: Basic base64(username:password).  ', h('strong', {}, 'Bearer'), ': Authorization: Bearer <password or chosen field>.'),
        h('p', {}, h('strong', {}, 'Custom header'), ': a header name you choose, optional prefix, e.g. ', code('X-Api-Key'), '.  ', h('strong', {}, 'Query parameter'), ': ', code('?api_key=...'), '.'),
        h('p', {}, h('strong', {}, 'Template'), ': a header built from the secret\'s fields, e.g. ', code('Token {{.password}}'), '. Text and file secrets are used automatically where a password is expected.')),
      sec('Troubleshooting',
        h('p', {}, h('strong', {}, '403 from the proxy or CCP endpoint'), ': no connector or account matches, or the caller is not allowed. The two look identical on purpose. Open Audit for the reason.'),
        h('p', {}, h('strong', {}, '502 "credential unavailable"'), ': the Safe refused or was unreachable. Use Test secret reference on the connector and read the Audit detail.'),
        h('p', {}, h('strong', {}, 'Test connection fails'), ': wrong URL or credential, the gateway\'s IP not allowed on the API registration, an expired token, or a private CA (set CA bundle file).'),
        h('p', {}, h('strong', {}, '"env var ... is empty"'), ': the variable is not set in the gateway process (services need a restart to see new machine variables).'),
        h('p', {}, h('strong', {}, 'Saving is refused'), ': the message names the problem (unknown Safe or caller, bad name, a literal secret). Nothing is changed when a save is refused.')),
      sec('How the gateway protects you',
        h('ul', {},
          h('li', {}, 'No secrets stored: references only, and literal values are rejected.'),
          h('li', {}, 'Default deny: unknown destination or unauthorized caller gets the same 403.'),
          h('li', {}, 'Credentials an application supplies are removed before injection; redirects are never followed.'),
          h('li', {}, 'Every request and every console change is in a tamper-evident audit log with no secret values.'),
          h('li', {}, 'Password Safe requests are always checked back in; dynamic leases are revoked on shutdown.')))));
}

// ---------- Integrations ----------
const INTEGRATION_DOCS = 'https://github.com/Weaverlab-xyz/Credential-Gateway/blob/main/integrations/docs/';

// "Use this integration" opens the connector form prefilled; the admin chooses the Safe, the secret and the callers.
function useIntegration(e) {
  if (!(S.providers || []).length) { alert('Connect a Safe first (Safes tab), then come back and use this integration.'); goto('safes'); return; }
  const inject = {};
  for (const [k, v] of Object.entries(e.connector.inject || {})) if (v) inject[k] = v;
  const match = { host: e.connector.match.host };
  if (e.connector.match.path_prefix) match.path_prefix = e.connector.match.path_prefix;
  const taken = (S.connectors || []).map(c => c.name);
  let name = e.id, n = 2;
  while (taken.includes(name)) name = e.id + '-' + (n++);
  pendingConnector = { __from: e.name, name, match, provider: S.providers[0].name, ref: {}, inject, callers: [] };
  goto('connectors');
}

function integrationsView() {
  const root = h('div');
  const st = { list: null, q: '', cat: '', kind: '' };
  const draw = () => {
    if (!st.list) return root.replaceChildren(h('p', { class: 'sub' }, 'Loading the catalog...'));
    const q = st.q.trim().toLowerCase();
    const shown = st.list.filter(e =>
      (!st.cat || e.category === st.cat) && (!st.kind || e.pattern === st.kind) &&
      (!q || [e.name, e.vendor, e.summary, ...(e.tags || [])].join(' ').toLowerCase().includes(q)));
    const cats = [...new Set(st.list.map(e => e.category))].sort();
    const search = h('input', { type: 'search', placeholder: 'Search integrations', value: st.q });
    search.addEventListener('input', () => { st.q = search.value; const pos = search.selectionStart; draw(); const i = root.querySelector('input[type=search]'); i.focus(); i.setSelectionRange(pos, pos); });
    const catSel = h('select', {}, h('option', { value: '' }, 'All categories'), ...cats.map(c => h('option', { value: c }, c)));
    catSel.value = st.cat; catSel.addEventListener('change', () => { st.cat = catSel.value; draw(); });
    const kindSel = h('select', {}, h('option', { value: '' }, 'All types'), h('option', { value: 'proxy' }, 'Injecting proxy'), h('option', { value: 'ccp' }, 'CCP-compatible API'));
    kindSel.value = st.kind; kindSel.addEventListener('change', () => { st.kind = kindSel.value; draw(); });
    root.replaceChildren(
      h('p', { class: 'sub' }, 'Ready-made setups for popular tools and APIs. Pick one and the connector form opens pre-filled; you choose the Safe and the secret.'),
      h('div', { class: 'row', style: 'margin-bottom:12px' }, search, catSel, kindSel),
      h('p', { class: 'help' }, shown.length + ' of ' + st.list.length + ' integrations'),
      ...shown.map(e => integrationCard(e)),
      shown.length ? null : h('div', { class: 'card' }, 'Nothing matches. The Generic templates cover any API that takes a Bearer token, Basic auth, an API-key header or a query key.'));
  };
  draw();
  api('GET', '/api/integrations').then(l => { st.list = l; draw(); }).catch(err => root.replaceChildren(h('div', { class: 'msg bad' }, err.message)));
  return root;
}

function integrationCard(e) {
  const isProxy = e.pattern === 'proxy';
  const details = [h('p', {}, (e.description || '').trim())];
  details.push(h('p', {}, h('strong', {}, 'The secret must contain: '), (e.secret && e.secret.describe) || '',
    h('span', { class: 'help' }, ' (fields: ' + ((e.secret && e.secret.fields) || []).join(', ') + ')')));
  if (isProxy && e.host_editable) details.push(h('div', { class: 'tip' }, 'Change the destination host to yours (for example ' + e.host_hint + ').'));
  if (isProxy) {
    details.push(h('p', {}, h('strong', {}, 'Try it'), ' from an allowed caller:'));
    (e.test || []).forEach(t => details.push(cmd(t)));
  } else {
    details.push(h('p', {}, h('strong', {}, 'Set it up')), h('pre', { style: 'white-space:pre-wrap' }, (e.setup || '').trim()));
    (e.snippets || []).forEach(s => { details.push(h('p', {}, h('strong', {}, s.title))); details.push(cmd(s.code)); });
    if (e.status === 'from-docs') details.push(h('div', { class: 'tip' }, 'Written from the tool\'s public documentation; not yet run against the gateway.'));
  }
  if ((e.notes || []).length) details.push(h('ul', {}, ...e.notes.map(n => h('li', {}, n))));
  details.push(h('p', { class: 'help' }, h('a', { href: INTEGRATION_DOCS + e.id + '.md', target: '_blank', rel: 'noopener' }, 'Full page'), ' | ',
    h('a', { href: e.docs_url, target: '_blank', rel: 'noopener' }, 'Vendor documentation')));
  return h('div', { class: 'card' },
    h('div', { class: 'row' },
      h('div', {}, h('h2', {}, e.name),
        h('span', { class: 'tag' }, e.category), h('span', { class: 'tag' }, isProxy ? 'Injecting proxy' : 'CCP-compatible API'),
        h('span', { class: 'help' }, e.vendor),
        h('p', { class: 'sub', style: 'margin:6px 0 0' }, e.summary)),
      h('div', { class: 'fit' }, isProxy
        ? h('button', { class: 'btn pri', onclick: () => useIntegration(e) }, 'Use this integration')
        : h('button', { class: 'btn', onclick: () => goto('callers') }, 'Add a CCP account'))),
    h('details', {}, h('summary', {}, 'Details'), h('div', {}, ...details)));
}

// Read-only mode: render the YAML for what is in a form, so it can be committed where the
// configuration is managed (a ConfigMap, Helm values). Nothing is written to the gateway.
async function showYAML(host, path, body) {
  try {
    const r = await api('POST', path, body);
    host.replaceChildren(
      h('div', { class: 'tip' }, r.file ? 'Save this as ' + r.file + ' in your configuration.' : 'Add this to config.yaml (or your Helm values) and apply it where your configuration is managed.'),
      cmd(r.yaml));
  } catch (e) { flash(host, false, e.message); }
}
