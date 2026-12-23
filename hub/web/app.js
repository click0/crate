// crate-hub dashboard — vanilla JS (no bundler, no framework).
//
// Polls the hub's read-only endpoints and renders a table view.
//
// 1.1.115: the dashboard is read-only. Its start/stop/restart/destroy
// buttons fetched https://<node>/api/v1/containers/... from the browser
// with one admin token kept in localStorage for every node; crated sends
// no CORS headers, so the browser blocked every such cross-origin call,
// and the buttons never worked. Lifecycle stays with crate(1) on the node
// or the node's crated API, with a token of the right role.
//
// Endpoints used:
//   GET  /api/v1/aggregate          — summary banner
//   GET  /api/v1/datacenters        — per-datacenter rollup
//   GET  /api/v1/nodes              — node list with reachability
//   GET  /api/v1/containers         — containers grouped by node

const REFRESH_MS = 5000;

const $ = (id) => document.getElementById(id);

document.getElementById('refresh-period').textContent =
  (REFRESH_MS / 1000) + 's';

// --- HTTP helpers ---

async function getJson(path) {
  const r = await fetch(path, { headers: { 'Accept': 'application/json' } });
  if (!r.ok) throw new Error(`${path} → ${r.status}`);
  const j = await r.json();
  if (j.status !== 'ok') throw new Error(j.error || 'unknown error');
  return j.data;
}

// --- Renderers ---

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[c]);
}

function renderSummary(s) {
  $('nodes-total').textContent      = s.nodes_total;
  $('nodes-reachable').textContent  = s.nodes_reachable;
  $('nodes-down').textContent       = s.nodes_down;
  $('containers-total').textContent = s.containers_total;
}

function renderNodes(nodes) {
  const body = $('nodes-body');
  if (!nodes.length) {
    body.innerHTML = '<tr><td colspan="6" class="muted">No nodes configured</td></tr>';
    return;
  }
  body.innerHTML = nodes.map(n => `
    <tr>
      <td>${escapeHtml(n.name)}</td>
      <td>${escapeHtml(n.datacenter || 'default')}</td>
      <td><code>${escapeHtml(n.host)}</code></td>
      <td class="${n.reachable ? 'status-ok' : 'status-error'}">
        ${n.reachable ? 'reachable' : 'down'}
      </td>
      <td>${typeof n.containers === 'number' ? n.containers : '—'}</td>
      <td class="muted">${n.error ? escapeHtml(n.error) : ''}</td>
    </tr>`).join('');
}

function renderDatacenters(dcs) {
  const body = $('datacenters-body');
  if (!dcs.length) {
    body.innerHTML = '<tr><td colspan="5" class="muted">No datacenters configured</td></tr>';
    return;
  }
  body.innerHTML = dcs.map(d => `
    <tr>
      <td><strong>${escapeHtml(d.name)}</strong></td>
      <td>${escapeHtml(d.nodes_total)}</td>
      <td class="status-ok">${escapeHtml(d.nodes_reachable)}</td>
      <td class="${d.nodes_down ? 'status-error' : 'muted'}">${escapeHtml(d.nodes_down)}</td>
      <td>${escapeHtml(d.containers_total)}</td>
    </tr>`).join('');
}

function renderContainers(grouped) {
  const body = $('containers-body');
  let rows = [];
  for (const g of grouped) {
    const nodeName = g.node;
    let containers = [];
    // 1.1.49: the hub embeds the container ARRAY as JSON; older hubs
    // returned it as a string. Accept both.
    try {
      containers = typeof g.containers === 'string'
        ? JSON.parse(g.containers || '[]')
        : (g.containers || []);
    } catch (_) { /* ignore */ }
    if (!Array.isArray(containers)) continue;
    for (const c of containers) {
      if (!c || typeof c !== 'object') continue;   // 1.1.155: a node's [null] stopped the page
      // 1.1.114: crated lists crate jails with `container` (the container
      // name), `name` (the kernel's jail name, unique), `ipv4` / `ipv6`
      // (a vnet jail's own addresses). Before, it passed `jls --libxo
      // json` on: no name, the host's hostname shown as the name of every
      // container, and `ipv4` was never read.
      const jid  = c.jid  || c.JID || '';
      const ip   = c.ipv4 || c.ip4 || c.ip || c.IP || c.ipv6 || '';
      const name = c.container || c.name || c.hostname || '';
      const jail = c.name || '';
      rows.push(`
        <tr>
          <td>${escapeHtml(nodeName)}</td>
          <td>${escapeHtml(name)}</td>
          <td>${escapeHtml(jid)}</td>
          <td><code>${escapeHtml(ip)}</code></td>
          <td><code>${escapeHtml(jail)}</code></td>
        </tr>`);
    }
  }
  body.innerHTML = rows.length
    ? rows.join('')
    : '<tr><td colspan="5" class="muted">No containers</td></tr>';
}

// --- Main loop ---

async function refresh() {
  const ind = $('poll-indicator');
  try {
    const [agg, dcs, nodes, contGroups] = await Promise.all([
      getJson('/api/v1/aggregate'),
      getJson('/api/v1/datacenters'),
      getJson('/api/v1/nodes'),
      getJson('/api/v1/containers'),
    ]);
    renderSummary(agg);
    renderDatacenters(dcs);
    renderNodes(nodes);
    renderContainers(contGroups);
    ind.className = 'dot ok';
    ind.title = 'Last poll OK';
    $('last-update').textContent =
      'updated ' + new Date().toLocaleTimeString();
  } catch (err) {
    ind.className = 'dot error';
    ind.title = 'Poll failed: ' + err.message;
    $('last-update').textContent =
      'poll error: ' + err.message;
  }
}

refresh();
setInterval(refresh, REFRESH_MS);
