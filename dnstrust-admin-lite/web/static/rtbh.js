/* RTBH NMS — halaman native dashboard ZetDNS.
 *
 * Semua data dibaca/ditulis lewat /api/rtbh/* (proxy Go → API v1 Python di
 * 127.0.0.1:5000). Dashboard tidak membuka koneksi PostgreSQL sendiri.
 */
(() => {
  'use strict';

  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || '';
  const fmt = new Intl.NumberFormat('id-ID');
  const state = {
    days: 7,
    blacklist: { page: 1, q: '', reason: '', pages: 1 },
    whitelist: { page: 1, q: '', pages: 1 },
    logs: { page: 1, level: 'ALL', q: '', pages: 1, source: 'all', size: 50 },
    bound: false,
    syncPoll: null
  };

  const $ = (id) => document.getElementById(id);
  const setText = (id, value) => { const node = $(id); if (node) node.textContent = value == null ? '—' : String(value); };
  const num = (value) => (value == null || value === '' ? '—' : fmt.format(Number(value)));
  // Status seragam dengan tabel ZetDNS: titik warna + label (lihat .lite-dot).
  const statusCell = (kind, label) => `<span class="lite-dot ${kind}"></span>${esc(label)}`;
  const peerKind = (state) => {
    const text = String(state || '').toLowerCase();
    if (text.includes('estab')) return 'ok';
    if (text.includes('disabled')) return 'warn';
    if (text.includes('down') || text.includes('idle') || text.includes('start')) return 'warn';
    return 'warn';
  };
  const feedKind = (feed) => {
    const status = String(feed.last_status || '').toUpperCase();
    if (!feed.enabled) return 'warn';
    if (status === 'OK') return 'ok';
    if (status === 'ERROR') return 'bad';
    return 'warn';
  };
  // Tipe sesi: iBGP bila remote AS == local AS, selain itu eBGP (dihitung server).
  const typeChip = (type) => {
    const isIbgp = String(type || '').toLowerCase() === 'ibgp';
    return `<span class="rtbh-chip ${isIbgp ? 'ibgp' : 'ebgp'}">${esc(type || 'eBGP')}</span>`;
  };
  const peerSummary = (items) => {
    const established = items.filter((p) => /estab/i.test(p.state || '')).length;
    const ibgp = items.filter((p) => String(p.type || '').toLowerCase() === 'ibgp').length;
    const ebgp = items.length - ibgp;
    return `${established}/${items.length} established · ${ibgp} iBGP · ${ebgp} eBGP`;
  };
  const esc = (value) => String(value == null ? '' : value).replace(/[&<>"']/g, (ch) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
  ));
  // "01 Jam 27 Menit 25 Dtk" -> "01:27:25" supaya kolom uptime tidak melebar.
  const shortUptime = (text) => {
    if (!text) return '—';
    const part = (re) => { const m = String(text).match(re); return m ? parseInt(m[1], 10) : 0; };
    const days = part(/(\d+)\s*Hari/i);
    const pad = (v) => String(v).padStart(2, '0');
    return `${days ? `${days}d ` : ''}${pad(part(/(\d+)\s*Jam/i))}:${pad(part(/(\d+)\s*Menit/i))}:${pad(part(/(\d+)\s*Dtk/i))}`;
  };

  function toast(message, isError = false) {
    const region = $('toastRegion');
    if (!region) return;
    const item = document.createElement('div');
    item.className = `toast${isError ? ' error' : ''}`;
    item.innerHTML = `<span class="toast-icon">${isError ? '!' : '✓'}</span><span class="toast-message">${esc(message)}</span>`;
    region.appendChild(item);
    setTimeout(() => item.remove(), 6000);
  }

  async function api(path, options = {}) {
    const headers = Object.assign({ Accept: 'application/json' }, options.headers || {});
    const method = String(options.method || 'GET').toUpperCase();
    if (method !== 'GET') headers['X-CSRF-Token'] = csrf;
    if (options.body) headers['Content-Type'] = 'application/json';
    const response = await fetch('/api/rtbh/' + path, Object.assign({}, options, { headers }));
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
    return data;
  }

  // ---------------------------------------------------------------- overview
  function drawChart(series) {
    const canvas = $('rtbhChart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const ratio = window.devicePixelRatio || 1;
    const width = canvas.clientWidth || 640;
    // Tinggi ikut ukuran CSS kartu (bukan angka tetap): kalau dipaksa 240 sementara
    // CSS memberi 270px, label sumbu X di bagian bawah ikut terpotong.
    const height = canvas.clientHeight || 240;
    canvas.width = width * ratio;
    canvas.height = height * ratio;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const padLeft = 58, padRight = 12, padTop = 16, padBottom = 26;
    const plotW = Math.max(10, width - padLeft - padRight);
    const plotH = Math.max(10, height - padTop - padBottom);
    const values = series.map((p) => Number(p.total) || 0);

    if (!values.length) {
      ctx.fillStyle = '#8b98a9';
      ctx.font = '12px system-ui, sans-serif';
      ctx.fillText('Belum ada snapshot', padLeft, padTop + 20);
      return;
    }

    const max = Math.max(...values);
    const min = Math.min(...values);
    const span = Math.max(1, max - min);
    const stepX = values.length > 1 ? plotW / (values.length - 1) : 0;
    const yOf = (value) => padTop + plotH - ((value - min) / span) * plotH;

    // grid + label sumbu Y
    ctx.strokeStyle = 'rgba(139,152,169,.22)';
    ctx.fillStyle = '#8b98a9';
    ctx.font = '11px system-ui, sans-serif';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i += 1) {
      const y = padTop + (plotH / 4) * i;
      ctx.beginPath();
      ctx.moveTo(padLeft, y);
      ctx.lineTo(padLeft + plotW, y);
      ctx.stroke();
      const label = max - (span / 4) * i;
      ctx.fillText(fmt.format(Math.round(label)), 4, y + 4);
    }

    // area + garis
    ctx.beginPath();
    values.forEach((value, index) => {
      const x = padLeft + stepX * index;
      const y = yOf(value);
      if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = '#f6821f';
    ctx.lineWidth = 2;
    ctx.stroke();

    ctx.lineTo(padLeft + stepX * (values.length - 1), padTop + plotH);
    ctx.lineTo(padLeft, padTop + plotH);
    ctx.closePath();
    const gradient = ctx.createLinearGradient(0, padTop, 0, padTop + plotH);
    gradient.addColorStop(0, 'rgba(246,130,31,.30)');
    gradient.addColorStop(1, 'rgba(246,130,31,0)');
    ctx.fillStyle = gradient;
    ctx.fill();

    // label sumbu X (maks 6 titik)
    ctx.fillStyle = '#8b98a9';
    const ticks = Math.min(6, values.length);
    for (let i = 0; i < ticks; i += 1) {
      const index = Math.round((values.length - 1) * (i / Math.max(1, ticks - 1)));
      const point = series[index];
      const stamp = String(point.t || '').replace('T', ' ').slice(5, 16);
      ctx.fillText(stamp, padLeft + stepX * index - 18, height - 8);
    }
  }

  async function loadOverview() {
    const [stats, peers, wl, wlAsn, wlGroups] = await Promise.all([
      api(`stats?days=${state.days}`),
      api('peers').catch(() => ({ items: [] })),
      api('whitelist?per=1').catch(() => ({ total: 0 })),
      api('whitelist/asn').catch(() => ({ items: [] })),
      api('whitelist/groups').catch(() => ({ items: [] }))
    ]);

    setText('rtbhKpiPrefix', num(stats.current));
    setText('rtbhKpiSources', num(stats.sources));
    setText('rtbhKpiSourcesDetail', 'relasi prefix ↔ feed');
    setText('rtbhKpiFeeds', num(stats.feeds_enabled));
    const established = (peers.items || []).filter((p) => /estab/i.test(p.state || '')).length;
    const peerItems = peers.items || [];
    const ibgpCount = peerItems.filter((p) => String(p.type || '').toLowerCase() === 'ibgp').length;
    setText('rtbhKpiPeers', `${established}/${peerItems.length}`);
    setText('rtbhKpiPeersDetail', peerItems.length ? `${ibgpCount} iBGP · ${peerItems.length - ibgpCount} eBGP` : 'belum ada peer');
    setText('rtbhOvPeerSummary', peerSummary(peerItems));
    $('rtbhOvPeerRows').innerHTML = peerItems.length
      ? peerItems.map((p) => `<tr>
          <td><strong>${esc(p.name)}</strong></td><td>${esc(p.neighbor_ip)}</td><td>${esc(p.remote_as)}</td>
          <td>${typeChip(p.type)}</td><td>${statusCell(peerKind(p.state), p.state || '—')}</td>
          <td>${esc(p.since || '—')}</td><td>${num(p.imported)}</td><td>${num(p.exported)}</td>
        </tr>`).join('')
      : '<tr><td colspan="8">Belum ada peer.</td></tr>';
    setText('rtbhSnapAt', stats.last_snapshot ? stats.last_snapshot.replace('T', ' ') : 'belum ada snapshot');

    // Whitelist: pisahkan entri manual (IP) dari entri hasil whitelist ASN.
    const whitelistTotal = Number(wl.total || 0);
    const asnPrefixes = (wlGroups.items || []).filter((g) => g.asn).reduce((sum, g) => sum + Number(g.total || 0), 0);
    const asnCount = (wlAsn.items || []).length;
    setText('rtbhOvWlIp', num(Math.max(0, whitelistTotal - asnPrefixes)));
    setText('rtbhOvWlAsn', `${num(asnCount)} ASN`);
    setText('rtbhOvWlAsnPrefix', num(asnPrefixes));
    setText('rtbhOvWlTotal', num(whitelistTotal));

    // Prefix dari peer BGP ber-policy accept-all (ingest seperti feed; is_feed=false)
    const sources = await api('sources').catch(() => ({ items: [] }));
    const peerPrefixes = (sources.items || [])
      .filter((s) => s.is_feed === false)
      .reduce((sum, s) => sum + (Number(s.total) || 0), 0);
    setText('rtbhOvPeerIngest', peerPrefixes ? `${num(peerPrefixes)} prefix` : '—');

    drawChart(stats.series || []);

    const list = await api('blacklist?per=10').catch(() => ({ by_reason: [] }));
    const rows = (list.by_reason || []).map((row) => (
      `<tr><td>${esc(row.reason)}</td><td>${num(row.count)}</td></tr>`
    ));
    $('rtbhReasonRows').innerHTML = rows.length ? rows.join('') : '<tr><td colspan="2">Belum ada data.</td></tr>';
  }

  // --------------------------------------------------------------- blacklist
  async function loadBlacklist() {
    const st = state.blacklist;
    const query = new URLSearchParams({ page: st.page, per: 50, q: st.q, reason: st.reason });
    const data = await api('blacklist?' + query.toString());
    st.pages = data.pages || 1;
    setText('rtbhBlTotal', `${num(data.total)} prefix`);
    setText('rtbhBlPageInfo', `Halaman ${data.page} dari ${data.pages}`);

    const rows = (data.items || []).map((row) => (
      `<tr><td>${esc(row.prefix)}</td><td>${esc(row.reason || '—')}</td><td>${esc((row.created_at || '').replace('T', ' '))}</td>` +
      `<td class="lite-actions"><button class="button danger" type="button" data-rtbh-bl-del="${esc(row.prefix)}">Hapus</button></td></tr>`
    ));
    $('rtbhBlRows').innerHTML = rows.length ? rows.join('') : '<tr><td colspan="4">Tidak ada prefix cocok.</td></tr>';

    const filter = $('rtbhBlReasonFilter');
    if (filter && data.by_reason) {
      const current = filter.value;
      filter.innerHTML = '<option value="">Semua label</option>' + data.by_reason
        .map((row) => `<option value="${esc(row.reason)}">${esc(row.reason)} (${num(row.count)})</option>`).join('');
      filter.value = current;
    }
  }

  // ------------------------------------------------------------------ feeds
  function feedRow(feed) {
    const interval = feed.sync_interval == null ? '<em>global</em>' : `${feed.sync_interval} mnt`;
    const nextRun = feed.next_run_at ? `<br><small class="rtbh-next-run">next ${feed.next_run_at.slice(11, 19)}</small>` : '';
    const status = statusCell(feedKind(feed), feed.enabled ? (feed.last_status || 'AKTIF') : 'BYPASS');
    const last = feed.last_sync_at ? feed.last_sync_at.replace('T', ' ') : '—';
    return `<tr>
      <td><strong>${esc(feed.name)}</strong></td><td>${esc(feed.version)}</td><td>${num(feed.blocks)}</td>
      <td>${interval}${nextRun}</td><td>${status}</td><td>${esc(last)}</td>
      <td class="lite-actions">
        <button class="button subtle" type="button" data-rtbh-feed-edit="${feed.id}">Ubah</button>
        <button class="button subtle" type="button" data-rtbh-feed-sync="${esc(feed.name)}">Sync</button>
        <button class="button subtle" type="button" data-rtbh-feed-toggle="${feed.id}">${feed.enabled ? 'Bypass' : 'Aktifkan'}</button>
        <button class="button danger" type="button" data-rtbh-feed-del="${feed.id}" data-rtbh-feed-name="${esc(feed.name)}">Hapus</button>
      </td></tr>`;
  }

  async function loadFeeds() {
    const data = await api('feeds');
    const rows = (data.items || []).map(feedRow);
    $('rtbhFeedRows').innerHTML = rows.length ? rows.join('') : '<tr><td colspan="7">Belum ada feed.</td></tr>';
    setText('rtbhFeedGlobal', `jadwal global: ${data.global_interval || '—'} jam`);
    state.feedCache = data.items || [];
    const sync = data.sync || {};
    setText('rtbhFeedSyncState', sync.running ? `sync berjalan: ${sync.scope}` : (sync.last ? `terakhir ${sync.last.status} +${sync.last.added}/-${sync.last.deleted}` : 'idle'));
    if (sync.running) scheduleSyncPoll(); else clearSyncPoll();
  }

  function clearSyncPoll() {
    if (state.syncPoll) { clearTimeout(state.syncPoll); state.syncPoll = null; }
  }

  function scheduleSyncPoll() {
    clearSyncPoll();
    state.syncPoll = setTimeout(async () => {
      try {
        const status = await api('feeds/sync/status');
        if (status.running) { setText('rtbhFeedSyncState', `sync berjalan: ${status.scope}`); scheduleSyncPoll(); return; }
        setText('rtbhFeedSyncState', status.last ? `selesai ${status.last.status} +${status.last.added}/-${status.last.deleted}` : 'idle');
        loadFeeds().catch(() => {});
      } catch (error) { setText('rtbhFeedSyncState', 'status tidak terbaca'); }
    }, 4000);
  }

  function fillFeedForm(id) {
    const feed = (state.feedCache || []).find((item) => String(item.id) === String(id));
    if (!feed) return;
    $('rtbhFeedId').value = feed.id;
    $('rtbhFeedName').value = feed.name || '';
    $('rtbhFeedVersion').value = feed.version || 'ipv4';
    $('rtbhFeedURL').value = feed.url || '';
    $('rtbhFeedInterval').value = feed.sync_interval == null ? '' : feed.sync_interval;
    $('rtbhFeedEnabled').checked = !!feed.enabled;
    $('rtbhFeedName').focus();
  }

  function resetFeedForm() {
    $('rtbhFeedId').value = '';
    $('rtbhFeedForm').reset();
    $('rtbhFeedEnabled').checked = true;
  }

  // -------------------------------------------------------------- whitelist
  async function loadWhitelist() {
    const st = state.whitelist;
    const query = new URLSearchParams({ page: st.page, per: 50, q: st.q });
    const [list, asn, groups] = await Promise.all([
      api('whitelist?' + query.toString()),
      api('whitelist/asn'),
      api('whitelist/groups')
    ]);
    st.pages = list.pages || 1;
    setText('rtbhWlTotal', `${num(list.total)} entri`);
    setText('rtbhWlPageInfo', `Halaman ${list.page} dari ${list.pages}`);

    const rows = (list.items || []).map((row) => (
      `<tr><td>${esc(row.prefix)}</td><td>${esc(row.reason || '—')}</td><td>${esc((row.created_at || '').replace('T', ' '))}</td>` +
      `<td class="lite-actions"><button class="button danger" type="button" data-rtbh-wl-del="${esc(row.prefix)}">Cabut</button></td></tr>`
    ));
    $('rtbhWlRows').innerHTML = rows.length ? rows.join('') : '<tr><td colspan="4">Whitelist kosong.</td></tr>';

    const asnRows = (asn.items || []).map((row) => (
      `<tr><td><strong>AS${esc(row.asn)}</strong></td><td>${esc(row.note || '—')}</td><td>${num(row.entries)}</td>` +
      `<td class="lite-actions"><button class="button danger" type="button" data-rtbh-wlasn-del="${esc(row.asn)}">Cabut</button></td></tr>`
    ));
    $('rtbhWlAsnRows').innerHTML = asnRows.length ? asnRows.join('') : '<tr><td colspan="4">Belum ada whitelist ASN.</td></tr>';
    setText('rtbhWlAsnCount', `${(asn.items || []).length} ASN`);

    const groupItems = groups.items || [];
    setText('rtbhWlGroupCount', `${groupItems.length} grup`);
    const groupRows = groupItems.map((group) => {
      const kind = group.asn ? 'ASN' : (/^feed:/i.test(group.label) ? 'Feed' : 'Manual');
      const badge = group.asn ? `<strong>AS${esc(group.asn)}</strong>` : esc(group.label);
      return `<tr><td>${badge}</td><td>${kind}</td><td>${num(group.total)}</td>` +
        `<td class="lite-actions"><button class="button danger" type="button" data-rtbh-wlgroup-del="${esc(group.label)}" data-rtbh-wlgroup-total="${group.total}">Hapus grup</button></td></tr>`;
    });
    $('rtbhWlGroupRows').innerHTML = groupRows.length ? groupRows.join('') : '<tr><td colspan="4">Belum ada data.</td></tr>';
  }

  // ------------------------------------------------------------------ peers
  async function loadPeers() {
    const data = await api('peers');
    const items = data.items || [];
    setText('rtbhPeerLocalAs', `local AS ${data.local_as || '—'}`);
    setText('rtbhPeerCount', peerSummary(items));
    if ($('rtbhLocalAs') && !$('rtbhLocalAs').value) $('rtbhLocalAs').value = data.local_as || '';

    const cards = items.map((peer) => {
      const stateShort = /estab/i.test(peer.state || '') ? 'Up' : (peer.state || '—');
      const badge = `<span title="${esc(peer.state || '')}">${statusCell(peerKind(peer.state), stateShort)}</span>`;
      const multihop = peer.multihop ? String(peer.multihop) : 'direct';
      const source = peer.source_address || 'auto';
      const filterIn = (peer.filter_in || '').trim() || 'reject';
      const filterOut = (peer.filter_out || '').trim() || 'reject';
      const communities = (peer.communities || '').trim() || 'default 65535:666';
      // Semua parameter konfigurasi peer ditampilkan, bukan hanya kolom tabel.
      const facts = [
        ['Neighbor', peer.neighbor_ip],
        ['Remote AS', `AS${peer.remote_as}`],
        ['Multihop', multihop],
        ['Source', source],
        ['Filter in', filterIn],
        ['Filter out', filterOut],
        ['Communities', communities],
        ['Uptime', shortUptime(peer.since)],
        ['Rute in / out', `${num(peer.imported)} / ${num(peer.exported)}`],
        ['Status', peer.enabled ? 'aktif' : 'nonaktif']
      ];
      const factHtml = facts.map(([label, value]) =>
        `<div><dt>${esc(label)}</dt><dd title="${esc(value)}">${esc(value)}</dd></div>`).join('');
      return `<article class="rtbh-peer-card${peer.enabled ? '' : ' is-off'}">
        <header>
          <div class="rtbh-peer-title"><strong>${esc(peer.name)}</strong><small>${esc(peer.neighbor_ip)}</small></div>
          <div class="rtbh-peer-tags">${typeChip(peer.type)}${badge}</div>
        </header>
        <dl class="rtbh-peer-facts">${factHtml}</dl>
        <footer>
          <button class="button subtle" type="button" data-rtbh-peer-toggle="${peer.id}" data-rtbh-peer-enabled="${peer.enabled ? '1' : '0'}" data-rtbh-peer-name="${esc(peer.name)}">${peer.enabled ? 'Nonaktifkan' : 'Aktifkan'}</button>
          <button class="button subtle" type="button" data-rtbh-peer-edit="${peer.id}">Ubah</button>
          <button class="button danger" type="button" data-rtbh-peer-del="${peer.id}" data-rtbh-peer-name="${esc(peer.name)}">Hapus</button>
        </footer>
      </article>`;
    });
    $('rtbhPeerRows').innerHTML = cards.length ? cards.join('') : '<p class="lite-note">Belum ada peer.</p>';
    state.peerCache = items;
  }

  function fillPeerForm(id) {
    const peer = (state.peerCache || []).find((item) => String(item.id) === String(id));
    if (!peer) return;
    $('rtbhPeerId').value = peer.id;
    $('rtbhPeerName').value = peer.name || '';
    $('rtbhPeerIP').value = peer.neighbor_ip || '';
    $('rtbhPeerRemoteAs').value = peer.remote_as || '';
    $('rtbhPeerMultihop').value = peer.multihop == null ? '' : peer.multihop;
    $('rtbhPeerSource').value = peer.source_address || '';
    $('rtbhPeerIn').value = peer.filter_in || '';
    $('rtbhPeerOut').value = peer.filter_out || '';
    $('rtbhPeerComm').value = peer.communities || '';
  }

  function resetPeerForm() {
    $('rtbhPeerId').value = '';
    $('rtbhPeerForm').reset();
  }

  // ------------------------------------------------------- RTBH inspector
  // Cari satu IP di database blacklist: prefix yang mencakup + sumber (feed/peer).
  async function loadInspector() {
    if ($('rtbhInspectIp')) $('rtbhInspectIp').focus();
  }

  async function runInspect(ip) {
    const data = await api('inspect?ip=' + encodeURIComponent(ip));
    const matches = data.matches || [];
    const wl = data.whitelist || [];

    const badge = $('rtbhInspectBadge');
    if (badge) {
      badge.textContent = data.blocked ? 'DIBLOKIR' : (data.whitelisted ? 'WHITELIST' : 'TIDAK DIBLOKIR');
    }
    setText('rtbhInspectSummary', data.blocked
      ? `${data.ip} diblokir oleh ${matches.length} prefix · sumber: ${(data.sources || []).join(', ') || '—'}`
      : `${data.ip} tidak ada di database blacklist${data.whitelisted ? ' (dilindungi whitelist)' : ''}.`);

    const rows = matches.map((m) => {
      const chips = (m.sources || []).map((s) =>
        `<span class="rtbh-chip ${s.kind === 'feed' ? 'ibgp' : 'ebgp'}" title="${esc(s.kind)}">${esc(s.name)}</span>`
      ).join(' ');
      return `<tr>
        <td>${esc(m.prefix)}</td>
        <td>${esc(m.reason || '—')}</td>
        <td>${chips || '—'}</td>
        <td>${esc((m.created_at || '—').replace('T', ' '))}</td></tr>`;
    });
    $('rtbhInspectRows').innerHTML = rows.length
      ? rows.join('')
      : '<tr><td colspan="4">Tidak ada prefix blacklist yang mencakup IP ini.</td></tr>';

    setText('rtbhInspectNote', wl.length
      ? `Dilindungi whitelist: ${wl.map((w) => w.prefix + (w.reason ? ` (${w.reason})` : '')).join(', ')}`
      : 'Tidak ada entri whitelist yang mencakup IP ini.');
    setText('rtbhInspectStatus', `Diperiksa: ${data.ip}`);
  }

  // ------------------------------------------------------------------- logs
  // Satu halaman untuk dua sumber:
  //   RTBH -> API v1 /logs (system_logs: feed, whitelist, BIRD)
  //   DNS  -> /api/actions (aksi dashboard + event systemd)
  // Penggabungan, filter, dan paginasi dilakukan di klien (RTBH maks 500/permintaan).
  async function loadLogs() {
    const st = state.logs;
    const per = st.size || 50;
    const source = st.source || 'all';
    // Waktu dua sumber berbeda format (RTBH: "YYYY-MM-DD HH:MM:SS" lokal,
    // DNS: RFC3339 UTC) -> jadikan epoch dulu supaya penggabungan urutannya benar.
    const stamp = (value) => {
      const parsed = Date.parse(value || '');
      return Number.isNaN(parsed) ? 0 : parsed;
    };
    const show = (ts, fallback) => {
      if (!ts) return fallback || '—';
      const d = new Date(ts);
      const p = (n) => String(n).padStart(2, '0');
      return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
    };
    let items = [];

    if (source !== 'dns') {
      const query = new URLSearchParams({ page: 1, per: 500, level: st.level || 'ALL', q: st.q || '' });
      const data = await api('logs?' + query.toString());
      items = items.concat((data.items || []).map((row) => ({
        ts: stamp(row.timestamp),
        time: row.timestamp || '',
        source: 'RTBH',
        level: String(row.level || '').toUpperCase(),
        action: row.action || '—',
        detail: row.message || ''
      })));
    }

    if (source !== 'rtbh') {
      const actions = await fetch('/api/actions', { headers: { Accept: 'application/json' } })
        .then((response) => (response.ok ? response.json() : []))
        .catch(() => []);
      items = items.concat((actions || []).map((row) => {
        const value = row.finished || row.started || '';
        return {
          ts: stamp(value),
          time: value,
          source: 'DNS',
          level: String(row.status || '').toUpperCase(),
          action: row.action || '—',
          detail: [row.message, row.detail].filter(Boolean).join(' — '),
          origin: row.origin || ''
        };
      }));
    }

    if (st.level && st.level !== 'ALL') items = items.filter((row) => row.level === st.level);
    if (st.q) {
      const q = st.q.toLowerCase();
      items = items.filter((row) => `${row.action} ${row.detail}`.toLowerCase().includes(q));
    }
    items.sort((a, b) => b.ts - a.ts);

    const pages = Math.max(1, Math.ceil(items.length / per));
    st.page = Math.min(Math.max(1, st.page || 1), pages);
    st.pages = pages;
    const slice = items.slice((st.page - 1) * per, st.page * per);

    const rows = slice.map((row) => {
      const kind = row.level === 'ERROR' ? 'bad' : (row.level === 'SUCCESS' || row.level === 'OK' ? 'ok' : 'warn');
      const when = show(row.ts, row.time);
      const systemd = row.origin === 'system' ? ' <span class="form-status">systemd</span>' : '';
      return `<tr>
        <td>${esc(when)}</td>
        <td><span class="rtbh-chip ${row.source === 'RTBH' ? 'ibgp' : 'ebgp'}">${row.source}</span></td>
        <td>${statusCell(kind, row.level || '—')}</td>
        <td>${esc(row.action)}${systemd}</td>
        <td>${esc(row.detail || '—')}</td></tr>`;
    });
    $('logRows').innerHTML = rows.length ? rows.join('') : '<tr><td colspan="5">Belum ada log untuk filter ini.</td></tr>';
    setText('logPageInfo', `${num(items.length)} baris · halaman ${st.page}/${pages}`);
    const clear = $('logClearRtbh');
    if (clear) clear.disabled = source === 'dns';
  }

  // --------------------------------------------------------------- settings
  async function loadSettings() {
    const data = await api('settings');
    if ($('rtbhSetInterval')) $('rtbhSetInterval').value = data.sync_interval || '';
    setText('rtbhSetStatus', 'tersimpan');
    const health = await api('health').catch(() => null);
    if (health) {
      const counts = health.db || {};
      const peers = Object.entries((health.bird || {}).protocols || {})
        .map(([name, info]) => `${name}: ${info.state}`).join(' · ');
      if ($('rtbhBirdInfo')) {
        const ringkas =
          `Prefix aktif ${fmt.format(counts.blackholes || 0)} · whitelist ${fmt.format(counts.whitelist || 0)} · feed ${counts.feeds || 0} · peer ${counts.peers || 0}` +
          (peers ? ` — ${peers}` : ' — BIRD belum punya peer');
        $('rtbhBirdInfo').textContent = ringkas;
        $('rtbhBirdInfo').title = ringkas;
      }
      // Status BIRD ringkas di kartu "Sinkronisasi BIRD".
      const birdStatus = $('opBirdStatus');
      if (birdStatus) {
        const states = Object.entries((health.bird || {}).protocols || {});
        const established = states.filter(([, info]) => String(info.state).toLowerCase() === 'established').length;
        const ok = !!(health.db || {}).ok;
        birdStatus.innerHTML = `<span class="lite-dot ${established && ok ? 'ok' : 'warn'}"></span>` +
          `BIRD ${established}/${states.length} peer established · konfigurasi ${ok ? 'sinkron' : 'perlu dicek'}`;
      }
    }
  }

  // ------------------------------------------------------------ bind events
  function bindOnce() {
    if (state.bound) return;
    state.bound = true;

    // overview
    document.querySelectorAll('[data-rtbh-days]').forEach((button) => {
      button.addEventListener('click', () => {
        state.days = Number(button.dataset.rtbhDays) || 7;
        document.querySelectorAll('[data-rtbh-days]').forEach((node) => node.classList.toggle('active', node === button));
        loadOverview().catch((error) => toast(error.message, true));
      });
    });
    $('rtbhRefreshOverview')?.addEventListener('click', () => loadOverview().catch((error) => toast(error.message, true)));
    $('rtbhOvPeerRefresh')?.addEventListener('click', () => loadOverview().catch((error) => toast(error.message, true)));

    // blacklist
    $('rtbhBlForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      try {
        const result = await api('blacklist/add', {
          method: 'POST',
          body: JSON.stringify({
            prefixes: $('rtbhBlPrefixes').value,
            reason: $('rtbhBlReason').value || 'Manual',
            // Blokir manual dikunci host-only oleh server; tidak ada parameter panjang prefix.
          })
        });
        toast(`${result.inserted} prefix ditambahkan${result.invalid ? `, ${result.invalid} ditolak` : ''}`);
        $('rtbhBlPrefixes').value = '';
        state.blacklist.page = 1;
        await loadBlacklist();
      } catch (error) { toast(error.message, true); }
    });
    $('rtbhBlSearch')?.addEventListener('input', debounce(() => {
      state.blacklist.q = $('rtbhBlSearch').value.trim();
      state.blacklist.page = 1;
      loadBlacklist().catch((error) => toast(error.message, true));
    }, 400));
    $('rtbhBlReasonFilter')?.addEventListener('change', () => {
      state.blacklist.reason = $('rtbhBlReasonFilter').value;
      state.blacklist.page = 1;
      loadBlacklist().catch((error) => toast(error.message, true));
    });
    $('rtbhBlPrev')?.addEventListener('click', () => {
      if (state.blacklist.page > 1) { state.blacklist.page -= 1; loadBlacklist().catch((e) => toast(e.message, true)); }
    });
    $('rtbhBlNext')?.addEventListener('click', () => {
      if (state.blacklist.page < state.blacklist.pages) { state.blacklist.page += 1; loadBlacklist().catch((e) => toast(e.message, true)); }
    });
    $('rtbhBlClear')?.addEventListener('click', async () => {
      if (!confirm('Hapus SEMUA prefix blackhole? Feed akan mengisi ulang pada sync berikutnya.')) return;
      try {
        const result = await api('blacklist/clear', { method: 'POST' });
        toast(`${result.deleted} prefix dihapus`);
        await loadBlacklist();
      } catch (error) { toast(error.message, true); }
    });

    // feeds
    $('rtbhFeedForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      try {
        const payload = {
          id: $('rtbhFeedId').value || null,
          name: $('rtbhFeedName').value.trim(),
          url: $('rtbhFeedURL').value.trim(),
          version: $('rtbhFeedVersion').value,
          sync_interval: $('rtbhFeedInterval').value,
          enabled: $('rtbhFeedEnabled').checked ? '1' : '0'
        };
        await api('feeds', { method: 'POST', body: JSON.stringify(payload) });
        toast('Feed disimpan');
        resetFeedForm();
        await loadFeeds();
      } catch (error) { toast(error.message, true); }
    });
    $('rtbhFeedReset')?.addEventListener('click', resetFeedForm);
    $('rtbhFeedSyncAll')?.addEventListener('click', async () => {
      try {
        await api('feeds/sync', { method: 'POST', body: JSON.stringify({}) });
        toast('Sync semua feed dimulai');
        setText('rtbhFeedSyncState', 'sync berjalan: semua feed');
        scheduleSyncPoll();
      } catch (error) { toast(error.message, true); }
    });

    // whitelist
    $('rtbhWlForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      const wlButton = event.submitter || $('rtbhWlForm').querySelector('button[type="submit"]');
      if (wlButton?.disabled) return;
      const wlLabel = wlButton?.textContent;
      if (wlButton) { wlButton.disabled = true; wlButton.textContent = 'Menyimpan…'; }
      try {
        const result = await api('whitelist/add', {
          method: 'POST',
          body: JSON.stringify({ prefixes: $('rtbhWlPrefixes').value, reason: $('rtbhWlReason').value || 'Manual' })
        });
        toast(`${result.added} entri whitelist, ${result.removed_blackholes} blok dicabut`);
        $('rtbhWlPrefixes').value = '';
        await loadWhitelist();
      } catch (error) { toast(error.message, true); }
      finally { if (wlButton) { wlButton.disabled = false; wlButton.textContent = wlLabel; } }
    });
    $('rtbhWlAsnForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      // Kunci tombol selama request: klik ganda sebelumnya membuat request paralel
      // untuk ASN yang sama saling menunggu lock sampai API penuh.
      const button = event.submitter || $('rtbhWlAsnForm').querySelector('button[type="submit"]');
      if (button?.disabled) return;
      const label = button?.textContent;
      if (button) { button.disabled = true; button.textContent = 'Mengambil…'; }
      try {
        const result = await api('whitelist/asn/add', {
          method: 'POST',
          body: JSON.stringify({
            asn: $('rtbhWlAsn').value,
            note: $('rtbhWlAsnNote').value,
            aggregate: $('rtbhWlAsnAggregate').checked ? '1' : '0'
          })
        });
        toast(`AS${result.asn}: ${result.added} prefix dilindungi`);
        $('rtbhWlAsn').value = '';
        await loadWhitelist();
      } catch (error) { toast(error.message, true); }
      finally { if (button) { button.disabled = false; button.textContent = label; } }
    });
    $('rtbhWlSearch')?.addEventListener('input', debounce(() => {
      state.whitelist.q = $('rtbhWlSearch').value.trim();
      state.whitelist.page = 1;
      loadWhitelist().catch((error) => toast(error.message, true));
    }, 400));
    $('rtbhWlGroupRefresh')?.addEventListener('click', () => loadWhitelist().catch((error) => toast(error.message, true)));
    $('rtbhWlPrev')?.addEventListener('click', () => {
      if (state.whitelist.page > 1) { state.whitelist.page -= 1; loadWhitelist().catch((e) => toast(e.message, true)); }
    });
    $('rtbhWlNext')?.addEventListener('click', () => {
      if (state.whitelist.page < state.whitelist.pages) { state.whitelist.page += 1; loadWhitelist().catch((e) => toast(e.message, true)); }
    });

    // peers
    $('rtbhPeerForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      const payload = {
        name: $('rtbhPeerName').value.trim(),
        neighbor_ip: $('rtbhPeerIP').value.trim(),
        remote_as: $('rtbhPeerRemoteAs').value,
        multihop: $('rtbhPeerMultihop').value,
        source_address: $('rtbhPeerSource').value.trim(),
        filter_in: $('rtbhPeerIn').value.trim(),
        filter_out: $('rtbhPeerOut').value.trim(),
        communities: $('rtbhPeerComm').value.trim()
      };
      try {
        await api('peers/add', { method: 'POST', body: JSON.stringify(payload) });
        toast('Peer disimpan & BIRD disinkronkan');
        resetPeerForm();
        await loadPeers();
      } catch (error) { toast(error.message, true); }
    });
    $('rtbhPeerReset')?.addEventListener('click', resetPeerForm);
    $('rtbhLocalAsForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      try {
        const result = await api('peers/local-as', { method: 'POST', body: JSON.stringify({ local_as: $('rtbhLocalAs').value }) });
        toast(`Local AS ${result.local_as} diterapkan`);
        await loadPeers();
      } catch (error) { toast(error.message, true); }
    });

    // RTBH inspector
    $('rtbhInspectForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      const ip = ($('rtbhInspectIp')?.value || '').trim();
      if (!ip) return;
      try { await runInspect(ip); } catch (error) { toast(error.message, true); }
    });

    // logs (satu halaman, dua sumber)
    $('logRefresh')?.addEventListener('click', () => loadLogs().catch((error) => toast(error.message, true)));
    $('logSource')?.addEventListener('change', () => {
      state.logs.source = $('logSource').value;
      state.logs.page = 1;
      loadLogs().catch((error) => toast(error.message, true));
    });
    $('logSearch')?.addEventListener('input', debounce(() => {
      state.logs.q = $('logSearch').value.trim();
      state.logs.page = 1;
      loadLogs().catch((error) => toast(error.message, true));
    }, 400));
    $('logLevel')?.addEventListener('change', () => {
      state.logs.level = $('logLevel').value;
      state.logs.page = 1;
      loadLogs().catch((error) => toast(error.message, true));
    });
    $('logPrev')?.addEventListener('click', () => {
      if (state.logs.page > 1) { state.logs.page -= 1; loadLogs().catch((e) => toast(e.message, true)); }
    });
    $('logNext')?.addEventListener('click', () => {
      if (state.logs.page < state.logs.pages) { state.logs.page += 1; loadLogs().catch((e) => toast(e.message, true)); }
    });
    $('logClearRtbh')?.addEventListener('click', async () => {
      if (!confirm('Hapus seluruh log RTBH? Log DNS (activity) tidak terpengaruh.')) return;
      try {
        const result = await api('logs/clear', { method: 'POST' });
        toast(`${result.deleted} baris log RTBH dihapus`);
        state.logs.page = 1;
        await loadLogs();
      } catch (error) { toast(error.message, true); }
    });

    // settings (kartu RTBH di halaman Operations; Local AS ada di halaman RTBH peers)
    $('rtbhSetForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      try {
        await api('settings', {
          method: 'POST',
          body: JSON.stringify({ sync_interval: $('rtbhSetInterval').value })
        });
        toast('Settings disimpan');
        await loadSettings();
      } catch (error) { toast(error.message, true); }
    });
    $('rtbhBirdSync')?.addEventListener('click', async () => {
      try {
        const result = await api('bird/sync', { method: 'POST' });
        toast(result.synced ? `BIRD tersinkron (${result.elapsed}s)` : 'Sync BIRD gagal — cek log', !result.synced);
        await loadSettings();
      } catch (error) { toast(error.message, true); }
    });

    // delegasi tombol di tabel (tanpa onclick inline)
    document.addEventListener('click', async (event) => {
      const button = event.target.closest('button[data-rtbh-bl-del],button[data-rtbh-feed-edit],button[data-rtbh-feed-sync],button[data-rtbh-feed-toggle],button[data-rtbh-feed-del],button[data-rtbh-wl-del],button[data-rtbh-wlgroup-del],button[data-rtbh-wlasn-del],button[data-rtbh-peer-edit],button[data-rtbh-peer-toggle],button[data-rtbh-peer-del]');
      if (!button) return;
      const dataset = button.dataset;
      try {
        if (dataset.rtbhBlDel) {
          await api('blacklist/delete', { method: 'POST', body: JSON.stringify({ prefixes: [dataset.rtbhBlDel] }) });
          toast(`${dataset.rtbhBlDel} dihapus`);
          await loadBlacklist();
        } else if (dataset.rtbhFeedEdit) {
          fillFeedForm(dataset.rtbhFeedEdit);
          // Gulir ke kartu "Tambah / ubah feed" di atas tabel lalu fokus ke Nama.
          $('rtbhFeedForm')?.closest('.settings-card')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
          setTimeout(() => $('rtbhFeedName')?.focus({ preventScroll: true }), 350);
        } else if (dataset.rtbhFeedSync) {
          await api('feeds/sync', { method: 'POST', body: JSON.stringify({ name: dataset.rtbhFeedSync }) });
          toast(`Sync ${dataset.rtbhFeedSync} dimulai`);
          scheduleSyncPoll();
        } else if (dataset.rtbhFeedToggle) {
          const result = await api('feeds/toggle', { method: 'POST', body: JSON.stringify({ id: dataset.rtbhFeedToggle }) });
          toast(`Feed ${result.enabled ? 'diaktifkan' : 'di-bypass'}${result.removed ? `, ${result.removed} blok dicabut` : ''}`);
          await loadFeeds();
        } else if (dataset.rtbhFeedDel) {
          if (!confirm(`Hapus feed ${dataset.rtbhFeedName}? Prefix miliknya akan dicabut.`)) return;
          const result = await api('feeds/delete', { method: 'POST', body: JSON.stringify({ id: dataset.rtbhFeedDel }) });
          toast(`Feed dihapus, ${result.removed} blok dicabut`);
          await loadFeeds();
        } else if (dataset.rtbhWlDel) {
          await api('whitelist/delete', { method: 'POST', body: JSON.stringify({ prefix: dataset.rtbhWlDel }) });
          toast('Whitelist dicabut');
          await loadWhitelist();
        } else if (dataset.rtbhWlgroupDel) {
          const total = dataset.rtbhWlgroupTotal || '?';
          if (!confirm(`Hapus grup "${dataset.rtbhWlgroupDel}" beserta ${total} prefix di dalamnya?`)) return;
          const result = await api('whitelist/group/delete', { method: 'POST', body: JSON.stringify({ label: dataset.rtbhWlgroupDel }) });
          toast(`Grup ${result.label} dicabut (${result.entries} entri)`);
          await loadWhitelist();
        } else if (dataset.rtbhWlasnDel) {
          const result = await api('whitelist/asn/delete', { method: 'POST', body: JSON.stringify({ asn: dataset.rtbhWlasnDel }) });
          toast(`AS${dataset.rtbhWlasnDel} dicabut (${result.entries} entri)`);
          await loadWhitelist();
        } else if (dataset.rtbhPeerEdit) {
          fillPeerForm(dataset.rtbhPeerEdit);
          // Gulir otomatis ke kartu "Tambah / ubah peer" di bawah kartu status.
          $('rtbhPeerForm')?.closest('.settings-card')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
          setTimeout(() => $('rtbhPeerName')?.focus({ preventScroll: true }), 350);
        } else if (dataset.rtbhPeerToggle) {
          const wasEnabled = dataset.rtbhPeerEnabled === '1';
          if (wasEnabled && !confirm(`Nonaktifkan peer ${dataset.rtbhPeerName}? Sesi BGP diputus dan rutenya ditarik dari BIRD.`)) return;
          const result = await api('peers/toggle', { method: 'POST', body: JSON.stringify({ id: dataset.rtbhPeerToggle }) });
          toast(`Peer ${result.name} ${result.enabled ? 'diaktifkan' : 'dinonaktifkan'}${result.synced ? '' : ' (sync BIRD gagal)'}`);
          await loadPeers();
        } else if (dataset.rtbhPeerDel) {
          if (!confirm(`Hapus peer ${dataset.rtbhPeerName}?`)) return;
          await api('peers/delete', { method: 'POST', body: JSON.stringify({ id: dataset.rtbhPeerDel }) });
          toast('Peer dihapus');
          await loadPeers();
        }
      } catch (error) { toast(error.message, true); }
    });
  }

  function debounce(fn, wait) {
    let timer = null;
    return (...args) => { clearTimeout(timer); timer = setTimeout(() => fn(...args), wait); };
  }

  const loaders = {
    'rtbh-overview': loadOverview,
    'rtbh-blacklist': loadBlacklist,
    'rtbh-feeds': loadFeeds,
    'rtbh-whitelist': loadWhitelist,
    'rtbh-peers': loadPeers,
    'rtbh-inspector': loadInspector,
    'logs': loadLogs,
    'operations': loadSettings
  };

  window.Rtbh = {
    load(page) {
      const loader = loaders[page];
      if (!loader) return;
      bindOnce();
      loader().catch((error) => toast(error.message, true));
    }
  };

  // Jaring pengaman: kalau app.js belum memanggil (mis. hash langsung), muat
  // halaman RTBH yang sedang aktif setelah DOM siap.
  document.addEventListener('DOMContentLoaded', () => {
    const page = (location.hash || '').replace('#', '');
    if (loaders[page]) setTimeout(() => window.Rtbh.load(page), 60);
  });
})();
