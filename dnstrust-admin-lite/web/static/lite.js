(() => {
  'use strict';
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || '';
  const $ = (id) => document.getElementById(id);
  const escapeHTML = (value) => { const node = document.createElement('span'); node.textContent = value ?? ''; return node.innerHTML; };
  const fmtDate = (value) => {
    if (!value) return '—';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString('id-ID', {dateStyle:'medium', timeStyle:'short'});
  };
  async function api(path, options = {}) {
    const headers = Object.assign({'Accept':'application/json'}, options.headers || {});
    // CSRF wajib untuk SEMUA method non-GET, termasuk POST tanpa body
    // (apply/dedupe/logout). Sebelumnya hanya dikirim saat ada body → 403.
    const method = String(options.method || 'GET').toUpperCase();
    if (method !== 'GET') headers['X-CSRF-Token'] = csrf;
    if (options.body) headers['Content-Type'] = 'application/json';
    const response = await fetch(path, Object.assign({}, options, {headers}));
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(data.error || `HTTP ${response.status}`);
      error.conflicts = data.conflicts; error.busy = data.busy; error.progress = data.progress;
      error.actionId = data.action_id; error.elapsed = data.elapsed_s; error.status = response.status;
      error.forceRequired = data.force_required; error.activeIface = data.active_iface; error.hint = data.hint;
      throw error;
    }
    return data;
  }
  function toast(message, error = false) {
    const region = $('toastRegion'); if (!region) return;
    const item = document.createElement('div'); item.className = `toast${error ? ' error' : ''}`;
    item.innerHTML = `<span class="toast-icon">${error ? '!' : '✓'}</span><span class="toast-message">${escapeHTML(message)}</span>`;
    region.appendChild(item);
    setTimeout(() => item.remove(), 5200);
  }
  function note(node, message, error = false) {
    if (!node) return;
    node.hidden = !message;
    node.textContent = message || '';
    node.classList.toggle('danger', error);
  }
  const badgeLabel = {ok:'Sehat', degraded:'Degraded', error:'Error', unknown:'Belum ada status'};

  async function loadSources() {
    const body = $('sourceList'); if (!body) return;
    try {
      const sources = await api('/api/sources');
      if (!sources.length) { body.innerHTML = '<tr><td colspan="7">Belum ada sumber.</td></tr>'; return; }
      body.innerHTML = sources.map(src => {
        const isAXFR = (src.kind || 'http') === 'axfr';
        const urlCell = isAXFR
          ? '<span class="lite-note-inline">AXFR · master BIND9 (otomatis)</span>'
          : escapeHTML(src.url);
        const actions = isAXFR
          ? '<span class="lite-note-inline">Dikelola dnstrust-komdigi-sync</span>'
          : `<button class="button subtle" type="button" data-source-test="${escapeHTML(src.url)}">Uji</button>
          <button class="button subtle" type="button" data-source-edit="${escapeHTML(src.name)}">Edit</button>
          <button class="button danger" type="button" data-source-delete="${escapeHTML(src.name)}">Hapus</button>`;
        return `<tr>
        <td><strong>${escapeHTML(src.name)}</strong></td>
        <td class="lite-url">${urlCell}</td>
        <td>${escapeHTML(src.format)}</td>
        <td><span class="lite-dot ${src.status === 'ok' ? 'ok' : src.status === 'degraded' ? 'warn' : 'bad'}"></span>${escapeHTML(badgeLabel[src.status] || src.status)}</td>
        <td>${Number(src.count || 0).toLocaleString('id-ID')}</td>
        <td>${fmtDate(src.fetched_at)}</td>
        <td class="lite-actions">${actions}</td>
      </tr>`;
      }).join('');
      body.querySelectorAll('[data-source-delete]').forEach(button => button.addEventListener('click', async () => {
        if (!confirm(`Hapus sumber ${button.dataset.sourceDelete}?`)) return;
        try { await api('/api/sources/delete', {method:'POST', body:JSON.stringify({name:button.dataset.sourceDelete})}); toast('Sumber dihapus'); loadSources(); }
        catch (error) { toast(error.message, true); }
      }));
      body.querySelectorAll('[data-source-test]').forEach(button => button.addEventListener('click', async () => {
        const resultNode = $('sourceTestResult');
        note(resultNode, 'Menguji URL…');
        try {
          const result = await api('/api/sources/test', {method:'POST', body:JSON.stringify({url:button.dataset.sourceTest, format:$('sourceFormat')?.value || 'auto'})});
          note(resultNode, `Format ${result.detected_format} · ${result.domains.toLocaleString('id-ID')} domain · ${result.bytes.toLocaleString('id-ID')} byte · contoh: ${(result.samples || []).join(', ')}`);
        } catch (error) { note(resultNode, error.message, true); }
      }));
      body.querySelectorAll('[data-source-edit]').forEach(button => button.addEventListener('click', () => {
        const src = sources.find(item => item.name === button.dataset.sourceEdit); if (!src) return;
        $('sourceName').value = src.name; $('sourceURL').value = src.url; $('sourceFormat').value = src.format;
        $('sourceMinDomains').value = src.min_domains || 0; $('sourceMinBytes').value = src.min_bytes || 0;
        $('sourceEnabled').checked = src.enabled; $('sourceForm').dataset.originalName = src.name;
        $('sourceName').scrollIntoView({block:'center', behavior:'smooth'});
      }));
    } catch (error) { body.innerHTML = `<tr><td colspan="7">${escapeHTML(error.message)}</td></tr>`; }
  }

  function describeProgress(progress) {
    if (!progress) return '';
    const parts = [];
    if (progress.total) parts.push(`${progress.done}/${progress.total} sumber`);
    if (progress.sources) parts.push(progress.sources);
    if (progress.last_line) parts.push(progress.last_line);
    return parts.join(' · ');
  }

  async function showBusy(error) {
    const host = $('sourceJobStatus');
    const elapsed = Number(error.elapsed || 0);
    if (host) {
      host.hidden = false;
      host.className = 'lite-note danger';
      host.textContent = `Update feed masih berjalan (${elapsed}s) — permintaan ditolak. ${describeProgress(error.progress)}`;
    }
    toast(`Update masih berjalan (${elapsed}s), progres: ${describeProgress(error.progress) || 'menyiapkan'}`, true);
    if (error.actionId) await pollAutoUpdate(null, error.actionId);
  }

  async function pollAutoUpdate(sourceName, knownActionId) {
    const host = $('sourceJobStatus');
    if (host) { host.hidden = false; host.className = 'lite-note'; host.textContent = sourceName ? `Menjalankan update blacklist untuk sumber ${sourceName}…` : 'Memantau update blacklist yang sedang berjalan…'; }
    for (let attempt = 0; attempt < 900; attempt++) {
      await new Promise(resolve => setTimeout(resolve, 2000));
      let actions;
      try { actions = await api('/api/actions'); } catch { continue; }
      const action = knownActionId
        ? actions.find(item => item.id === knownActionId)
        : actions.find(item => item.action === 'update_blacklist');
      if (!action || (action.status !== 'success' && action.status !== 'error')) {
        if (host && attempt % 5 === 0) {
          let progressText = '';
          try {
            const progress = await api('/api/blacklist/progress');
            progressText = progress && progress.state === 'running' ? describeProgress(progress) : '';
          } catch {}
          host.className = 'lite-note';
          host.textContent = `Update blacklist berjalan (${Math.round(attempt * 2)}s)${sourceName ? ' untuk ' + sourceName : ''}${progressText ? ' · ' + progressText : '…'}`;
        }
        continue;
      }
      if (host) {
        host.hidden = false;
        host.className = action.status === 'success' ? 'lite-note' : 'lite-note danger';
        host.textContent = action.status === 'success'
          ? `Update selesai · ${action.detail || action.message}`
          : `Update gagal · ${action.message}`;
      }
      toast(action.status === 'success' ? `Feed diperbarui · ${action.detail || 'selesai'}` : `Update gagal: ${action.message}`, action.status !== 'success');
      await loadSources();
      return;
    }
    if (host) { host.className = 'lite-note danger'; host.textContent = 'Update belum selesai setelah 30 menit; cek Activity log.'; }
  }

  let manualTimer = null;
  function scheduleManualPoll() {
    clearTimeout(manualTimer);
    manualTimer = setTimeout(async () => {
      const state = await loadManual();
      if (state && (state.pending || state.job_active)) scheduleManualPoll();
    }, 1500);
  }
  async function loadManual() {
    const body = $('manualList'); if (!body) return null;
    try {
      const state = await api('/api/manual-blacklist');
      const badge = $('manualBadge');
      if (badge) {
        badge.className = `form-status ${state.job_active ? 'loading' : state.last_result === 'error' ? 'error' : state.pending ? 'dirty' : 'saved'}`;
        badge.textContent = state.job_active ? 'Menerapkan…' : state.last_result === 'error' ? 'Gagal' : state.pending ? 'Pending apply' : `${state.total} domain${state.duplicates ? ` · ${state.duplicates} duplikat` : ''}`;
      }
      $('manualApplyButton').hidden = !(state.pending && !state.job_active);
      const dedupeButton = $('manualDedupeButton');
      if (dedupeButton) { dedupeButton.hidden = !state.duplicates; dedupeButton.textContent = state.duplicates ? `Bersihkan ${state.duplicates} duplikat` : 'Bersihkan duplikat'; }
      note($('manualRejected'), state.last_error ? `Error: ${state.last_error}` : '', Boolean(state.last_error));
      if (!state.entries.length) { body.innerHTML = '<tr><td colspan="4">Belum ada entri manual.</td></tr>'; return state; }
      body.innerHTML = state.entries.map(entry => `<tr>
        <td><strong>${escapeHTML(entry.domain)}</strong></td>
        <td>${fmtDate(entry.added_at)}</td>
        <td>${escapeHTML(entry.note || '—')}</td>
        <td class="lite-actions"><button class="button danger" type="button" data-manual-delete="${escapeHTML(entry.domain)}">Hapus</button></td>
      </tr>`).join('');
      body.querySelectorAll('[data-manual-delete]').forEach(button => button.addEventListener('click', async () => {
        if (!confirm(`Hapus ${button.dataset.manualDelete} dari blacklist manual?`)) return;
        try { await api('/api/manual-blacklist/delete', {method:'POST', body:JSON.stringify({domain:button.dataset.manualDelete})}); toast('Entri dihapus; menerapkan…'); await loadManual(); scheduleManualPoll(); }
        catch (error) { toast(error.message, true); }
      }));
      return state;
    } catch (error) { body.innerHTML = `<tr><td colspan="4">${escapeHTML(error.message)}</td></tr>`; return null; }
  }

  function bindForms() {
    const sourceForm = $('sourceForm');
    sourceForm?.addEventListener('submit', async (event) => {
      event.preventDefault();
      const source = {
        name: $('sourceName').value.trim(), url: $('sourceURL').value.trim(), format: $('sourceFormat').value,
        enabled: $('sourceEnabled').checked, min_domains: Number($('sourceMinDomains').value || 0), min_bytes: Number($('sourceMinBytes').value || 0),
      };
      try {
        const original = sourceForm.dataset.originalName || '';
        const result = original
          ? await api('/api/sources/update', {method:'POST', body:JSON.stringify(Object.assign({original_name:original}, source))})
          : await api('/api/sources', {method:'POST', body:JSON.stringify(source)});
        delete sourceForm.dataset.originalName; sourceForm.reset(); $('sourceEnabled').checked = true;
        loadSources();
        if (result.auto_update) {
          toast(`${original ? 'Sumber diperbarui' : 'Sumber ditambahkan'} · update blacklist dijalankan otomatis`);
          await pollAutoUpdate(source.name);
        } else {
          toast(original ? 'Sumber diperbarui' : 'Sumber ditambahkan');
        }
      } catch (error) {
        if (error.busy) { await showBusy(error); } else { toast(error.message, true); }
      }
    });
    $('manualForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      const button = event.currentTarget.querySelector('button[type="submit"]'); button.disabled = true;
      try {
        const result = await api('/api/manual-blacklist', {method:'POST', body:JSON.stringify({urls:$('manualUrls').value, note:$('manualNote').value})});
        const rejected = (result.rejected || []).map(item => `${item.input}: ${item.reason}`).join(' · ');
        note($('manualRejected'), rejected, Boolean(rejected));
        $('manualForm').reset();
        toast(`Ditambahkan ${result.added}, duplikat ${result.duplicates}${rejected ? ', sebagian ditolak' : ''}`);
        await loadManual(); scheduleManualPoll();
      } catch (error) {
        note($('manualRejected'), (error.conflicts ? `Konflik whitelist: ${error.conflicts.join(', ')}` : error.message), true);
        toast(error.message, true);
      } finally { button.disabled = false; }
    });
    $('manualCheckButton')?.addEventListener('click', async () => {
      const host = $('manualCheckResult');
      try {
        const result = await api('/api/manual-blacklist/check', {method:'POST', body:JSON.stringify({urls:$('manualUrls').value})});
        const parts = [];
        if (result.accepted?.length) parts.push(`${result.accepted.length} siap ditambahkan`);
        if (result.duplicates_in_input?.length) parts.push(`${result.duplicates_in_input.length} duplikat di input (${result.duplicates_in_input.join(', ')})`);
        if (result.duplicates_existing?.length) parts.push(`${result.duplicates_existing.length} sudah ada (${result.duplicates_existing.join(', ')})`);
        if (result.conflicts?.length) parts.push(`konflik whitelist: ${result.conflicts.join(', ')}`);
        if (result.rejected?.length) parts.push(`${result.rejected.length} ditolak`);
        note(host, parts.length ? parts.join(' · ') : 'Tidak ada domain pada input.', Boolean(result.conflicts?.length || result.rejected?.length));
      } catch (error) { note(host, error.message, true); }
    });
    $('manualDedupeButton')?.addEventListener('click', async () => {
      if (!confirm('Hapus domain kembar dari blacklist manual? Entri pertama dipertahankan.')) return;
      try {
        const result = await api('/api/manual-blacklist/dedupe', {method:'POST'});
        note($('manualCheckResult'), result.removed ? `${result.removed} duplikat dihapus (${result.before} → ${result.after})` : 'Tidak ada duplikat.', false);
        toast(result.removed ? `${result.removed} duplikat dihapus; menerapkan…` : 'Tidak ada duplikat');
        await loadManual(); scheduleManualPoll();
      } catch (error) { toast(error.message, true); }
    });
    $('manualApplyButton')?.addEventListener('click', async () => {
      try { await api('/api/manual-blacklist/apply', {method:'POST'}); toast('Apply dijadwalkan'); await loadManual(); scheduleManualPoll(); }
      catch (error) { toast(error.message, true); }
    });
    $('ecsForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      try { const settings = await api('/api/settings/field', {method:'POST', body:JSON.stringify({field:'ecs_enabled', value:$('ecsEnabled').checked})}); toast(`ECS ${settings.ecs_enabled ? 'aktif' : 'nonaktif'}`); applyResolverSettings(settings); }
      catch (error) { toast(error.message, true); }
    });
    $('ipv6Form')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      try { const settings = await api('/api/settings/field', {method:'POST', body:JSON.stringify({field:'ipv6_enabled', value:$('ipv6Enabled').checked})}); toast(`IPv6 ${settings.ipv6_enabled ? 'aktif' : 'nonaktif'}`); applyResolverSettings(settings); }
      catch (error) { toast(error.message, true); }
    });
    $('dnssecForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      try { const settings = await api('/api/settings/field', {method:'POST', body:JSON.stringify({field:'dnssec_enabled', value:$('dnssecEnabled').checked})}); toast(`DNSSEC ${settings.dnssec_enabled ? 'aktif' : 'nonaktif'}`); applyResolverSettings(settings); }
      catch (error) { toast(error.message, true); }
    });
    $('forwardForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      const zones = $('forwardZones').value.split(/\r?\n/).map(line => line.trim()).filter(Boolean).map(line => {
        const [name, addresses] = line.split('=');
        return {name:(name || '').trim(), addrs:(addresses || '').split(',').map(item => item.trim()).filter(Boolean)};
      });
      try { const settings = await api('/api/settings/field', {method:'POST', body:JSON.stringify({field:'forward_zones', value:zones})}); toast('Forward-zone disimpan'); applyResolverSettings(settings); }
      catch (error) { toast(error.message, true); }
    });
    $('rateLimitForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      const value = {
        enabled: $('rateLimitEnabled').checked,
        ip_rps: Number($('rateLimitIPRPS').value) || 0,
        ip_factor: Number($('rateLimitIPFactor').value) || 10,
        domain_rps: Number($('rateLimitDomainRPS').value) || 0,
        domain_factor: Number($('rateLimitDomainFactor').value) || 10,
        ip_backoff: $('rateLimitBackoff').checked,
      };
      try {
        const settings = await api('/api/settings/field', {method:'POST', body:JSON.stringify({field:'rate_limit', value})});
        toast(value.enabled ? 'Rate limit diaktifkan' : 'Rate limit dimatikan');
        applyResolverSettings(settings);
      } catch (error) { toast(error.message, true); }
    });
    $('aliasResolverForm')?.addEventListener('submit', async (event) => {
      event.preventDefault();
      const ips = $('aliasResolverIPs').value.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
      try {
        const settings = await api('/api/settings/field', {method:'POST', body:JSON.stringify({field:'alias_resolver_ips', value:ips})});
        toast(settings.restart_queued ? 'Alias resolver disimpan — Unbound direstart' : 'Alias resolver disimpan');
        applyResolverSettings(settings);
      }
      catch (error) { toast(error.message, true); }
    });
    $('networkIpv4Form')?.addEventListener('submit', saveNetworkIPv4);
    $('networkIpv4Mode')?.addEventListener('change', syncNetworkIPv4Fields);
    $('networkIpv6Form')?.addEventListener('submit', saveNetworkIPv6);
    $('networkIpv6Mode')?.addEventListener('change', syncNetworkIPv6Fields);
    document.querySelectorAll('[data-network-tab]').forEach(tab =>
      tab.addEventListener('click', () => selectNetworkTab(tab.dataset.networkTab)));
    $('nftablesForm')?.addEventListener('submit', saveNftables);
    $('nftablesToggle')?.addEventListener('click', toggleNftables);
  }

  function applyResolverSettings(settings) {
    if (!$('ecsEnabled') || !settings) return;
    $('ecsEnabled').checked = Boolean(settings.ecs_enabled);
    $('ipv6Enabled').checked = Boolean(settings.ipv6_enabled);
    $('ecsStatus').textContent = settings.ecs_enabled ? 'Aktif' : 'Nonaktif';
    $('ipv6Status').textContent = settings.ipv6_enabled ? 'Aktif' : 'Nonaktif';
    $('dnssecEnabled').checked = Boolean(settings.dnssec_enabled);
    $('dnssecStatus').textContent = settings.dnssec_enabled ? 'Aktif' : 'Nonaktif';
    $('forwardZones').value = (settings.forward_zones || []).map(zone => `${zone.name}=${(zone.addrs || []).join(',')}`).join('\n');
    $('aliasResolverIPs').value = (settings.alias_resolver_ips || []).join('\n');
    $('aliasResolverStatus').textContent = `${(settings.alias_resolver_ips || []).length} IP`;
    fillRateLimit(settings);
  }

  // fillRateLimit mengisi form dari settings.rate_limit; default = sizing
  // maksimum 5.000 pelanggan (ip 1000/s, domain 2000/s).
  function fillRateLimit(settings) {
    if (!$('rateLimitEnabled')) return;
    const rate = (settings && settings.rate_limit) || {};
    const ipRPS = Number.isFinite(rate.ip_rps) ? rate.ip_rps : 1000;
    const domainRPS = Number.isFinite(rate.domain_rps) ? rate.domain_rps : 2000;
    $('rateLimitEnabled').checked = Boolean(rate.enabled);
    $('rateLimitIPRPS').value = ipRPS;
    $('rateLimitIPFactor').value = Number.isFinite(rate.ip_factor) ? rate.ip_factor : 10;
    $('rateLimitDomainRPS').value = domainRPS;
    $('rateLimitDomainFactor').value = Number.isFinite(rate.domain_factor) ? rate.domain_factor : 10;
    $('rateLimitBackoff').checked = Boolean(rate.ip_backoff);
    $('rateLimitStatus').textContent = rate.enabled
      ? `Aktif · ip ${ipRPS}/s · domain ${domainRPS}/s`
      : `Nonaktif · tersimpan ip ${ipRPS}/s · domain ${domainRPS}/s`;
  }

  async function loadResolver() {
    if (!$('ecsEnabled')) return;
    try {
      const settings = await api('/api/settings');
      $('ecsEnabled').checked = Boolean(settings.ecs_enabled);
      $('ipv6Enabled').checked = Boolean(settings.ipv6_enabled);
      $('ecsStatus').textContent = settings.ecs_enabled ? 'Aktif' : 'Nonaktif';
      $('ipv6Status').textContent = settings.ipv6_enabled ? 'Aktif' : 'Nonaktif';
      $('dnssecEnabled').checked = Boolean(settings.dnssec_enabled);
      $('dnssecStatus').textContent = settings.dnssec_enabled ? 'Aktif' : 'Nonaktif';
      $('forwardZones').value = (settings.forward_zones || []).map(zone => `${zone.name}=${(zone.addrs || []).join(',')}`).join('\n');
      $('aliasResolverIPs').value = (settings.alias_resolver_ips || []).join('\n');
      $('aliasResolverStatus').textContent = `${(settings.alias_resolver_ips || []).length} IP`;
      fillRateLimit(settings);
    } catch (error) { toast(error.message, true); }
  }

  async function loadHostInfo() {
    const host = $('networkHostInfo');
    if (!host) return;
    try {
      const info = await api('/api/host-ip');
      const sans = (info.cert_san || []).join(', ') || '—';
      const state = info.pending_ip ? `menunggu reboot (IP ${info.host_ip} belum aktif)` : info.host_ip ? 'siap' : 'otomatis';
      host.className = info.pending_ip ? 'lite-note danger' : 'lite-note';
      host.textContent = `IP host: ${info.host_ip || 'otomatis'} (${state}) · SAN: ${sans}`;
    } catch (error) { host.textContent = 'IP host & sertifikat: ' + error.message; }
  }

  let currentNetworkTab = 'interfaces';
  function selectNetworkTab(name) {
    currentNetworkTab = name === 'nftables' ? 'nftables' : 'interfaces';
    document.querySelectorAll('[data-network-tab]').forEach(tab => {
      const active = tab.dataset.networkTab === currentNetworkTab;
      tab.classList.toggle('active', active);
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    document.querySelectorAll('[data-network-panel]').forEach(panel => {
      panel.hidden = panel.dataset.networkPanel !== currentNetworkTab;
    });
    if (currentNetworkTab === 'nftables') loadNftables();
  }

  async function loadNftables() {
    const form = $('nftablesForm');
    if (!form) return;
    try {
      const view = await api('/api/network/nftables');
      const s = view.settings || {};
      $('nftTcpRate').value = s.tcp_new_per_minute ?? 60;
      $('nftTcpBurst').value = s.tcp_burst ?? 20;
      $('nftUdpRate').value = s.udp_per_second ?? 500;
      $('nftUdpBurst').value = s.udp_burst ?? 200;
      $('nftIcmpRate').value = s.icmp_per_second ?? 10;
      $('nftIcmpBurst').value = s.icmp_burst ?? 5;
      $('nftBanTimeout').value = s.ban_timeout_minutes ?? 15;
      $('nftExempt').value = (s.exempt_cidrs || []).join('\n');
      $('nftTcpPorts').value = (s.tcp_ports ?? [53, 179, 2244, 9080]).join(', ');
      $('nftUdpPorts').value = (s.udp_ports ?? [53]).join(', ');
      $('nftPolicy').value = s.default_policy || 'accept';
      $('nftablesPath').textContent = view.path || '/etc/nftables.conf';
      $('nftablesContent').value = view.content || '';
      const active = view.service === 'active';
      const badge = $('nftablesStatus');
      badge.textContent = `service ${view.service || '?'}${view.valid === false ? ' · tidak valid' : ''}`;
      badge.className = `form-status ${view.valid === false ? 'error' : active ? 'saved' : ''}`;
      const toggle = $('nftablesToggle');
      if (toggle) {
        toggle.dataset.enabled = active ? '1' : '0';
        toggle.textContent = active ? 'Disable nftables' : 'Enable nftables';
      }
      const unit = $('nftablesUnitState');
      if (unit) {
        const unitState = view.unit_state || '?';
        unit.textContent = `unit: ${unitState} · ${unitState === 'enabled' ? 'dimuat saat boot' : 'tidak dimuat saat boot'}`;
      }
      const parts = [`service nftables: ${view.service || '?'}`];
      if (view.has_nft === false) parts.push('binary nft tidak ditemukan');
      if (view.valid === true) parts.push('syntax valid');
      if (view.valid === false) parts.push(view.validation_error || 'syntax tidak valid');
      if (view.exists === false) parts.push('berkas belum ada');
      if (view.modified) parts.push(`terakhir diubah ${fmtDate(view.modified)} · ${view.size || 0} B`);
      if (Array.isArray(view.banned_ips)) {
        parts.push(view.banned_ips.length ? `diblokir sementara: ${view.banned_ips.join(', ')}` : 'tidak ada IP diban');
      }
      if (view.in_sync === false) {
        parts.push('berkas berbeda dari form/daftar alias — klik Simpan untuk sinkron');
      }
      const meta = $('nftablesMeta');
      meta.textContent = parts.join(' · ');
      meta.className = view.valid === false ? 'lite-note danger' : 'lite-note';
      $('nftablesHint').textContent = view.modified
        ? `Terakhir diubah ${fmtDate(view.modified)} · ${view.size || 0} B`
        : 'Berkas nftables belum ada';
      renderNftablesBackups(view.backups || []);
      note($('nftablesNotice'), view.error || '', Boolean(view.error));
    } catch (error) { note($('nftablesNotice'), error.message, true); }
  }

  function parsePortList(value, label) {
    const ports = [];
    for (const token of String(value || '').split(/[\s,]+/).filter(Boolean)) {
      const port = Number(token);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error(`${label}: port tidak valid "${token}" (harus 1..65535)`);
      }
      ports.push(port);
    }
    return ports;
  }

  async function saveNftables(event) {
    event.preventDefault();
    let settings;
    try {
      settings = {
        tcp_new_per_minute: Number($('nftTcpRate')?.value) || 0,
        tcp_burst: Number($('nftTcpBurst')?.value) || 0,
        udp_per_second: Number($('nftUdpRate')?.value) || 0,
        udp_burst: Number($('nftUdpBurst')?.value) || 0,
        icmp_per_second: Number($('nftIcmpRate')?.value) || 0,
        icmp_burst: Number($('nftIcmpBurst')?.value) || 0,
        ban_timeout_minutes: Number($('nftBanTimeout')?.value) || 15,
        default_policy: $('nftPolicy')?.value || 'accept',
        exempt_cidrs: ($('nftExempt')?.value || '').split(/\r?\n/).map(line => line.trim()).filter(Boolean),
        tcp_ports: parsePortList($('nftTcpPorts')?.value, 'Port TCP'),
        udp_ports: parsePortList($('nftUdpPorts')?.value, 'Port UDP'),
      };
    } catch (error) {
      note($('nftablesNotice'), error.message, true);
      toast(error.message, true);
      return;
    }
    const apply = Boolean($('nftablesApply')?.checked);
    if (apply && !confirm('Terapkan sekarang? Jika default policy drop, hanya port di daftar yang diizinkan — pastikan SSH (2244), dashboard (9080), DNS (53), dan BGP (179) ada di daftar. nftables.service akan reload/start.')) return;
    const button = document.querySelector('#nftablesForm button[type="submit"]');
    if (button?.disabled) return;
    const label = button?.textContent;
    if (button) { button.disabled = true; button.textContent = 'Menyimpan…'; }
    try {
      const result = await api('/api/network/nftables', { method: 'POST', body: JSON.stringify({ settings, apply }) });
      note($('nftablesNotice'), result.message || 'Tersimpan.', false);
      toast(result.applied ? 'nftables disimpan & diterapkan' : 'nftables disimpan (belum diterapkan)');
      await loadNftables();
    } catch (error) {
      note($('nftablesNotice'), error.message, true);
      toast(error.message, true);
    } finally { if (button) { button.disabled = false; button.textContent = label; } }
  }

  async function toggleNftables() {
    const button = $('nftablesToggle');
    if (!button || button.disabled) return;
    const want = button.dataset.enabled !== '1';
    const prompt = want
      ? 'Aktifkan firewall nftables sekarang dan saat boot? Konfigurasi /etc/nftables.conf akan divalidasi lalu dimuat.'
      : 'Nonaktifkan firewall nftables? Semua aturan dan daftar ban aktif dihapus, dan firewall tidak dimuat saat boot.';
    if (!confirm(prompt)) return;
    const original = button.textContent;
    button.disabled = true;
    button.textContent = want ? 'Mengaktifkan…' : 'Menonaktifkan…';
    let done = false;
    try {
      const result = await api('/api/network/nftables/service', { method: 'POST', body: JSON.stringify({ enabled: want }) });
      note($('nftablesNotice'), result.message || (want ? 'Firewall nftables diaktifkan' : 'Firewall nftables dinonaktifkan'), false);
      toast(result.message || (want ? 'nftables diaktifkan' : 'nftables dinonaktifkan'));
      await loadNftables();
      done = true;
    } catch (error) {
      note($('nftablesNotice'), error.message, true);
      toast(error.message, true);
    } finally {
      button.disabled = false;
      if (!done) button.textContent = original;
    }
  }

  function renderNftablesBackups(list) {
    const host = $('nftablesBackups');
    if (!host) return;
    if (!list.length) { host.textContent = 'Belum ada backup.'; return; }
    host.innerHTML = list.map(item => `<div class="lite-backup-row"><span><strong>${escapeHTML(item.name)}</strong><small>${fmtDate(item.modified)} · ${item.size} B</small></span><button class="button subtle" type="button" data-nft-restore="${escapeHTML(item.name)}">Pulihkan</button></div>`).join('');
    host.querySelectorAll('[data-nft-restore]').forEach(button => button.addEventListener('click', async () => {
      if (!confirm(`Pulihkan ${button.dataset.nftRestore}? Isi saat ini dibackup lebih dulu.`)) return;
      try {
        const result = await api('/api/network/nftables/restore', {method:'POST', body:JSON.stringify({name:button.dataset.nftRestore})});
        toast(result.applied ? 'Konfigurasi nftables dipulihkan & diterapkan' : 'Konfigurasi nftables dipulihkan (belum diterapkan)');
        await loadNftables();
      } catch (error) { toast(error.message, true); }
    }));
  }

  async function loadNetwork() {
    if (!$('networkIpv4Form') && !$('networkIpv6Form')) return;
    try {
      const info = await api('/api/network');
      $('networkPath').textContent = info.path || '/etc/network/interfaces';
      const svc = info.services || {}, tools = info.tools || {};
      const otherActive = svc['networkmanager'] === 'active' || svc['systemd-networkd'] === 'active';
      const host = $('networkServices');
      host.className = otherActive ? 'lite-note danger' : 'lite-note';
      host.textContent = `networking ${svc.networking || '?'} · NetworkManager ${svc['networkmanager'] || '?'} · systemd-networkd ${svc['systemd-networkd'] || '?'} · ifupdown ${tools.ifup ? 'tersedia' : 'tidak terpasang'}`
        + (otherActive ? ' — layanan lain aktif, perubahan ifupdown bisa diabaikan.' : '');
      const badge = $('networkStatus');
      badge.textContent = info.active_iface ? `${info.active_iface} ${info.active_address || ''}`.trim() : '—';
      badge.className = `form-status ${svc.networking === 'active' ? 'saved' : 'error'}`;
      $('networkHint').textContent = info.modified
        ? `Terakhir diubah ${fmtDate(info.modified)} · ${info.size || 0} B`
        : 'Berkas interfaces belum ada';
      renderBackups(info.backups || []);
      note($('networkNotice'), '', false);
      await loadHostInfo();
      await loadNetworkIPv4();
      await loadNetworkIPv6();
      await loadNftables();
    } catch (error) { toast(error.message, true); }
  }

  async function loadNetworkIPv4() {
    const form = $('networkIpv4Form');
    if (!form) return;
    try {
      const view = await api('/api/network/ipv4');
      const select = $('networkIpv4Iface');
      const names = view.interfaces || [];
      const current = view.iface || view.active_iface || names[0] || '';
      select.innerHTML = names.length
        ? names.map(name => `<option value="${escapeHTML(name)}"${name === current ? ' selected' : ''}>${escapeHTML(name)}</option>`).join('')
        : `<option value="${escapeHTML(current)}">${escapeHTML(current || '—')}</option>`;
      $('networkIpv4Mode').value = view.mode === 'dhcp' ? 'dhcp' : 'static';
      $('networkIpv4Address').value = view.address || '';
      $('networkIpv4Gateway').value = view.gateway || '';
      $('networkIpv4Dns').value = view.dns || '';
      syncNetworkIPv4Fields();
      const badge = $('networkStatus');
      badge.textContent = view.active_iface ? `${view.active_iface} ${view.runtime || ''}`.trim() : '—';
      badge.className = `form-status ${view.present ? 'saved' : ''}`;
    } catch (error) { toast(error.message, true); }
  }

  function syncNetworkIPv4Fields() {
    const isStatic = $('networkIpv4Mode')?.value !== 'dhcp';
    ['networkIpv4Address', 'networkIpv4Gateway', 'networkIpv4Dns'].forEach(id => {
      const field = $(id);
      if (field) field.disabled = !isStatic;
    });
  }

  async function saveNetworkIPv4(event) {
    event.preventDefault();
    const iface = $('networkIpv4Iface')?.value || '';
    const mode = $('networkIpv4Mode')?.value || 'static';
    const apply = Boolean($('networkIpv4Apply')?.checked);
    if (!iface) { toast('Interface belum dipilih.', true); return; }
    if (apply && !confirm('Terapkan sekarang? Layanan networking direstart dan sesi SSH/dashboard bisa terputus.')) return;
    const button = document.querySelector('#networkIpv4Form button[type="submit"]');
    if (button?.disabled) return;
    const label = button?.textContent;
    if (button) { button.disabled = true; button.textContent = 'Menyimpan…'; }
    const payload = {
      iface, mode, apply,
      address: ($('networkIpv4Address')?.value || '').trim(),
      gateway: ($('networkIpv4Gateway')?.value || '').trim(),
      dns: ($('networkIpv4Dns')?.value || '').trim(),
      sync_host: Boolean($('networkSyncHost')?.checked),
    };
    try {
      const result = await api('/api/network/ipv4', { method: 'POST', body: JSON.stringify(payload) });
      showNetworkResult(result);
      toast(result.cert_error ? 'IPv4 disimpan, sertifikat gagal diperbarui'
        : result.applied ? 'IPv4 diperbarui & diterapkan' : 'IPv4 disimpan, berlaku setelah reboot/terapkan',
        Boolean(result.cert_error));
      await loadNetwork();
    } catch (error) {
      if (error.forceRequired) {
        if (!confirm(`${error.message || 'Alamat interface aktif berubah.'}\n\nLanjutkan? Koneksi bisa terputus.`)) return;
        try {
          const forced = await api('/api/network/ipv4', { method: 'POST', body: JSON.stringify({ ...payload, force: true }) });
          showNetworkResult(forced);
          toast(forced.applied ? 'IPv4 diperbarui & diterapkan' : 'IPv4 disimpan, berlaku setelah reboot/terapkan');
          await loadNetwork();
        } catch (inner) { toast(inner.message, true); }
        return;
      }
      toast(error.message, true);
    } finally { if (button) { button.disabled = false; button.textContent = label; } }
  }

  async function loadNetworkIPv6() {
    const form = $('networkIpv6Form');
    if (!form) return;
    try {
      const view = await api('/api/network/ipv6');
      const select = $('networkIpv6Iface');
      const names = view.interfaces || [];
      const current = view.iface || names[0] || '';
      select.innerHTML = names.length
        ? names.map(name => `<option value="${escapeHTML(name)}"${name === current ? ' selected' : ''}>${escapeHTML(name)}</option>`).join('')
        : `<option value="${escapeHTML(current)}">${escapeHTML(current || '—')}</option>`;
      $('networkIpv6Mode').value = view.mode === 'static' ? 'static' : 'auto';
      $('networkIpv6Address').value = view.address || '';
      $('networkIpv6Gateway').value = view.gateway || '';
      syncNetworkIPv6Fields();
      const rt = view.runtime || {};
      const addresses = (rt.addresses || []).join(', ') || 'belum ada alamat global';
      $('networkIpv6Runtime').textContent =
        `${view.present ? 'stanza inet6 terpasang' : 'belum ada stanza inet6 (RA kernel)'} · ` +
        `alamat: ${addresses} · default route: ${rt.default_route || '—'} · accept_ra: ${rt.accept_ra || '—'}`;
      const badge = $('networkIpv6Status');
      badge.textContent = view.present ? `${view.iface} ${view.mode}` : 'RA kernel';
      badge.className = `form-status ${view.present ? 'saved' : ''}`;
      $('networkIpv6Hint').textContent = 'Perubahan disimpan ke berkas interfaces; backup otomatis.';
    } catch (error) { toast(error.message, true); }
  }

  function syncNetworkIPv6Fields() {
    const isStatic = $('networkIpv6Mode')?.value === 'static';
    ['networkIpv6Address', 'networkIpv6Gateway'].forEach(id => {
      const field = $(id);
      if (field) field.disabled = !isStatic;
    });
  }

  async function saveNetworkIPv6(event) {
    event.preventDefault();
    const iface = $('networkIpv6Iface')?.value || '';
    const mode = $('networkIpv6Mode')?.value || 'auto';
    const apply = Boolean($('networkIpv6Apply')?.checked);
    if (!iface) { toast('Interface belum dipilih.', true); return; }
    if (apply && !confirm('Terapkan sekarang? Layanan networking direstart dan IPv4 ikut terhenti sesaat.')) return;
    const button = document.querySelector('#networkIpv6Form button[type="submit"]');
    if (button?.disabled) return;
    const label = button?.textContent;
    if (button) { button.disabled = true; button.textContent = 'Menyimpan…'; }
    try {
      const result = await api('/api/network/ipv6', { method: 'POST', body: JSON.stringify({
        iface, mode,
        address: ($('networkIpv6Address')?.value || '').trim(),
        gateway: ($('networkIpv6Gateway')?.value || '').trim(),
        apply,
      }) });
      toast(result.applied ? 'Konfigurasi IPv6 disimpan & diterapkan' : 'Konfigurasi IPv6 disimpan, berlaku setelah reboot/terapkan');
      await loadNetwork();
    } catch (error) { toast(error.message, true); }
    finally { if (button) { button.disabled = false; button.textContent = label; } }
  }

  function renderBackups(list) {
    const host = $('networkBackups');
    if (!host) return;
    if (!list.length) { host.textContent = 'Belum ada backup.'; return; }
    host.innerHTML = list.map(item => `<div class="lite-backup-row"><span><strong>${escapeHTML(item.name)}</strong><small>${fmtDate(item.modified)} · ${item.size} B</small></span><button class="button subtle" type="button" data-restore="${escapeHTML(item.name)}">Pulihkan</button></div>`).join('');
    host.querySelectorAll('[data-restore]').forEach(button => button.addEventListener('click', async () => {
      if (!confirm(`Pulihkan ${button.dataset.restore}? Isi saat ini dibackup lebih dulu.`)) return;
      try {
        await api('/api/network/restore', {method:'POST', body:JSON.stringify({name:button.dataset.restore})});
        toast('Konfigurasi jaringan dipulihkan');
        await loadNetwork();
      } catch (error) { toast(error.message, true); }
    }));
  }

  function showNetworkResult(result) {
    const parts = [result.message || 'Tersimpan.'];
    if (result.host_ip) parts.push(`IP host ${result.host_ip}`);
    if (result.cert_san?.length) parts.push(`SAN ${result.cert_san.length} entri`);
    if (result.acl_added) parts.push(`ACL + ${result.acl_added}`);
    if (result.dashboard_restart) parts.push('dashboard dimuat ulang');
    if (result.cert_error) parts.push(`sertifikat gagal: ${result.cert_error}`);
    note($('networkNotice'), parts.join(' · '), Boolean(result.cert_error));
  }

  async function refreshPage(page) {
    if (page === 'update') { loadSources(); loadManual(); }
    if (page === 'resolver') loadResolver();
    if (page === 'network') loadNetwork();
  }

  window.LiteResolver = {load: loadResolver};
  bindForms();
  const current = () => (location.hash || '#overview').slice(1);
  window.addEventListener('hashchange', () => refreshPage(current()));
  refreshPage(current());
})();