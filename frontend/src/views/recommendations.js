// Recommendations view.
// Mixed into HomeSecurityAssistantPanel.prototype (see ../panel.js).
import { html, nothing } from "lit";

export const recommendationsMethods = {
  _viewRecs() {
    var recs = this._data && this._data.recommendations || [];
    if (!recs.length) return html`<div><div class="view-header"><h1>${this._t('recs.page_title', 'Security Recommendations')}</h1></div><div class="empty-state card" style="height:180px"><div class="empty-icon">✓</div><p>${this._t('recs.no_recommendations', 'No recommendations at this time.')}</p></div></div>`;
    var icons = {
      critical: '\uD83D\uDEA8',
      high: '\u26A0\uFE0F',
      medium: '\uD83D\uDCA1',
      low: '\u2139\uFE0F'
    };
    var self = this;
    function _formatTemplate(template, values) {
      return template.replace(/\{([a-zA-Z0-9_]+)\}/g, function (_, key) {
        return values[key] != null ? String(values[key]) : '';
      });
    }
    function _localizedRec(r) {
      var countHosts = r.hosts && r.hosts.length || 0;
      var countFindings = r.findings_refs && r.findings_refs.length || 0;
      switch (r.category) {
        case 'patch_vulnerable':
          return {
            title: self._t('recs.title_patch_vulnerable', 'Patch vulnerable devices'),
            detail: _formatTemplate(self._t('recs.detail_patch_vulnerable', '{n} device(s) have known high or critical CVE vulnerabilities. Update firmware/software or restrict network access immediately.'), {
              n: countHosts || 1
            })
          };
        case 'vulnerability':
          return {
            title: self._t('recs.title_review_vulnerability_findings', 'Review vulnerability findings'),
            detail: self._t('recs.detail_review_vulnerability_findings', 'Active scanning found services with known security issues. Check the findings tab for CVE details and remediation steps.')
          };
        case 'no_exporter':
          return {
            title: self._t('recs.title_connect_exporter', 'Connect a flow exporter'),
            detail: self._t('recs.detail_connect_exporter', 'No NetFlow or IPFIX exporters have been observed yet. Configure your gateway, firewall, or switch to export flows to HomeSec.')
          };
        case 'exporter_unreachable':
          return {
            title: self._t('recs.title_verify_exporter', 'Verify exporter reachability'),
            detail: self._t('recs.detail_verify_exporter', 'Exporters are configured but HomeSec has not received any datagrams yet. Check exporter target IP/port, firewall rules, and container networking.')
          };
        case 'bad_flow_format':
          return {
            title: self._t('recs.title_check_flow_format', 'Check flow export format'),
            detail: self._t('recs.detail_check_flow_format', 'Datagrams are arriving but none produced records. Confirm exporter uses NetFlow v5/v9/IPFIX with IPv4 fields and valid templates.')
          };
        case 'suspicious_port':
          return {
            title: self._t('recs.title_restrict_risky_ports', 'Restrict risky outbound ports'),
            detail: self._t('recs.detail_restrict_risky_ports', 'At least one device reached a commonly abused external port such as Telnet or RDP. Block or alert on these ports at the gateway and patch the source device.')
          };
        case 'port_scan':
          return {
            title: self._t('recs.title_isolate_scanning_hosts', 'Isolate scanning hosts'),
            detail: self._t('recs.detail_isolate_scanning_hosts', 'A device is touching many ports in a short time window. Move it to an isolated VLAN or guest network until you confirm the behavior is expected.')
          };
        case 'high_egress':
          return {
            title: self._t('recs.title_review_high_egress_devices', 'Review high egress devices'),
            detail: self._t('recs.detail_review_high_egress_devices', 'One or more devices exceeded the outbound data threshold. Confirm whether the traffic matches backups, cameras, or media uploads instead of malware or exfiltration.')
          };
        case 'unknown_roles':
          return {
            title: self._t('recs.title_improve_device_identity_coverage', 'Improve device identity coverage'),
            detail: _formatTemplate(self._t('recs.detail_improve_device_identity_coverage', '{n} devices still have unknown roles. Add router, DHCP, or tracker integrations so HomeSec can correlate names, MAC addresses, and hostnames.'), {
              n: countHosts || 1
            })
          };
        case 'no_tracker':
          return {
            title: self._t('recs.title_enable_device_tracker_enrichment', 'Enable device tracker enrichment'),
            detail: self._t('recs.detail_enable_device_tracker_enrichment', 'HomeSec is seeing devices but none were enriched from Home Assistant trackers. Adding router or presence integrations will make the dashboard much more readable.')
          };
        case 'dropped_datagrams':
          return {
            title: self._t('recs.title_stabilize_exporter_templates', 'Stabilize exporter templates'),
            detail: self._t('recs.detail_stabilize_exporter_templates', 'Some flow datagrams were dropped or arrived before their templates. Reduce exporter restarts or shorten template refresh intervals on the exporter.')
          };
        default:
          return {
            title: r.title,
            detail: r.detail
          };
      }
    }
    function _recDetail(r) {
      var hosts = r.hosts || [];
      var frefs = r.findings_refs || [];
      if (!hosts.length && !frefs.length) return '';
      var hostRows = hosts.map(function (h) {
        var nameHtml = h.name && h.name !== h.ip ? html`<span style="color:rgba(140,200,255,.85);font-weight:600;margin-left:6px">${h.name}</span>` : '';
        var roleHtml = h.role && h.role !== 'unknown' ? html`<span class="badge badge-dim" style="margin-left:6px">${h.role.replace(/_/g, ' ')}</span>` : '';
        var cvesHtml = '';
        if (h.cves && h.cves.length) {
          cvesHtml = html`<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:4px">${h.cves.map(function (c) {
            return html`<a class="ext-report-link" style="cursor:pointer" data-vuln-detail="${c}">${c}</a>`;
          })}</div>`;
        } else if (h.vuln_count > 0) {
          cvesHtml = html`<span style="font-size:10px;color:var(--muted);margin-left:6px">${h.vuln_count} CVE${h.vuln_count !== 1 ? 's' : ''}</span>`;
        }
        return html`<div class="rec-expand-row"><span class="ip">${h.ip}</span>${nameHtml}${roleHtml}${cvesHtml}</div>`;
      });
      var findingRows = frefs.map(function (f) {
        var det = f.detail || {};
        var port = det.port ? html`<span class="chip" style="margin-left:6px">port ${det.port}</span>` : '';
        var cve = det.cve_id ? html`<a class="ext-report-link" style="cursor:pointer;margin-left:6px" data-vuln-detail="${det.cve_id}">${det.cve_id}</a>` : '';
        var cnt = f.count > 1 ? html`<span style="font-size:10px;color:var(--muted);margin-left:6px">${f.count}×</span>` : '';
        return html`<div class="rec-expand-row">${self._sev(f.severity)}<span class="ip" style="margin-left:6px">${f.source_ip}</span>${port}${cve}${cnt}<span style="font-size:11px;color:var(--muted);margin-left:8px">${f.summary}</span></div>`;
      });
      return html`<div class="rec-expand-panel">${hosts.length ? html`<div class="rec-expand-section"><div class="rec-expand-label">${self._t('recs.affected_hosts', 'Affected hosts')} (${hosts.length})</div><div class="rec-expand-rows">${hostRows}</div></div>` : ''}${frefs.length ? html`<div class="rec-expand-section"><div class="rec-expand-label">${self._t('recs.related_findings', 'Related findings')} (${frefs.length})</div><div class="rec-expand-rows">${findingRows}</div></div>` : ''}</div>`;
    }
    var priorityLabels = { critical: "CRÍTICA", high: "ALTA", medium: "MEDIA", low: "BAJA" };
    function _groupKey(r) {
      if (r.scan_type) return r.scan_type;
      if (r.category && String(r.category).indexOf("scanred") === 0) return "Otros · Scanred";
      return "Red local · HSA";
    }
    var groupOrder = [
      "Aplicación web · Strix",
      "Lógica de negocio y abuso",
      "Exposición y accesos",
      "Monitoreo y respuesta",
      "Operación y respuesta",
      "Scanred / operación de pruebas",
      "Otros · Scanred",
      "Red local · HSA"
    ];
    var groups = {};
    recs.forEach(function (r, idx) {
      var key = _groupKey(r);
      if (!groups[key]) groups[key] = [];
      groups[key].push({ r: r, idx: idx });
    });
    var activeGroups = groupOrder.filter(function (g) { return groups[g] && groups[g].length; });
    Object.keys(groups).forEach(function (g) { if (activeGroups.indexOf(g) === -1) activeGroups.push(g); });
    return html`<div><div class="view-header"><h1>${this._t('recs.page_title', 'Security Recommendations')}</h1></div>
      <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:8px">
        <div class="rec-detail">${this._t('recs.group_hint', 'Agrupadas por tipo de escaneo. Cada tarjeta indica para qué app y quién es responsable.')}</div>
        <button class="btn" data-copy-recs>${this._recsCopied ? this._t('recs.copied', 'Copiado ✓') : this._t('recs.copy_all', 'Copiar todo para agente')}</button>
      </div>
      ${activeGroups.map(function (group) {
        return html`<div style="margin-top:14px">
          <div class="card-title" style="margin-bottom:7px">${group} <span class="badge badge-dim">${groups[group].length}</span></div>
          ${groups[group].map(function (entry) {
            var r = entry.r, idx = entry.idx;
            var expanded = self._expandedRec === idx;
            var hasDetail = r.hosts && r.hosts.length || r.findings_refs && r.findings_refs.length;
            var text = _localizedRec(r);
            var chevron = hasDetail ? html`<span style="margin-left:auto;font-size:11px;color:var(--muted);transition:transform .15s;display:inline-block;transform:rotate(${expanded ? '90' : '0'}deg)">â–¶</span>` : '';
            var meta = [];
            if (r.target) meta.push("Para: " + r.target);
            if (r.owner) meta.push("Responsable: " + r.owner);
            if (r.source) meta.push("Origen: " + r.source);
            if (!meta.length) {
              meta.push("Para: Red local · HSA");
              meta.push("Responsable: Administrador de red");
              meta.push("Origen: HSA");
            }
            return html`<div class="rec-card${hasDetail ? ' rec-card-clickable' : ''}" data-rec-idx=${hasDetail ? idx : nothing}><div class="rec-icon">${icons[r.priority] || '\uD83D\uDCA1'}</div><div style="flex:1;min-width:0"><div class="rec-title">${text.title} ${self._sev(r.priority)}${chevron}</div>${meta.length ? html`<div style="font-size:10px;color:var(--muted);margin:3px 0 2px">${meta.join(' · ')}</div>` : ''}<div class="rec-detail">${text.detail}</div>${expanded ? _recDetail(r) : ''}</div></div>`;
          })}
        </div>`;
      })}
    </div>`;
  },

  _copyRecommendations() {
    var recs = this._data && this._data.recommendations || [];
    var priorityLabels = { critical: "CRÍTICA", high: "ALTA", medium: "MEDIA", low: "BAJA" };
    function groupKey(r) {
      if (r.scan_type) return r.scan_type;
      if (r.category && String(r.category).indexOf("scanred") === 0) return "Otros · Scanred";
      return "Red local · HSA";
    }
    var groups = {};
    recs.forEach(function (r) {
      var key = groupKey(r);
      if (!groups[key]) groups[key] = [];
      groups[key].push(r);
    });
    var lines = [
      "RECOMENDACIONES DE SEGURIDAD — ARTESANÍAS DE HONDURAS / SCANRED",
      "Agrupadas por tipo de escaneo. Prioridades: CRÍTICA, ALTA, MEDIA, BAJA.",
      ""
    ];
    var order = [
      "Aplicación web · Strix",
      "Lógica de negocio y abuso",
      "Exposición y accesos",
      "Monitoreo y respuesta",
      "Operación y respuesta",
      "Scanred / operación de pruebas",
      "Otros · Scanred",
      "Red local · HSA"
    ];
    order.filter(function (g) { return groups[g]; }).forEach(function (group) {
      lines.push("## " + group);
      groups[group].forEach(function (r) {
        lines.push("- [" + (priorityLabels[r.priority] || r.priority || "MEDIA") + "] " + r.title);
        if (r.target) lines.push("  Para: " + r.target);
        if (r.owner) lines.push("  Responsable: " + r.owner);
        if (r.source) lines.push("  Origen: " + r.source);
        if (!r.target && !r.owner && !r.source) {
          lines.push("  Para: Red local · HSA");
          lines.push("  Responsable: Administrador de red");
          lines.push("  Origen: HSA");
        }
        lines.push("  Detalle: " + (r.detail || ""));
        lines.push("");
      });
    });
    var text = lines.join("\\n");
    var finish = function () {
      this._recsCopied = true;
      this._render();
      setTimeout(function () {
        this._recsCopied = false;
        this._render();
      }.bind(this), 2500);
    }.bind(this);
    var fallback = function () {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      try { document.execCommand("copy"); } catch (e) {}
      document.body.removeChild(ta);
      finish();
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(finish).catch(fallback);
    } else {
      fallback();
    }
  }
};
