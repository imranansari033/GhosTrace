import json, os, datetime, zipfile


#  HTML TEMPLATE

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>GhostTrace Report — {timestamp}</title>
<style>
:root {{
  --bg:       #0d1117; --bg2: #161b22; --bg3: #1c2128;
  --border:   #30363d; --border2: #21262d;
  --green:    #3fb950; --red:    #f85149; --yellow: #d29922;
  --blue:     #79c0ff; --purple: #bc8cff; --orange: #ffa657;
  --text:     #e6edf3; --muted:  #8b949e;
  --critical: #f85149; --high: #ffa657; --medium: #d29922; --info: #79c0ff;
}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);font-size:14px}}

/* ── Header */
.header{{background:linear-gradient(135deg,#161b22 0%,#0d1117 100%);
         border-bottom:2px solid var(--green);padding:20px 40px;
         display:flex;align-items:center;justify-content:space-between}}
.header-left{{display:flex;align-items:center;gap:16px}}
.logo-icon{{font-size:36px;filter:drop-shadow(0 0 8px #3fb95066)}}
.header h1{{color:var(--green);font-size:22px;letter-spacing:1.5px;font-weight:700}}
.header .subtitle{{color:var(--muted);font-size:12px;margin-top:3px}}
.header-right{{text-align:right;color:var(--muted);font-size:12px}}
.header-right span{{display:block;margin-top:3px;color:var(--blue)}}

/* ── Navigation tabs */
.tabs{{background:var(--bg2);border-bottom:1px solid var(--border);
       display:flex;padding:0 30px;overflow-x:auto}}
.tab{{padding:12px 20px;cursor:pointer;font-size:13px;color:var(--muted);
      border-bottom:2px solid transparent;transition:all .2s;white-space:nowrap;
      font-weight:500}}
.tab:hover{{color:var(--text)}}
.tab.active{{color:var(--green);border-bottom-color:var(--green)}}

/* ── Content */
.content{{padding:24px 30px;display:none}}
.content.active{{display:block}}

/* ── Summary cards */
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px;margin-bottom:24px}}
.card{{background:var(--bg2);border:1px solid var(--border);border-radius:12px;
       padding:18px 20px;transition:border-color .2s}}
.card:hover{{border-color:var(--border2)}}
.card .c-label{{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:1px;font-weight:500}}
.card .c-value{{font-size:32px;font-weight:700;margin-top:8px;line-height:1}}
.card .c-sub{{font-size:11px;color:var(--muted);margin-top:4px}}
.c-green{{color:var(--green)}} .c-red{{color:var(--red)}}
.c-yellow{{color:var(--yellow)}} .c-blue{{color:var(--blue)}}
.c-orange{{color:var(--orange)}} .c-purple{{color:var(--purple)}}

/* ── Sections */
.section{{background:var(--bg2);border:1px solid var(--border);
          border-radius:12px;margin-bottom:18px;overflow:hidden}}
.sec-head{{background:var(--bg3);padding:12px 20px;border-bottom:1px solid var(--border);
           display:flex;justify-content:space-between;align-items:center}}
.sec-head h3{{font-size:13px;font-weight:600;color:var(--text)}}
.sec-body{{padding:0}}
.sec-body-p{{padding:16px 20px}}

/* ── Badges */
.badge{{border-radius:20px;font-size:11px;padding:3px 10px;font-weight:500;border:1px solid}}
.bg{{background:#1a3a2a;color:var(--green);border-color:#238636}}
.br{{background:#3d1a1a;color:var(--red);border-color:#6e1f1f}}
.by{{background:#3d3010;color:var(--yellow);border-color:#6e5210}}
.bb{{background:#1a2a3d;color:var(--blue);border-color:#1f4a6e}}
.bo{{background:#3d2a10;color:var(--orange);border-color:#6e4a1f}}

/* ── Table */
.tbl-wrap{{overflow-x:auto}}
table{{width:100%;border-collapse:collapse;font-size:12px}}
th{{text-align:left;color:var(--muted);font-weight:500;padding:8px 16px;
    border-bottom:1px solid var(--border);font-size:11px;
    text-transform:uppercase;letter-spacing:.5px;background:var(--bg3)}}
td{{padding:7px 16px;border-bottom:1px solid var(--border2);color:#c9d1d9;
    word-break:break-all;max-width:300px}}
tr:last-child td{{border-bottom:none}}
tr:hover td{{background:#1c2128}}
.mono{{font-family:'Consolas','Courier New',monospace;font-size:11px;color:var(--blue)}}
.empty{{color:#484f58;font-style:italic;padding:20px;text-align:center;display:block}}

/* ── Threat badges */
.t-critical{{background:#3d1a1a;color:#f85149;border:1px solid #6e1f1f;
             border-radius:4px;font-size:10px;padding:2px 7px;font-weight:600}}
.t-high{{background:#3d2a10;color:#ffa657;border:1px solid #6e4a1f;
         border-radius:4px;font-size:10px;padding:2px 7px;font-weight:600}}
.t-medium{{background:#3d3010;color:#d29922;border:1px solid #6e5210;
           border-radius:4px;font-size:10px;padding:2px 7px;font-weight:600}}
.t-low{{background:#1a2a3d;color:#79c0ff;border:1px solid #1f4a6e;
        border-radius:4px;font-size:10px;padding:2px 7px;font-weight:600}}
.t-info{{background:#1a3a2a;color:#3fb950;border:1px solid #238636;
         border-radius:4px;font-size:10px;padding:2px 7px;font-weight:600}}

/* ── Reason tags */
.reason-tag{{display:inline-block;background:#3d1a1a;color:#f85149;
             border:1px solid #6e1f1f;border-radius:4px;
             font-size:10px;padding:2px 7px;margin:1px}}

/* ── Score bar */
.score-wrap{{display:flex;align-items:center;gap:8px}}
.score-bar{{height:6px;border-radius:3px;background:#21262d;flex:1;min-width:60px}}
.score-fill{{height:100%;border-radius:3px;transition:width .3s}}

/* ── Timeline */
.tl-item{{display:flex;gap:16px;padding:10px 20px;border-bottom:1px solid var(--border2)}}
.tl-item:last-child{{border-bottom:none}}
.tl-item:hover{{background:var(--bg3)}}
.tl-left{{text-align:right;min-width:130px;flex-shrink:0}}
.tl-time{{font-size:11px;color:var(--muted);font-family:monospace}}
.tl-cat{{font-size:10px;color:var(--blue);text-transform:uppercase;margin-top:2px}}
.tl-line{{width:2px;background:var(--border);flex-shrink:0;border-radius:2px;position:relative}}
.tl-dot{{width:10px;height:10px;border-radius:50%;position:absolute;
         left:-4px;top:4px;border:2px solid var(--bg2)}}
.tl-desc{{font-size:12px;color:var(--text);padding-top:2px;flex:1}}
.dot-c{{background:var(--critical)}} .dot-h{{background:var(--high)}}
.dot-m{{background:var(--medium)}}   .dot-i{{background:var(--info)}}

/* ── VT results */
.vt-card{{border:1px solid var(--border);border-radius:8px;padding:14px 16px;
          margin-bottom:10px}}
.vt-mal{{border-color:#6e1f1f;background:#1a0a0a}}
.vt-sus{{border-color:#6e4a1f;background:#1a1000}}
.vt-clean{{border-color:#238636;background:#0a1a0a}}
.vt-unk{{border-color:var(--border);background:var(--bg3)}}
.vt-fname{{font-weight:600;font-size:13px;margin-bottom:6px}}
.vt-hash{{font-family:monospace;font-size:11px;color:var(--muted)}}
.vt-link{{color:var(--blue);font-size:11px;text-decoration:none}}
.vt-link:hover{{text-decoration:underline}}
.det-row{{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}}
.det-tag{{background:#3d1a1a;color:#f85149;border:1px solid #6e1f1f;
          border-radius:4px;font-size:10px;padding:2px 7px}}

/* ── Info grid */
.info-grid{{display:grid;grid-template-columns:1fr 1fr;gap:0}}
.info-row{{display:flex;gap:12px;padding:7px 16px;border-bottom:1px solid var(--border2)}}
.info-row:last-child{{border-bottom:none}}
.info-key{{color:var(--muted);min-width:160px;flex-shrink:0;font-size:12px}}
.info-val{{color:var(--text);font-size:12px}}

/* ── RAM bar */
.ram-bar-wrap{{padding:14px 20px;background:var(--bg3);border-bottom:1px solid var(--border)}}
.ram-bar{{height:8px;border-radius:4px;background:#21262d;overflow:hidden}}
.ram-fill{{height:100%;border-radius:4px;background:linear-gradient(90deg,#3fb950,#d29922)}}
.ram-labels{{display:flex;justify-content:space-between;font-size:11px;
             color:var(--muted);margin-top:5px}}

/* ── Print / PDF */
@media print {{
  .tabs,.tab{{display:none!important}}
  .content{{display:block!important;padding:10px}}
  .header{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
  .section{{break-inside:avoid}}
}}

footer{{text-align:center;padding:30px;color:#484f58;font-size:11px;border-top:1px solid var(--border);margin-top:10px}}
</style>
</head>
<body>

<!-- Header -->
<div class="header">
  <div class="header-left">
    <div class="logo-icon">👻</div>
    <div>
      <h1>GHOSTTRACE</h1>
      <div class="subtitle">Digital Forensics Analysis Report</div>
    </div>
  </div>
  <div class="header-right">
    {timestamp}
    <span>Modules: {modules}</span>
    <span style="margin-top:6px">
      <button onclick="window.print()" style="background:#238636;color:#fff;border:none;
        border-radius:6px;padding:5px 14px;cursor:pointer;font-size:11px;font-weight:600">
        ⬇ Export PDF
      </button>
    </span>
  </div>
</div>

<!-- Tabs -->
<div class="tabs">
  <div class="tab active" onclick="showTab('overview')">📊 Overview</div>
  <div class="tab" onclick="showTab('ram')">🧠 RAM</div>
  <div class="tab" onclick="showTab('os')">💻 OS</div>
  <div class="tab" onclick="showTab('disk')">💾 Disk</div>
  <div class="tab" onclick="showTab('network')">🌐 Network</div>
  <div class="tab" onclick="showTab('timeline')">⏱ Timeline</div>
  <div class="tab" onclick="showTab('virustotal')">🦠 VirusTotal</div>
</div>

<!-- ── OVERVIEW TAB ── -->
<div id="tab-overview" class="content active">
  <div class="cards">
    <div class="card">
      <div class="c-label">Total Processes</div>
      <div class="c-value c-blue">{total_processes}</div>
      <div class="c-sub">Running at scan time</div>
    </div>
    <div class="card">
      <div class="c-label">Suspicious Processes</div>
      <div class="c-value c-red">{suspicious_count}</div>
      <div class="c-sub">Flagged by heuristics</div>
    </div>
    <div class="card">
      <div class="c-label">Active Connections</div>
      <div class="c-value c-green">{active_connections}</div>
      <div class="c-sub">TCP/UDP at scan time</div>
    </div>
    <div class="card">
      <div class="c-label">Suspicious Files</div>
      <div class="c-value c-orange">{suspicious_files}</div>
      <div class="c-sub">By extension type</div>
    </div>
    <div class="card">
      <div class="c-label">Critical Events</div>
      <div class="c-value c-red">{tl_critical}</div>
      <div class="c-sub">In timeline</div>
    </div>
    <div class="card">
      <div class="c-label">High Events</div>
      <div class="c-value c-orange">{tl_high}</div>
      <div class="c-sub">In timeline</div>
    </div>
    <div class="card">
      <div class="c-label">Hidden Files</div>
      <div class="c-value c-yellow">{hidden_files}</div>
      <div class="c-sub">Detected on disk</div>
    </div>
    <div class="card">
      <div class="c-label">Open Ports</div>
      <div class="c-value c-purple">{listening_ports}</div>
      <div class="c-sub">Listening services</div>
    </div>
  </div>

  <!-- Threat overview section -->
  <div class="section">
    <div class="sec-head">
      <h3>🔴 High Priority Alerts</h3>
      <span class="badge br">{alert_count} alerts</span>
    </div>
    <div class="sec-body">
      {alert_html}
    </div>
  </div>

  <!-- System Info quick -->
  <div class="section">
    <div class="sec-head"><h3>System Information</h3></div>
    <div class="sec-body">
      <div class="info-grid">{sys_info_html}</div>
    </div>
  </div>
</div>

<!-- ── RAM TAB ── -->
<div id="tab-ram" class="content">
  {ram_bar}
  <div class="section">
    <div class="sec-head">
      <h3>⚠ Suspicious Processes</h3>
      <span class="badge {sus_badge_cls}">{suspicious_count} flagged</span>
    </div>
    <div class="sec-body">
      {sus_proc_html}
    </div>
  </div>
  <div class="section">
    <div class="sec-head"><h3>All Running Processes</h3>
      <span class="badge bb">{total_processes} total</span>
    </div>
    <div class="sec-body tbl-wrap">
      {proc_table}
    </div>
  </div>
  <div class="section">
    <div class="sec-head"><h3>Active Network Connections</h3></div>
    <div class="sec-body tbl-wrap">{conn_table}</div>
  </div>
</div>

<!-- ── OS TAB ── -->
<div id="tab-os" class="content">
  <div class="section">
    <div class="sec-head"><h3>Operating System Info</h3></div>
    <div class="sec-body"><div class="info-grid">{os_info_html}</div></div>
  </div>
  <div class="section">
    <div class="sec-head"><h3>User Accounts</h3></div>
    <div class="sec-body tbl-wrap">{users_table}</div>
  </div>
  <div class="section">
    <div class="sec-head">
      <h3>Startup Entries</h3>
      <span class="badge by">{startup_count} entries</span>
    </div>
    <div class="sec-body tbl-wrap">{startup_table}</div>
  </div>
  <div class="section">
    <div class="sec-head"><h3>Recently Modified Files (last 3 days)</h3></div>
    <div class="sec-body tbl-wrap">{recent_files_table}</div>
  </div>
  <div class="section">
    <div class="sec-head"><h3>Installed Software</h3></div>
    <div class="sec-body tbl-wrap">{software_table}</div>
  </div>
</div>

<!-- ── DISK TAB ── -->
<div id="tab-disk" class="content">
  <div class="section">
    <div class="sec-head"><h3>Disk Partitions</h3></div>
    <div class="sec-body tbl-wrap">{partitions_table}</div>
  </div>
  <div class="section">
    <div class="sec-head">
      <h3>⚠ Suspicious Extension Files</h3>
      <span class="badge br">{suspicious_files} files</span>
    </div>
    <div class="sec-body tbl-wrap">{sus_files_table}</div>
  </div>
  <div class="section">
    <div class="sec-head">
      <h3>Hidden Files</h3>
      <span class="badge by">{hidden_files} files</span>
    </div>
    <div class="sec-body tbl-wrap">{hidden_table}</div>
  </div>
  <div class="section">
    <div class="sec-head"><h3>Large Files (&gt;50MB)</h3></div>
    <div class="sec-body tbl-wrap">{large_table}</div>
  </div>
  <div class="section">
    <div class="sec-head"><h3>Temp Directory Files</h3></div>
    <div class="sec-body tbl-wrap">{temp_table}</div>
  </div>
</div>

<!-- ── NETWORK TAB ── -->
<div id="tab-network" class="content">
  <div class="section">
    <div class="sec-head"><h3>Active Connections</h3>
      <span class="badge bb">{active_connections} total</span>
    </div>
    <div class="sec-body tbl-wrap">{net_conn_table}</div>
  </div>
  <div class="section">
    <div class="sec-head"><h3>Listening Ports</h3>
      <span class="badge by">{listening_ports} open</span>
    </div>
    <div class="sec-body tbl-wrap">{listen_table}</div>
  </div>
  <div class="section">
    <div class="sec-head"><h3>Network Interfaces</h3></div>
    <div class="sec-body tbl-wrap">{iface_table}</div>
  </div>
  <div class="section">
    <div class="sec-head"><h3>ARP Table</h3></div>
    <div class="sec-body tbl-wrap">{arp_table}</div>
  </div>
  <div class="section">
    <div class="sec-head"><h3>DNS Cache / Hosts</h3></div>
    <div class="sec-body tbl-wrap">{dns_table}</div>
  </div>
</div>

<!-- ── TIMELINE TAB ── -->
<div id="tab-timeline" class="content">
  <div class="cards" style="grid-template-columns:repeat(4,1fr)">
    <div class="card"><div class="c-label">Critical</div><div class="c-value c-red">{tl_critical}</div></div>
    <div class="card"><div class="c-label">High</div><div class="c-value c-orange">{tl_high}</div></div>
    <div class="card"><div class="c-label">Medium</div><div class="c-value c-yellow">{tl_medium}</div></div>
    <div class="card"><div class="c-label">Info</div><div class="c-value c-blue">{tl_info}</div></div>
  </div>
  <div class="section">
    <div class="sec-head"><h3>Event Timeline (chronological)</h3>
      <span class="badge bb">{tl_total} events</span>
    </div>
    <div class="sec-body">{timeline_html}</div>
  </div>
</div>

<!-- ── VIRUSTOTAL TAB ── -->
<div id="tab-virustotal" class="content">
  {vt_html}
</div>

<footer>GhostTrace v2 Digital Forensics Tool &mdash; Report generated {timestamp}</footer>

<script>
function showTab(name) {{
  document.querySelectorAll('.content').forEach(c => c.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  event.target.classList.add('active');
}}
</script>
</body>
</html>"""


#  HTML HELPERS

def _t(headers, rows, empty="No data."):
    if not rows:
        return f'<span class="empty">{empty}</span>'
    h = "<table><thead><tr>" + "".join(f"<th>{x}</th>" for x in headers) + "</tr></thead><tbody>"
    for row in rows:
        h += "<tr>" + "".join(
            f'<td class="mono">{c}</td>' if (len(str(c))>18 and " " not in str(c))
            else f"<td>{c}</td>"
            for c in row
        ) + "</tr>"
    return h + "</tbody></table>"

def _info_rows(d):
    return "".join(
        f'<div class="info-row"><span class="info-key">{k}</span><span class="info-val">{v}</span></div>'
        for k,v in d.items()
    )

def _score_bar(score):
    color = "#f85149" if score>=75 else "#ffa657" if score>=50 else "#d29922" if score>=25 else "#79c0ff"
    return f'<div class="score-wrap"><div class="score-bar"><div class="score-fill" style="width:{score}%;background:{color}"></div></div><span style="font-size:11px;color:{color};font-weight:600">{score}</span></div>'

def _tl_dot_cls(sev):
    return {"CRITICAL":"dot-c","HIGH":"dot-h","MEDIUM":"dot-m"}.get(sev,"dot-i")

def _threat_badge(level):
    cls = {"CRITICAL":"t-critical","HIGH":"t-high","MEDIUM":"t-medium","LOW":"t-low"}.get(level,"t-info")
    return f'<span class="{cls}">{level}</span>'


#  BUILD HTML

def build_html(data):
    ts      = data.get("scan_start","N/A")
    modules = ", ".join(data.get("modules_run",[]))
    tl_sum  = data.get("timeline_summary",{})

    ram  = data.get("ram",{})
    os_d = data.get("os",{})
    disk = data.get("disk",{})
    net  = data.get("network",{})
    tl   = data.get("timeline",[])
    vt   = data.get("virustotal",[])

    mem  = ram.get("memory_summary",{})
    sus  = ram.get("suspicious_processes",[]) or []
    procs= (ram.get("processes",[]) or [])[:80]
    conns= ram.get("active_connections",[]) or []

    sus_files  = disk.get("suspicious_extension_files",[]) or []
    hid_files  = disk.get("hidden_files",[]) or []
    large_files= disk.get("large_files",[]) or []
    temp_files = disk.get("temp_directory_files",[]) or []
    partitions = disk.get("disk_partitions",[]) or []

    net_conns  = net.get("active_connections",[]) or []
    listening  = net.get("listening_ports",[]) or []
    interfaces = net.get("network_interfaces",[]) or []
    arp        = net.get("arp_table",[]) or []
    dns        = net.get("dns_cache",[]) or []

    # ── Alert summary (critical+high events)
    alert_events = [e for e in tl if e.get("severity") in ("CRITICAL","HIGH")]
    if alert_events:
        alert_html = ""
        for e in alert_events[:20]:
            sev = e.get("severity","")
            cls = "t-critical" if sev=="CRITICAL" else "t-high"
            alert_html += f"""<div class="tl-item">
              <div class="tl-left">
                <div class="tl-time">{e.get('timestamp','')[:16]}</div>
                <div class="tl-cat">{e.get('source','')}</div>
              </div>
              <div style="display:flex;align-items:flex-start;gap:10px;flex:1;padding-top:2px">
                <span class="{cls}">{sev}</span>
                <span style="font-size:12px">{e.get('description','')}</span>
              </div>
            </div>"""
    else:
        alert_html = '<div style="padding:20px;text-align:center;color:#3fb950">✓ No critical or high severity events detected</div>'

    # ── RAM bar
    used_pct = mem.get("ram_percent_used",0)
    ram_bar = f"""
    <div class="ram-bar-wrap">
      <div style="font-size:12px;color:var(--muted);margin-bottom:6px">
        RAM Usage &nbsp;
        <b style="color:{'#f85149' if used_pct>80 else '#d29922' if used_pct>60 else '#3fb950'}">{used_pct}%</b>
        &nbsp; — &nbsp; {mem.get('used_ram_gb',0)} GB / {mem.get('total_ram_gb',0)} GB
        &nbsp;|&nbsp; Swap: {mem.get('used_swap_gb',0)} / {mem.get('total_swap_gb',0)} GB
      </div>
      <div class="ram-bar"><div class="ram-fill" style="width:{used_pct}%"></div></div>
    </div>"""

    # ── Suspicious processes table
    if sus:
        sus_html = "<table><thead><tr><th>PID</th><th>Name</th><th>Threat Score</th><th>Level</th><th>User</th><th>Exe</th><th>Reasons</th></tr></thead><tbody>"
        for s in sus:
            reasons_html = "".join(f'<span class="reason-tag">{r}</span>' for r in s.get("reasons",[]))
            sus_html += f"""<tr>
              <td>{s.get('pid')}</td>
              <td style="color:#f85149;font-weight:600">{s.get('name')}</td>
              <td>{_score_bar(s.get('threat_score',0))}</td>
              <td>{_threat_badge(s.get('threat_level','LOW'))}</td>
              <td class="mono">{(s.get('username') or 'N/A')[:20]}</td>
              <td class="mono">{(s.get('exe_path') or 'N/A')[:55]}</td>
              <td>{reasons_html}</td>
            </tr>"""
        sus_proc_html = sus_html + "</tbody></table>"
    else:
        sus_proc_html = '<div style="padding:20px;text-align:center;color:#3fb950">✓ No suspicious processes detected</div>'

    # Process table
    proc_rows = [[p.get("pid"), p.get("name"), p.get("username",""),
                  p.get("status"), p.get("memory_rss_mb"),
                  f"{p.get('cpu_percent',0)}%",
                  (p.get("exe_path","") or "")[:50]] for p in procs]

    # Connection tables
    conn_rows   = [[c.get("pid"), c.get("process_name"), c.get("type"),
                    c.get("local_address"), c.get("remote_address"), c.get("status")]
                   for c in (conns or [])[:40]]
    net_c_rows  = [[c.get("pid"), c.get("process"), c.get("type"),
                    f"{c.get('local_ip')}:{c.get('local_port')}",
                    f"{c.get('remote_ip')}:{c.get('remote_port')}", c.get("status")]
                   for c in net_conns[:40]]
    listen_rows = [[l.get("port"),l.get("ip"),l.get("pid"),l.get("process")] for l in listening]
    arp_rows    = [[a.get("ip",""),a.get("mac",""),a.get("interface","") or a.get("type","")] for a in arp]
    dns_rows    = [[d.get("ip","") or d.get("name",""),
                    d.get("hostname","") or d.get("type",""),
                    d.get("source","") or d.get("data","")] for d in dns[:30]]

    # Interface table
    iface_rows = []
    for iface in interfaces:
        for addr in iface.get("addresses",[]):
            iface_rows.append([
                iface.get("interface"), "UP" if iface.get("is_up") else "DOWN",
                addr.get("family",""), addr.get("address",""), addr.get("netmask","")
            ])

    # OS tables
    oi        = os_d.get("os_info",{})
    users     = os_d.get("user_accounts",[]) or []
    startup   = os_d.get("startup_entries",[]) or []
    recent    = os_d.get("recently_modified_files",[]) or []
    software  = os_d.get("installed_software",[]) or []

    users_rows    = [[u.get("username",""),u.get("uid",""),u.get("home",""),u.get("shell","")] for u in users[:30]]
    startup_rows  = [[s.get("name",""),s.get("source",""),str(s.get("value",""))[:60]] for s in startup]
    recent_rows   = [[f.get("modified",""),f.get("size_kb",""),f.get("path","")[-65:]] for f in recent[:30]]
    software_rows = [[s.get("name","")] for s in software[:80]]

    # Disk tables
    part_rows   = [[p.get("device"),p.get("mountpoint"),p.get("fstype"),
                    f"{p.get('total_gb')} GB",f"{p.get('used_gb')} GB",f"{p.get('percent_used')}%"]
                   for p in partitions]
    sus_f_rows  = [[f.get("name",""),f.get("extension",""),f.get("size_kb",""),
                    f.get("md5","")[:16]+"...",f.get("path","")[-55:]] for f in sus_files[:30]]
    hid_rows    = [[f.get("path","")[-65:],f.get("size_kb","")] for f in hid_files[:20]]
    large_rows  = [[f.get("path","")[-65:],f"{f.get('size_mb','')} MB"] for f in large_files[:20]]
    temp_rows   = [[f.get("path","")[-55:],f.get("size_kb",""),f.get("modified","")] for f in temp_files[:30]]

    # ── Timeline HTML
    timeline_html = ""
    for e in tl[:200]:
        sev  = e.get("severity","INFO")
        dot  = _tl_dot_cls(sev)
        tag_cls = {"CRITICAL":"t-critical","HIGH":"t-high","MEDIUM":"t-medium"}.get(sev,"t-info")
        timeline_html += f"""<div class="tl-item">
          <div class="tl-left">
            <div class="tl-time">{e.get('timestamp','')[:16]}</div>
            <div class="tl-cat">{e.get('source','')}</div>
          </div>
          <div class="tl-line"><div class="tl-dot {dot}"></div></div>
          <div style="flex:1;padding-top:2px">
            <span class="{tag_cls}" style="margin-right:8px">{sev}</span>
            <span class="tl-desc">{e.get('description','')[:150]}</span>
          </div>
        </div>"""
    if not timeline_html:
        timeline_html = '<span class="empty">No events recorded.</span>'

    # ── VirusTotal HTML
    if not vt:
        vt_html = """
        <div class="section">
          <div class="sec-head"><h3>VirusTotal Hash Check</h3></div>
          <div class="sec-body-p" style="padding:30px;text-align:center;color:var(--muted)">
            <div style="font-size:40px;margin-bottom:12px">🦠</div>
            <div style="font-size:14px;margin-bottom:8px">VirusTotal API not configured</div>
            <div style="font-size:12px">Add your API key in the GUI Settings tab or use --vt-key flag.</div>
            <div style="margin-top:10px;font-size:12px">
              Get a free key at <span style="color:var(--blue)">virustotal.com/gui/join-community</span>
            </div>
          </div>
        </div>"""
    else:
        vt_body = ""
        for r in vt:
            if r.get("status") == "no_api_key":
                continue
            verdict = r.get("verdict","UNKNOWN")
            card_cls = "vt-mal" if verdict=="MALICIOUS" else \
                       "vt-sus" if verdict=="SUSPICIOUS" else \
                       "vt-clean" if verdict=="CLEAN" else "vt-unk"
            badge_cls = "br" if verdict=="MALICIOUS" else \
                        "bo" if verdict=="SUSPICIOUS" else \
                        "bg" if verdict=="CLEAN" else "bb"
            dets = "".join(f'<span class="det-tag">{d["engine"]}: {d["result"]}</span>'
                           for d in r.get("detections",[])[:8])
            vt_link = f'<a class="vt-link" href="{r.get("vt_link","#")}" target="_blank">View on VirusTotal ↗</a>' \
                      if r.get("vt_link") else ""
            vt_body += f"""
            <div class="vt-card {card_cls}">
              <div style="display:flex;justify-content:space-between;align-items:center">
                <div class="vt-fname">{r.get('file_name','Unknown')}</div>
                <span class="badge {badge_cls}">{verdict} — {r.get('detection_rate','?')}</span>
              </div>
              <div class="vt-hash">{r.get('hash','')}</div>
              <div style="font-size:11px;color:var(--muted);margin-top:4px">{r.get('file_path','')[-70:]}</div>
              {f'<div class="det-row">{dets}</div>' if dets else ''}
              <div style="margin-top:8px">{vt_link}</div>
            </div>"""
        vt_html = f"""
        <div class="section">
          <div class="sec-head"><h3>VirusTotal Hash Check Results</h3>
            <span class="badge bb">{len(vt)} files checked</span>
          </div>
          <div class="sec-body-p">{vt_body or '<span class="empty">No results.</span>'}</div>
        </div>"""

    sys_info = {
        "Hostname":    oi.get("node",""),
        "OS":          f"{oi.get('system','')} {oi.get('release','')}",
        "Version":     oi.get("version","")[:60],
        "Processor":   oi.get("processor","")[:50],
        "Boot Time":   oi.get("boot_time",""),
        "Scan Time":   ts,
        "Python":      oi.get("python_version",""),
    }

    return HTML_TEMPLATE.format(
        timestamp        = ts,
        modules          = modules,
        total_processes  = ram.get("total_processes",0),
        suspicious_count = ram.get("suspicious_count",0),
        active_connections=len(net_conns),
        suspicious_files = len(sus_files),
        hidden_files     = len(hid_files),
        listening_ports  = len(listening),
        alert_count      = len(alert_events),
        tl_critical      = tl_sum.get("CRITICAL",0),
        tl_high          = tl_sum.get("HIGH",0),
        tl_medium        = tl_sum.get("MEDIUM",0),
        tl_info          = tl_sum.get("INFO",0),
        tl_total         = tl_sum.get("total",0),
        alert_html       = alert_html,
        sys_info_html    = _info_rows(sys_info),
        ram_bar          = ram_bar,
        sus_badge_cls    = "br" if sus else "bg",
        sus_proc_html    = sus_proc_html,
        proc_table       = _t(["PID","Name","User","Status","RSS MB","CPU%","Exe"], proc_rows),
        conn_table       = _t(["PID","Process","Type","Local","Remote","Status"], conn_rows),
        os_info_html     = _info_rows(oi),
        users_table      = _t(["Username","UID","Home","Shell"], users_rows, "No user accounts found."),
        startup_count    = len(startup),
        startup_table    = _t(["Name","Source","Value"], startup_rows, "No startup entries."),
        recent_files_table=_t(["Modified","Size KB","Path"], recent_rows, "No recently modified files."),
        software_table   = _t(["Software Name"], software_rows, "No software listed."),
        partitions_table = _t(["Device","Mount","FS","Total","Used","%"], part_rows),
        sus_files_table  = _t(["Name","Ext","Size KB","MD5 (partial)","Path"], sus_f_rows, "No suspicious files found."),
        hidden_table     = _t(["Path","Size KB"], hid_rows, "No hidden files found."),
        large_table      = _t(["Path","Size"], large_rows, "No large files found."),
        temp_table       = _t(["Path","Size KB","Modified"], temp_rows, "No temp files found."),
        net_conn_table   = _t(["PID","Process","Type","Local","Remote","Status"], net_c_rows),
        listen_table     = _t(["Port","IP","PID","Process"], listen_rows, "No listening ports."),
        iface_table      = _t(["Interface","Status","Family","Address","Netmask"], iface_rows),
        arp_table        = _t(["IP","MAC","Interface/Type"], arp_rows, "No ARP entries."),
        dns_table        = _t(["IP/Name","Hostname/Type","Source/Data"], dns_rows, "No DNS entries."),
        timeline_html    = timeline_html,
        vt_html          = vt_html,
    )


#  SAVE REPORT

def save_report(data, output_dir="output"):
    os.makedirs(output_dir, exist_ok=True)
    ts        = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = os.path.join(output_dir, f"ghosttrace_{ts}.json")
    html_path = os.path.join(output_dir, f"ghosttrace_{ts}.html")
    zip_path  = os.path.join(output_dir, f"ghosttrace_{ts}_evidence.zip")

    with open(json_path,"w",encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str)
    print(f"[+] JSON   : {json_path}")

    with open(html_path,"w",encoding="utf-8") as f:
        f.write(build_html(data))
    print(f"[+] HTML   : {html_path}")

    with zipfile.ZipFile(zip_path,"w",zipfile.ZIP_DEFLATED) as zf:
        zf.write(json_path, os.path.basename(json_path))
        zf.write(html_path, os.path.basename(html_path))
    print(f"[+] ZIP    : {zip_path}")

    return {"json": json_path, "html": html_path, "zip": zip_path}
