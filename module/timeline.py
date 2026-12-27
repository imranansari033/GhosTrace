import datetime


def build_timeline(scan_data: dict) -> list:
    events = []

    # ── RAM events
    ram = scan_data.get("ram", {})
    for proc in ram.get("processes", []):
        try:
            ts = proc.get("created_at", "")
            if ts and ts != "N/A":
                events.append({
                    "timestamp":   ts,
                    "category":    "PROCESS",
                    "severity":    "INFO",
                    "description": f"Process started: {proc['name']} (PID {proc['pid']}) by {proc.get('username','?')}",
                    "source":      "RAM",
                })
        except Exception:
            continue

    for sus in ram.get("suspicious_processes", []):
        try:
            ts = sus.get("created_at", "")
            if ts and ts != "N/A":
                level = sus.get("threat_level", "MEDIUM")
                sev   = "CRITICAL" if level == "CRITICAL" else \
                        "HIGH"     if level == "HIGH"     else \
                        "MEDIUM"
                events.append({
                    "timestamp":   ts,
                    "category":    "SUSPICIOUS PROCESS",
                    "severity":    sev,
                    "description": f"[THREAT {sus.get('threat_score',0)}] {sus['name']} (PID {sus['pid']}) — {'; '.join(sus.get('reasons',[])[:2])}",
                    "source":      "RAM",
                })
        except Exception:
            continue

    # ── OS events
    os_data = scan_data.get("os", {})

    # Boot time
    boot = os_data.get("os_info", {}).get("boot_time", "")
    if boot:
        events.append({
            "timestamp":   boot,
            "category":    "SYSTEM",
            "severity":    "INFO",
            "description": f"System booted — {os_data.get('os_info',{}).get('system','')} {os_data.get('os_info',{}).get('release','')}",
            "source":      "OS",
        })

    # Recently modified files
    for f in os_data.get("recently_modified_files", []):
        events.append({
            "timestamp":   f.get("modified",""),
            "category":    "FILE MODIFIED",
            "severity":    "INFO",
            "description": f"Modified: {f.get('path','')[-70:]} ({f.get('size_kb',0)} KB)",
            "source":      "OS",
        })

    # ── Disk events
    disk = scan_data.get("disk", {})

    for f in disk.get("suspicious_extension_files", []):
        events.append({
            "timestamp":   f.get("modified",""),
            "category":    "SUSPICIOUS FILE",
            "severity":    "HIGH",
            "description": f"Suspicious file [{f.get('extension','')}]: {f.get('path','')[-60:]} | MD5: {f.get('md5','')[:16]}...",
            "source":      "DISK",
        })

    for f in disk.get("hidden_files", []):
        events.append({
            "timestamp":   "",
            "category":    "HIDDEN FILE",
            "severity":    "MEDIUM",
            "description": f"Hidden file detected: {f.get('path','')[-70:]} ({f.get('size_kb',0)} KB)",
            "source":      "DISK",
        })

    # ── Network events
    net = scan_data.get("network", {})

    for conn in net.get("active_connections", []):
        remote = f"{conn.get('remote_ip','')}:{conn.get('remote_port','')}"
        if remote != "N/A:0" and conn.get("remote_ip","N/A") != "N/A":
            events.append({
                "timestamp":   scan_data.get("scan_start",""),
                "category":    "NETWORK CONNECTION",
                "severity":    "INFO",
                "description": f"{conn.get('process','N/A')} (PID {conn.get('pid','?')}) → {remote} [{conn.get('type','')} {conn.get('status','')}]",
                "source":      "NETWORK",
            })

    for port in net.get("listening_ports", []):
        events.append({
            "timestamp":   scan_data.get("scan_start",""),
            "category":    "LISTENING PORT",
            "severity":    "INFO",
            "description": f"Port {port.get('port','')} open — {port.get('process','?')} (PID {port.get('pid','?')})",
            "source":      "NETWORK",
        })

    # ── VirusTotal events
    vt_results = scan_data.get("virustotal", [])
    for vt in vt_results:
        if vt.get("verdict") in ("MALICIOUS","SUSPICIOUS"):
            events.append({
                "timestamp":   scan_data.get("scan_start",""),
                "category":    "VIRUSTOTAL ALERT",
                "severity":    "CRITICAL" if vt["verdict"] == "MALICIOUS" else "HIGH",
                "description": f"VT {vt['verdict']}: {vt.get('file_name','')} — {vt.get('detection_rate','')} engines detected",
                "source":      "VIRUSTOTAL",
            })

    # ── Sort by timestamp (events with no timestamp go to end)
    def sort_key(e):
        ts = e.get("timestamp","")
        if not ts:
            return "9999-99-99 99:99:99"
        return ts

    events.sort(key=sort_key)

    return events


def get_timeline_summary(events: list) -> dict:
    """Returns counts per severity level."""
    summary = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"INFO":0,"total":len(events)}
    for e in events:
        sev = e.get("severity","INFO")
        if sev in summary:
            summary[sev] += 1
    return summary
