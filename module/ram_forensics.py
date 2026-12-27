import psutil
import datetime
import os
import platform

# ── Comprehensive whitelist — these are NEVER flagged
WHITELIST = {
    # Windows core
    "system", "system idle process", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
    "dwm.exe", "explorer.exe", "taskmgr.exe", "cmd.exe", "powershell.exe",
    "conhost.exe", "dllhost.exe", "spoolsv.exe", "searchindexer.exe",
    "sihost.exe", "fontdrvhost.exe", "ctfmon.exe", "msmpeng.exe",
    "runtimebroker.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe",
    "applicationframehost.exe", "textinputhost.exe", "systemsettings.exe",
    "wuauclt.exe", "msiexec.exe", "rundll32.exe", "regsvr32.exe",
    "securityhealthservice.exe", "securityhealthsystray.exe",
    "taskhostw.exe", "userinit.exe", "wermgr.exe", "wlanext.exe",
    "audiodg.exe", "dashost.exe", "lsm.exe", "ntoskrnl.exe",
    "searchhost.exe", "searchapp.exe", "smartscreen.exe",
    "wmpnetwk.exe", "wmiprvse.exe", "wmiapsrv.exe",
    # Windows apps
    "chrome.exe", "firefox.exe", "msedge.exe", "iexplore.exe", "opera.exe",
    "brave.exe", "vivaldi.exe",
    "code.exe", "devenv.exe", "idea64.exe", "pycharm64.exe", "eclipse.exe",
    "notepad.exe", "notepad++.exe", "wordpad.exe",
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
    "teams.exe", "slack.exe", "discord.exe", "zoom.exe", "skype.exe",
    "vlc.exe", "wmplayer.exe", "spotify.exe",
    "python.exe", "python3.exe", "pythonw.exe", "java.exe", "javaw.exe",
    "node.exe", "git.exe", "git-bash.exe",
    "7zg.exe", "winrar.exe", "winzip.exe",
    "steam.exe", "steamwebhelper.exe",
    "onedrive.exe", "dropbox.exe",
    # Windows services
    "antimalware service executable",
    # Linux/macOS
    "init", "systemd", "kthreadd", "kworker", "ksoftirqd", "migration",
    "bash", "sh", "zsh", "fish", "dash",
    "sshd", "cron", "crond", "atd", "rsyslogd", "journald",
    "dbus-daemon", "NetworkManager", "networkmanager",
    "python", "python3", "node", "java",
    "gnome-shell", "xorg", "wayland", "pulseaudio", "pipewire",
    "Xorg", "i3", "dwm", "openbox",
}

# ── Known malware tool names (strict — only actual tool names)
KNOWN_MALWARE = {
    "mimikatz", "meterpreter", "metasploit",
    "pwdump", "fgdump", "gsecdump", "wce", "lsadump",
    "xmrig", "xmr-stak", "cpuminer", "minerd",
    "njrat", "darkcomet", "quasar", "asyncrat", "remcos", "nanocore",
    "cobaltstrike", "beacon.exe",
    "psexec",
    "netcat", "ncat",
}

# ── Suspicious path fragments (Windows)
SUSPICIOUS_PATHS_WIN = [
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\programdata\\",
    "\\recycle",
    "\\$recycle.bin\\",
]

# ── Suspicious PowerShell flags
PS_SUSPICIOUS_FLAGS = [
    "-encodedcommand", "-enc ",
    "-windowstyle hidden",
    "-noprofile -noninteractive",
    "-exec bypass",
    "-executionpolicy bypass",
    "iex(", "invoke-expression",
    "downloadstring(", "downloadfile(",
    "[convert]::frombase64string",
]

# ── Malware ports — only truly unusual ports
MALWARE_PORTS = {4444, 5555, 6666, 7777, 1337, 31337, 6667, 6697, 65535}

# ── Single-instance Windows critical processes
SINGLE_INSTANCE = {"lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "smss.exe"}


def _compute_threat_score(reasons):
    weights = {
        "known malware":          90,
        "suspicious path":        50,
        "no executable path":     60,
        "parent-child":           55,
        "powershell obfuscation": 70,
        "high cpu":               30,
        "malware port":           65,
        "duplicate critical":     75,
    }
    score = 0
    for reason in reasons:
        r = reason.lower()
        for key, w in weights.items():
            if key in r:
                score += w
                break
    return min(score, 100)


def _get_parent_name(proc):
    try:
        return psutil.Process(proc.ppid()).name().lower()
    except Exception:
        return ""


SUSPICIOUS_PARENT_CHILD = {
    ("winword.exe", "cmd.exe"), ("winword.exe", "powershell.exe"),
    ("excel.exe",   "cmd.exe"), ("excel.exe",   "powershell.exe"),
    ("outlook.exe", "cmd.exe"), ("outlook.exe", "powershell.exe"),
    ("acrord32.exe","cmd.exe"), ("acrord32.exe","powershell.exe"),
    ("mshta.exe",   "powershell.exe"), ("mshta.exe", "cmd.exe"),
    ("wscript.exe", "powershell.exe"), ("wscript.exe","cmd.exe"),
    ("cscript.exe", "powershell.exe"),
    ("regsvr32.exe","powershell.exe"),
}


def _analyze_process(proc, info, name_counts):
    name    = (info.get("name") or "").lower().strip()
    exe     = (info.get("exe")  or "").lower()
    cmdline = " ".join(info.get("cmdline") or []).lower()

    # ── Whitelist check first
    if name in WHITELIST:
        return []

    reasons = []

    # 1. Known malware name
    for mal in KNOWN_MALWARE:
        if mal == name or mal in name:
            reasons.append(f"Name matches known malware tool: '{mal}'")
            break

    # 2. Suspicious path (Windows only)
    if platform.system() == "Windows":
        for bad in SUSPICIOUS_PATHS_WIN:
            if bad in exe:
                reasons.append(f"Executing from suspicious path: ...{exe[-50:]}")
                break

    # 3. No exe path on a running process (process hollowing)
    if not info.get("exe") and info.get("status") == "running" and name not in ("", "system"):
        reasons.append("No executable path on running process (possible process hollowing)")

    # 4. Suspicious parent → child relationship
    parent = _get_parent_name(proc)
    if (parent, name) in SUSPICIOUS_PARENT_CHILD:
        reasons.append(f"Suspicious spawn chain: {parent} → {name} (possible macro/exploit)")

    # 5. PowerShell obfuscation (only flag actual obfuscation, not normal PS)
    if "powershell" in name or "powershell" in exe:
        for flag in PS_SUSPICIOUS_FLAGS:
            if flag in cmdline:
                reasons.append(f"PowerShell obfuscation detected: '{flag.strip()}'")
                break

    # 6. Extreme CPU (>85%) — only flag non-whitelisted
    try:
        cpu = proc.cpu_percent(interval=0.05)
        if cpu > 85:
            reasons.append(f"Extreme CPU usage: {cpu:.1f}% (possible cryptominer)")
    except Exception:
        pass

    # 7. Connection to known malware ports
    try:
        for conn in proc.connections(kind="inet"):
            port = conn.raddr.port if conn.raddr else 0
            if port in MALWARE_PORTS:
                reasons.append(f"Active connection to known malware port: {port}")
                break
    except Exception:
        pass

    # 8. Duplicate single-instance critical process
    if name in SINGLE_INSTANCE and name_counts.get(name, 0) > 1:
        reasons.append(f"Multiple instances of critical process: {name} (count={name_counts[name]})")

    return reasons


def run():
    print("[*] Running RAM Forensics...")

    processes   = []
    suspicious  = []
    name_counts = {}

    # Pass 1 — count names
    for proc in psutil.process_iter(["name"]):
        try:
            n = (proc.info["name"] or "").lower().strip()
            name_counts[n] = name_counts.get(n, 0) + 1
        except Exception:
            continue

    # Pass 2 — full analysis
    for proc in psutil.process_iter(["pid","name","username","status",
                                      "cpu_percent","memory_info",
                                      "create_time","exe","cmdline"]):
        try:
            info = proc.info
            mem  = info["memory_info"]
            entry = {
                "pid":           info["pid"],
                "name":          info["name"] or "N/A",
                "username":      info["username"] or "N/A",
                "status":        info["status"],
                "cpu_percent":   info["cpu_percent"],
                "memory_rss_mb": round(mem.rss/(1024*1024), 2) if mem else 0,
                "memory_vms_mb": round(mem.vms/(1024*1024), 2) if mem else 0,
                "exe_path":      info["exe"] or "N/A",
                "cmdline":       (" ".join(info["cmdline"]) if info["cmdline"] else "N/A")[:200],
                "created_at":    datetime.datetime.fromtimestamp(
                                     info["create_time"]
                                 ).strftime("%Y-%m-%d %H:%M:%S") if info["create_time"] else "N/A",
            }
            processes.append(entry)

            reasons = _analyze_process(proc, info, name_counts)
            if reasons:
                score = _compute_threat_score(reasons)
                suspicious.append({
                    **entry,
                    "reasons":      reasons,
                    "threat_score": score,
                    "threat_level": "CRITICAL" if score >= 75 else
                                    "HIGH"     if score >= 50 else
                                    "MEDIUM"   if score >= 25 else "LOW",
                })

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # Memory summary
    vm   = psutil.virtual_memory()
    swap = psutil.swap_memory()
    memory_summary = {
        "total_ram_gb":     round(vm.total/(1024**3),    2),
        "used_ram_gb":      round(vm.used/(1024**3),     2),
        "available_ram_gb": round(vm.available/(1024**3),2),
        "ram_percent_used": vm.percent,
        "total_swap_gb":    round(swap.total/(1024**3),  2),
        "used_swap_gb":     round(swap.used/(1024**3),   2),
        "swap_percent":     swap.percent,
    }

    # Connections
    connections = []
    for conn in psutil.net_connections(kind="inet"):
        try:
            connections.append({
                "pid":            conn.pid,
                "process_name":   psutil.Process(conn.pid).name() if conn.pid else "N/A",
                "local_address":  f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A",
                "remote_address": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A",
                "status":         conn.status,
                "type":           "TCP" if conn.type.name == "SOCK_STREAM" else "UDP",
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # Sort suspicious by threat score descending
    suspicious.sort(key=lambda x: x["threat_score"], reverse=True)

    print(f"[+] Processes       : {len(processes)}")
    print(f"[+] Connections     : {len(connections)}")
    print(f"[!] Suspicious PIDs : {len(suspicious)}")
    print(f"[+] RAM used        : {memory_summary['ram_percent_used']}%")

    return {
        "module":               "RAM Forensics",
        "timestamp":            datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "memory_summary":       memory_summary,
        "total_processes":      len(processes),
        "processes":            processes,
        "active_connections":   connections,
        "suspicious_processes": suspicious,
        "suspicious_count":     len(suspicious),
    }
