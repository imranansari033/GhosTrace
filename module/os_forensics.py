import os, platform, datetime, subprocess, psutil


def get_os_info():
    return {
        "system":         platform.system(),
        "node":           platform.node(),
        "release":        platform.release(),
        "version":        platform.version(),
        "machine":        platform.machine(),
        "processor":      platform.processor(),
        "python_version": platform.python_version(),
        "boot_time":      datetime.datetime.fromtimestamp(
                              psutil.boot_time()).strftime("%Y-%m-%d %H:%M:%S"),
    }

def get_user_accounts():
    users  = []
    system = platform.system()
    if system == "Windows":
        try:
            result = subprocess.check_output(["net","user"], text=True, stderr=subprocess.DEVNULL)
            for line in result.strip().split("\n")[4:-2]:
                for name in line.split():
                    users.append({"username": name.strip(), "source": "net user"})
        except Exception as e:
            users.append({"error": str(e)})
    elif system in ("Linux","Darwin"):
        try:
            with open("/etc/passwd") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 7 and ("/bash" in parts[6] or "/sh" in parts[6]):
                        users.append({"username":parts[0],"uid":parts[2],"home":parts[5],"shell":parts[6]})
        except Exception as e:
            users.append({"error": str(e)})
    return users

def get_startup_entries():
    entries = []
    system  = platform.system()
    if system == "Windows":
        try:
            import winreg
            for hive, path in [
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
                (winreg.HKEY_CURRENT_USER,  r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
            ]:
                try:
                    key = winreg.OpenKey(hive, path)
                    i   = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            entries.append({"name":name,"value":value,"source":path})
                            i += 1
                        except OSError:
                            break
                except Exception:
                    continue
        except Exception as e:
            entries.append({"error": str(e)})
    elif system == "Linux":
        for p in ["/etc/init.d","/etc/rc.local","/etc/cron.d",
                  os.path.expanduser("~/.config/autostart")]:
            if os.path.isdir(p):
                for f in os.listdir(p):
                    entries.append({"name":f,"source":p})
            elif os.path.isfile(p):
                entries.append({"name":os.path.basename(p),"source":p})
    elif system == "Darwin":
        for d in ["/Library/LaunchDaemons","/Library/LaunchAgents",
                  os.path.expanduser("~/Library/LaunchAgents")]:
            if os.path.isdir(d):
                for f in os.listdir(d):
                    entries.append({"name":f,"source":d})
    return entries

def get_installed_software():
    software = []
    system   = platform.system()
    if system == "Windows":
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                 r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
            for i in range(winreg.QueryInfoKey(key)[0]):
                try:
                    sub  = winreg.OpenKey(key, winreg.EnumKey(key, i))
                    name,_ = winreg.QueryValueEx(sub,"DisplayName")
                    software.append({"name":name})
                except Exception:
                    continue
        except Exception as e:
            software.append({"error":str(e)})
    elif system == "Linux":
        try:
            result = subprocess.check_output(["dpkg","--get-selections"],
                                             text=True,stderr=subprocess.DEVNULL)
            for line in result.strip().split("\n")[:100]:
                parts = line.split()
                if parts:
                    software.append({"name":parts[0]})
        except Exception:
            try:
                result = subprocess.check_output(["rpm","-qa"],
                                                 text=True,stderr=subprocess.DEVNULL)
                for line in result.strip().split("\n")[:100]:
                    software.append({"name":line.strip()})
            except Exception as e:
                software.append({"error":str(e)})
    elif system == "Darwin":
        if os.path.isdir("/Applications"):
            for app in os.listdir("/Applications"):
                if app.endswith(".app"):
                    software.append({"name":app.replace(".app","")})
    return software

def get_recently_modified_files(directory=None, days=3, limit=50):
    if directory is None:
        directory = os.path.expanduser("~")
    cutoff = datetime.datetime.now() - datetime.timedelta(days=days)
    results = []
    skip    = {"node_modules","__pycache__","AppData",".git"}
    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for fname in files:
            fpath = os.path.join(root, fname)
            try:
                mtime = datetime.datetime.fromtimestamp(os.path.getmtime(fpath))
                if mtime >= cutoff:
                    results.append({"path":fpath,
                                    "modified":mtime.strftime("%Y-%m-%d %H:%M:%S"),
                                    "size_kb":round(os.path.getsize(fpath)/1024,2)})
                    if len(results) >= limit:
                        return results
            except Exception:
                continue
    return results

def get_logged_in_users():
    try:
        return [{"name":u.name,"terminal":u.terminal,"host":u.host,
                 "started":datetime.datetime.fromtimestamp(u.started).strftime("%Y-%m-%d %H:%M:%S")}
                for u in psutil.users()]
    except Exception:
        return []

def run():
    print("[*] Running OS Forensics...")
    os_info      = get_os_info()
    users        = get_user_accounts()
    startup      = get_startup_entries()
    recent_files = get_recently_modified_files()
    software     = get_installed_software()
    logged_in    = get_logged_in_users()
    print(f"[+] OS              : {os_info['system']} {os_info['release']}")
    print(f"[+] User accounts   : {len(users)}")
    print(f"[+] Startup entries : {len(startup)}")
    print(f"[+] Recent files    : {len(recent_files)}")
    print(f"[+] Software listed : {len(software)}")
    return {
        "module":"OS Forensics",
        "timestamp":datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "os_info":os_info,"user_accounts":users,"startup_entries":startup,
        "recently_modified_files":recent_files,"installed_software":software,
        "logged_in_users":logged_in,
    }
