import os, hashlib, datetime, platform, pathlib, psutil

SUSPICIOUS_EXT = {".exe",".bat",".cmd",".ps1",".vbs",".js",".jar",
                  ".sh",".php",".asp",".aspx",".dll",".so",".pif",
                  ".scr",".com",".hta",".lnk"}
SKIP_DIRS = {"$Recycle.Bin","System Volume Information",
             "node_modules","__pycache__",".git"}

def get_disk_partitions():
    partitions = []
    for part in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(part.mountpoint)
            partitions.append({
                "device":part.device,"mountpoint":part.mountpoint,"fstype":part.fstype,
                "total_gb":round(usage.total/(1024**3),2),"used_gb":round(usage.used/(1024**3),2),
                "free_gb":round(usage.free/(1024**3),2),"percent_used":usage.percent,
            })
        except PermissionError:
            continue
    return partitions

def hash_file(filepath):
    md5    = hashlib.md5()
    sha256 = hashlib.sha256()
    try:
        with open(filepath,"rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                md5.update(chunk); sha256.update(chunk)
        return md5.hexdigest(), sha256.hexdigest()
    except Exception:
        return "ERROR","ERROR"

def _is_hidden_windows(filepath):
    if platform.system() != "Windows":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.kernel32.GetFileAttributesW(filepath) & 2)
    except Exception:
        return False

def scan_directory(directory, max_files=200):
    results   = []
    directory = os.path.expanduser(directory)
    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            if len(results) >= max_files: return results
            fpath = os.path.join(root, fname)
            ext   = pathlib.Path(fname).suffix.lower()
            try:
                stat      = os.stat(fpath)
                is_hidden = fname.startswith(".") or _is_hidden_windows(fpath)
                md5, sha256 = hash_file(fpath)
                results.append({
                    "path":fpath,"name":fname,"extension":ext,
                    "size_kb":round(stat.st_size/1024,2),
                    "created":datetime.datetime.fromtimestamp(stat.st_ctime).strftime("%Y-%m-%d %H:%M:%S"),
                    "modified":datetime.datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                    "accessed":datetime.datetime.fromtimestamp(stat.st_atime).strftime("%Y-%m-%d %H:%M:%S"),
                    "is_hidden":is_hidden,"is_suspicious_ext":ext in SUSPICIOUS_EXT,
                    "md5":md5,"sha256":sha256,
                })
            except Exception:
                continue
    return results

def find_large_files(directory, size_mb=50, limit=30):
    large=[];directory=os.path.expanduser(directory);threshold=size_mb*1024*1024
    for root,dirs,files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            fpath=os.path.join(root,fname)
            try:
                size=os.path.getsize(fpath)
                if size>=threshold:
                    large.append({"path":fpath,"size_mb":round(size/(1024*1024),2)})
                    if len(large)>=limit: return large
            except Exception: continue
    return large

def find_hidden_files(directory, limit=50):
    hidden=[];directory=os.path.expanduser(directory)
    for root,dirs,files in os.walk(directory):
        for fname in files:
            fpath=os.path.join(root,fname)
            if fname.startswith(".") or _is_hidden_windows(fpath):
                try:
                    hidden.append({"path":fpath,"size_kb":round(os.path.getsize(fpath)/1024,2)})
                    if len(hidden)>=limit: return hidden
                except Exception: continue
    return hidden

def get_temp_files():
    import tempfile
    tmp=tempfile.gettempdir();results=[]
    try:
        for f in os.listdir(tmp):
            fpath=os.path.join(tmp,f)
            if os.path.isfile(fpath):
                try:
                    results.append({"path":fpath,
                                    "size_kb":round(os.path.getsize(fpath)/1024,2),
                                    "modified":datetime.datetime.fromtimestamp(
                                        os.path.getmtime(fpath)).strftime("%Y-%m-%d %H:%M:%S")})
                except Exception: continue
    except PermissionError: pass
    return results

def run(scan_path=None):
    print("[*] Running Disk Forensics...")
    if scan_path is None: scan_path = os.path.expanduser("~")
    partitions      = get_disk_partitions()
    scanned_files   = scan_directory(scan_path)
    suspicious_files= [f for f in scanned_files if f["is_suspicious_ext"]]
    hidden_files    = find_hidden_files(scan_path)
    large_files     = find_large_files(scan_path)
    temp_files      = get_temp_files()
    print(f"[+] Partitions      : {len(partitions)}")
    print(f"[+] Files scanned   : {len(scanned_files)}")
    print(f"[!] Suspicious ext  : {len(suspicious_files)}")
    print(f"[!] Hidden files    : {len(hidden_files)}")
    print(f"[+] Large files     : {len(large_files)}")
    return {
        "module":"Disk Forensics",
        "timestamp":datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "scan_path":scan_path,"disk_partitions":partitions,
        "total_files_scanned":len(scanned_files),"scanned_files":scanned_files,
        "suspicious_extension_files":suspicious_files,"hidden_files":hidden_files,
        "large_files":large_files,"temp_directory_files":temp_files,
    }
