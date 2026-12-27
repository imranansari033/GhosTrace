import urllib.request
import urllib.error
import json
import time


VT_API_URL = "https://www.virustotal.com/api/v3/files/{}"


def check_hash(file_hash: str, api_key: str) -> dict:
    if not api_key or api_key == "YOUR_VT_API_KEY":
        return {"status": "no_api_key", "hash": file_hash}

    url = VT_API_URL.format(file_hash)
    req = urllib.request.Request(url, headers={"x-apikey": api_key})

    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())

        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious   = stats.get("malicious",   0)
        suspicious  = stats.get("suspicious",  0)
        undetected  = stats.get("undetected",  0)
        harmless    = stats.get("harmless",    0)
        total       = malicious + suspicious + undetected + harmless

        results_detail = data.get("data",{}).get("attributes",{}).get("last_analysis_results",{})
        detections = [
            {"engine": engine, "result": info.get("result",""), "category": info.get("category","")}
            for engine, info in results_detail.items()
            if info.get("category") in ("malicious","suspicious")
        ]

        return {
            "status":        "found",
            "hash":          file_hash,
            "malicious":     malicious,
            "suspicious":    suspicious,
            "undetected":    undetected,
            "total_engines": total,
            "detection_rate":f"{malicious}/{total}" if total else "0/0",
            "verdict":       "MALICIOUS"   if malicious > 0  else
                             "SUSPICIOUS"  if suspicious > 0  else
                             "CLEAN",
            "detections":    detections[:10],
            "vt_link":       f"https://www.virustotal.com/gui/file/{file_hash}",
        }

    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"status": "not_found", "hash": file_hash,
                    "verdict": "UNKNOWN", "note": "Hash not in VT database"}
        elif e.code == 429:
            return {"status": "rate_limited", "hash": file_hash,
                    "verdict": "UNKNOWN", "note": "VT rate limit hit (4 req/min on free tier)"}
        else:
            return {"status": "error", "hash": file_hash, "error": str(e)}
    except Exception as e:
        return {"status": "error", "hash": file_hash, "error": str(e)}


def check_hashes_bulk(hashes: list, api_key: str, delay: float = 15.0) -> list:
    """
    Check multiple hashes against VT.
    delay: seconds between requests (free API = 4 req/min = 15s delay).
    """
    results = []
    for i, h in enumerate(hashes):
        result = check_hash(h, api_key)
        results.append(result)
        if i < len(hashes) - 1:
            time.sleep(delay)
    return results


def scan_suspicious_files(suspicious_files: list, api_key: str, max_files: int = 10) -> list:
    """
    Takes list of suspicious file dicts (with 'md5' and 'sha256' keys).
    Returns VT results for each.
    """
    if not api_key or api_key == "YOUR_VT_API_KEY":
        return [{"status": "no_api_key",
                 "note": "Add your VirusTotal API key in settings to enable hash checking."}]

    results = []
    files_to_check = suspicious_files[:max_files]

    for i, f in enumerate(files_to_check):
        sha256 = f.get("sha256","")
        md5    = f.get("md5","")
        path   = f.get("path","unknown")

        # Prefer SHA256, fallback to MD5
        hash_to_check = sha256 if sha256 and sha256 != "ERROR" else md5

        if not hash_to_check or hash_to_check == "ERROR":
            results.append({"status":"skipped","path":path,"reason":"No valid hash"})
            continue

        print(f"[VT] Checking {i+1}/{len(files_to_check)}: {path[-40:]}")
        result = check_hash(hash_to_check, api_key)
        result["file_path"] = path
        result["file_name"] = f.get("name","")
        results.append(result)

        # Rate limit: free VT API = 4 requests/min
        if i < len(files_to_check) - 1:
            time.sleep(15)

    return results
