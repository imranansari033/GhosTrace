import sys, os, datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from module import ram_forensics, os_forensics, disk_forensics, network_forensics
from module.timeline import build_timeline, get_timeline_summary


def run_all(modules=None, scan_path=None, packet_capture=False,
            interface=None, vt_api_key=None):

    if modules is None:
        modules = ["ram","os","disk","network"]

    print("=" * 55)
    print("   GhostTrace v2 — Digital Forensics Tool")
    print(f"   {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 55)

    results = {
        "scan_start":  datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "modules_run": modules,
    }

    if "ram" in modules:
        try:    results["ram"]     = ram_forensics.run()
        except Exception as e: results["ram"] = {"error":str(e)}

    if "os" in modules:
        try:    results["os"]      = os_forensics.run()
        except Exception as e: results["os"]  = {"error":str(e)}

    if "disk" in modules:
        try:    results["disk"]    = disk_forensics.run(scan_path=scan_path)
        except Exception as e: results["disk"] = {"error":str(e)}

    if "network" in modules:
        try:    results["network"] = network_forensics.run(
                    capture=packet_capture, interface=interface)
        except Exception as e: results["network"] = {"error":str(e)}

    # ── VirusTotal check
    if vt_api_key and vt_api_key != "YOUR_VT_API_KEY":
        try:
            from module.virustotal import scan_suspicious_files
            sus_files = results.get("disk",{}).get("suspicious_extension_files",[])
            if sus_files:
                print(f"[*] Running VirusTotal check on {min(len(sus_files),10)} files...")
                results["virustotal"] = scan_suspicious_files(sus_files, vt_api_key)
            else:
                results["virustotal"] = []
        except Exception as e:
            results["virustotal"] = [{"error":str(e)}]
    else:
        results["virustotal"] = []

    # ── Build timeline
    print("[*] Building event timeline...")
    results["timeline"]         = build_timeline(results)
    results["timeline_summary"] = get_timeline_summary(results["timeline"])

    results["scan_end"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    ts = results["timeline_summary"]
    print("=" * 55)
    print(f"   Scan Complete")
    print(f"   Timeline: {ts['CRITICAL']} Critical | {ts['HIGH']} High | {ts['MEDIUM']} Medium | {ts['INFO']} Info")
    print("=" * 55)

    return results
