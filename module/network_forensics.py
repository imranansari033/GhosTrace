import socket, datetime, platform, subprocess, psutil

def get_active_connections():
    connections = []
    for conn in psutil.net_connections(kind="inet"):
        try:
            connections.append({
                "pid":conn.pid,
                "process":psutil.Process(conn.pid).name() if conn.pid else "N/A",
                "type":"TCP" if conn.type.name=="SOCK_STREAM" else "UDP",
                "local_ip":conn.laddr.ip if conn.laddr else "N/A",
                "local_port":conn.laddr.port if conn.laddr else 0,
                "remote_ip":conn.raddr.ip if conn.raddr else "N/A",
                "remote_port":conn.raddr.port if conn.raddr else 0,
                "status":conn.status,
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied): continue
    return connections

def get_listening_ports():
    listening = []
    for conn in psutil.net_connections(kind="inet"):
        if conn.status == psutil.CONN_LISTEN:
            try:
                listening.append({
                    "port":conn.laddr.port,"ip":conn.laddr.ip,"pid":conn.pid,
                    "process":psutil.Process(conn.pid).name() if conn.pid else "N/A",
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied): continue
    return listening

def get_network_interfaces():
    interfaces=[];addrs=psutil.net_if_addrs();stats=psutil.net_if_stats()
    for name,addr_list in addrs.items():
        iface={"interface":name,"is_up":stats[name].isup if name in stats else False,
               "speed_mbps":stats[name].speed if name in stats else 0,"addresses":[]}
        for addr in addr_list:
            iface["addresses"].append({
                "family":str(addr.family).replace("AddressFamily.",""),
                "address":addr.address,"netmask":addr.netmask,"broadcast":addr.broadcast})
        interfaces.append(iface)
    return interfaces

def get_network_io():
    io=psutil.net_io_counters(pernic=True)
    return {iface:{"bytes_sent":s.bytes_sent,"bytes_recv":s.bytes_recv,
                   "packets_sent":s.packets_sent,"packets_recv":s.packets_recv,
                   "errors_in":s.errin,"errors_out":s.errout}
            for iface,s in io.items()}

def get_arp_table():
    arp=[];system=platform.system()
    try:
        if system=="Windows":
            result=subprocess.check_output(["arp","-a"],text=True,stderr=subprocess.DEVNULL)
            for line in result.splitlines():
                parts=line.split()
                if len(parts)==3 and parts[1].count("-")==5:
                    arp.append({"ip":parts[0],"mac":parts[1],"type":parts[2]})
        else:
            result=subprocess.check_output(["arp","-n"],text=True,stderr=subprocess.DEVNULL)
            for line in result.splitlines()[1:]:
                parts=line.split()
                if len(parts)>=3:
                    arp.append({"ip":parts[0],"mac":parts[2] if len(parts)>2 else "N/A","interface":parts[-1]})
    except Exception as e: arp.append({"error":str(e)})
    return arp

def get_dns_cache():
    dns=[];system=platform.system()
    if system=="Windows":
        try:
            result=subprocess.check_output(["ipconfig","/displaydns"],text=True,stderr=subprocess.DEVNULL)
            current={}
            for line in result.splitlines():
                line=line.strip()
                if "Record Name" in line: current={"name":line.split(":")[-1].strip()}
                elif "Record Type" in line: current["type"]=line.split(":")[-1].strip()
                elif "Data" in line and current:
                    current["data"]=line.split(":")[-1].strip();dns.append(current);current={}
        except Exception as e: dns.append({"error":str(e)})
    else:
        dns.append({"note":"DNS cache not natively accessible on Linux/macOS"})
        try:
            with open("/etc/hosts") as f:
                for line in f:
                    line=line.strip()
                    if line and not line.startswith("#"):
                        parts=line.split()
                        if len(parts)>=2:
                            dns.append({"ip":parts[0],"hostname":parts[1],"source":"/etc/hosts"})
        except Exception: pass
    return dns

def get_routing_table():
    routes=[];system=platform.system()
    try:
        if system=="Windows":
            result=subprocess.check_output(["route","print"],text=True,stderr=subprocess.DEVNULL)
            in_ipv4=False
            for line in result.splitlines():
                if "IPv4 Route Table" in line: in_ipv4=True
                if in_ipv4:
                    parts=line.split()
                    if len(parts)==5:
                        try:
                            socket.inet_aton(parts[0])
                            routes.append({"network":parts[0],"netmask":parts[1],
                                           "gateway":parts[2],"interface":parts[3],"metric":parts[4]})
                        except socket.error: continue
        else:
            result=subprocess.check_output(["netstat","-rn"],text=True,stderr=subprocess.DEVNULL)
            for line in result.splitlines()[2:]:
                parts=line.split()
                if len(parts)>=4:
                    routes.append({"destination":parts[0],"gateway":parts[1],
                                   "flags":parts[2],"interface":parts[-1]})
    except Exception as e: routes.append({"error":str(e)})
    return routes

def capture_packets(interface=None, count=50, timeout=10):
    try:
        from scapy.all import sniff, IP, TCP, UDP, ICMP
        captured=[]
        def process_packet(pkt):
            entry={"timestamp":datetime.datetime.now().strftime("%H:%M:%S.%f"),
                   "protocol":"OTHER","src":"N/A","dst":"N/A","length":len(pkt),"info":""}
            if pkt.haslayer(IP):
                entry["src"]=pkt[IP].src;entry["dst"]=pkt[IP].dst
                if pkt.haslayer(TCP):
                    entry["protocol"]="TCP"
                    entry["info"]=f"sport={pkt[TCP].sport} dport={pkt[TCP].dport} flags={pkt[TCP].flags}"
                elif pkt.haslayer(UDP):
                    entry["protocol"]="UDP"
                    entry["info"]=f"sport={pkt[UDP].sport} dport={pkt[UDP].dport}"
                elif pkt.haslayer(ICMP):
                    entry["protocol"]="ICMP";entry["info"]=f"type={pkt[ICMP].type}"
            captured.append(entry)
        kwargs={"prn":process_packet,"count":count,"timeout":timeout,"store":False}
        if interface: kwargs["iface"]=interface
        sniff(**kwargs)
        return {"status":"success","packets":captured,"count":len(captured)}
    except ImportError: return {"status":"skipped","reason":"scapy not installed","packets":[]}
    except PermissionError: return {"status":"permission_denied","reason":"Requires root/admin","packets":[]}
    except Exception as e: return {"status":"error","reason":str(e),"packets":[]}

def run(capture=False, interface=None):
    print("[*] Running Network Forensics...")
    connections=get_active_connections();listening=get_listening_ports()
    interfaces=get_network_interfaces();io_stats=get_network_io()
    arp=get_arp_table();dns=get_dns_cache();routes=get_routing_table()
    packet_data={"status":"skipped","reason":"capture=False","packets":[]}
    if capture:
        print("[*] Capturing packets (10s)...")
        packet_data=capture_packets(interface=interface)
    print(f"[+] Connections     : {len(connections)}")
    print(f"[+] Listening ports : {len(listening)}")
    print(f"[+] Interfaces      : {len(interfaces)}")
    print(f"[+] ARP entries     : {len(arp)}")
    return {
        "module":"Network Forensics",
        "timestamp":datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "active_connections":connections,"listening_ports":listening,
        "network_interfaces":interfaces,"network_io":io_stats,
        "arp_table":arp,"dns_cache":dns,"routing_table":routes,"packet_capture":packet_data,
    }
