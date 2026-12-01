import time
from scapy.all import sniff, ARP, IP, TCP
from collections import defaultdict

devices = {}
alerts = []
arp_table = {}
port_tracker = defaultdict(list)

def is_local(ip):
    return ip.startswith("192.168.") or ip.startswith("10.")

def add_alert(msg):
    full = time.strftime("%H:%M:%S") + " - " + msg
    if full not in alerts:
        alerts.append(full)
        print(full)

def get_company(mac):
    mac = mac.upper()
    if mac.startswith("5C:57"): return "Samsung / Mobile"
    if mac.startswith("0E:93"): return "Android Phone"
    if mac.startswith("DC:A6"): return "Raspberry Pi"
    return "Unknown Device"

def check_packet(pkt):
    try:
        if pkt.haslayer(ARP):
            ip = pkt[ARP].psrc; mac = pkt[ARP].hwsrc
            if not is_local(ip): return
            if ip in arp_table and arp_table[ip] != mac:
                add_alert(f"ARP SPOOFING! {ip} hack ho raha hai!")
            arp_table[ip] = mac
            if ip not in devices:
                add_alert(f"NEW DEVICE: {ip} ({mac}) - {get_company(mac)}")
                devices[ip] = {"mac": mac, "company": get_company(mac), "count": 1, "status": "Safe"}
            else:
                devices[ip]["count"] += 1
        if pkt.haslayer(IP):
            src = pkt[IP].src
            if not is_local(src): return
            if src not in devices:
                devices[src] = {"mac": "Unknown", "company": "Unknown", "count": 1, "status": "Checking..."}
            else:
                devices[src]["count"] += 1
            if pkt.haslayer(TCP):
                now = time.time()
                port_tracker[src].append((now, pkt[TCP].dport))
                recent = [p for t,p in port_tracker[src] if now-t < 10]
                if len(set(recent)) > 15:
                    add_alert(f"PORT SCAN ATTACK from {src} !")
                    devices[src]["status"] = "Suspicious"
                    port_tracker[src].clear()
    except: pass

def start_sniff():
    print("Detector Started...")
    sniff(prn=check_packet, store=False)