import re
import subprocess
import threading
import time
from db import upsert_device, mark_offline_devices, log_domain_event

try:
    from scapy.all import sniff, Ether, IP, UDP, TCP, Raw, DNS, DNSQR, DHCP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

OUI_VENDORS = {
    "AA:BB:CC": "Apple, Inc.",
    "3C:22:FB": "Apple, Inc.",
    "AC:BC:32": "Apple, Inc.",
    "F4:F5:D8": "Google, Inc.",
    "28:6C:07": "Xiaomi Communications",
    "DC:A6:32": "Raspberry Pi / Linux",
    "B8:27:EB": "Raspberry Pi",
    "50:02:91": "Espressif / IoT",
}

APP_RULES = [
    (("googlevideo.com", "youtube.com", "youtu.be", "ytimg.com"), ("YouTube", "Watching Video")),
    (("netflix.com", "nflxvideo.net", "hotstar.com", "primevideo.com"), ("Streaming Video", "Watching Video")),
    (("instagram.com", "cdninstagram.com"), ("Instagram", "Social / Reels")),
    (("whatsapp.net", "whatsapp.com"), ("WhatsApp", "Chatting / Calling")),
    (("facebook.com", "fbcdn.net", "messenger.com"), ("Facebook / Messenger", "Social / Chatting")),
    (("snapchat.com", "sc-cdn.net"), ("Snapchat", "Chatting / Snaps")),
    (("zoom.us", "discord.com", "discordapp.com", "teams.microsoft.com"), ("Voice / Video Call", "On a Call")),
    (("google.com", "googleapis.com", "gstatic.com"), ("Google Services", "Searching / Browsing")),
    (("github.com", "stackoverflow.com", "chatgpt.com", "openai.com"), ("Developer / AI", "Research / Browsing")),
    (("apple.com", "icloud.com", "captive.apple.com"), ("Apple System", "Background Sync")),
]

_traffic_bytes = {}
_mac_to_ip = {}


def lookup_vendor(mac: str) -> str:
    prefix = mac.upper()[:8]
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    if mac.upper()[1] in ("2", "6", "A", "E"):
        return "Mobile (Randomized MAC)"
    return "Wi-Fi Client Device"


def classify_domain(domain: str) -> tuple[str, str]:
    d = domain.lower()
    for suffixes, result in APP_RULES:
        if any(d == s or d.endswith("." + s) for s in suffixes):
            return result
    return ("Web / App", "Browsing")


def parse_user_agent(ua: str) -> str:
    os_name = "Unknown OS"
    browser = ""
    if "iPhone" in ua or "iPad" in ua:
        os_name = "iOS"
    elif "Android" in ua:
        m = re.search(r"Android\s+([\d.]+)", ua)
        os_name = f"Android {m.group(1)}" if m else "Android"
    elif "Windows NT" in ua:
        os_name = "Windows"
    elif "Mac OS X" in ua:
        os_name = "macOS"

    if "Edg/" in ua:
        browser = "Edge"
    elif "Chrome/" in ua and "Safari/" in ua:
        browser = "Chrome"
    elif "Firefox/" in ua:
        browser = "Firefox"
    elif "Safari/" in ua and "Chrome/" not in ua:
        browser = "Safari"

    if os_name != "Unknown OS" and browser:
        return f"{os_name} / {browser}"
    return os_name


def _extract_tls_sni(payload: bytes) -> str:
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return ""
        idx = 43
        session_id_len = payload[idx]
        idx += 1 + session_id_len
        cipher_len = int.from_bytes(payload[idx:idx + 2], "big")
        idx += 2 + cipher_len
        comp_len = payload[idx]
        idx += 1 + comp_len
        ext_total_len = int.from_bytes(payload[idx:idx + 2], "big")
        idx += 2
        end = idx + ext_total_len

        while idx + 4 <= end and idx + 4 <= len(payload):
            ext_type = int.from_bytes(payload[idx:idx + 2], "big")
            ext_len = int.from_bytes(payload[idx + 2:idx + 4], "big")
            idx += 4
            if ext_type == 0x0000 and idx + ext_len <= len(payload):
                name_len = int.from_bytes(payload[idx + 3:idx + 5], "big")
                return payload[idx + 5:idx + 5 + name_len].decode("utf-8", errors="ignore")
            idx += ext_len
    except Exception:
        pass
    return ""


def _arp_and_bandwidth_watcher(stop_event: threading.Event):
    """
    1. Polls Windows ARP table to detect newly joined and disconnected (LEFT) devices.
    2. Evaluates rolling 3-second byte volume to infer heavy video streaming or calls.
    """
    while not stop_event.is_set():
        active_ips = set()
        try:
            out = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL)
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[0].startswith("192.168.137."):
                    ip = parts[0]
                    if ip.endswith(".1") or ip.endswith(".255"):
                        continue
                    mac = parts[1].replace("-", ":").upper()
                    if len(mac) == 17:
                        active_ips.add(ip)
                        _mac_to_ip[mac] = ip
                        byte_count = _traffic_bytes.pop(mac, 0)
                        activity = "Idle / Connected"
                        if byte_count > 450_000:
                            activity = "Heavy Streaming / Download"
                        elif byte_count > 90_000:
                            activity = "Active Browsing / Call"
                        upsert_device(mac, lookup_vendor(mac), ip, activity=activity, status="ONLINE")
            mark_offline_devices(active_ips)
        except Exception:
            pass
        time.sleep(2.5)


def _process_packet(pkt):
    if not (pkt.haslayer(Ether) and pkt.haslayer(IP)):
        return

    src_mac = pkt[Ether].src.upper()
    dst_mac = pkt[Ether].dst.upper()
    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    pkt_len = len(pkt)

    # Track traffic volume for hotspot clients (both upload & download)
    client_mac = None
    client_ip = None
    if src_ip.startswith("192.168.137.") and not src_ip.endswith(".1"):
        client_mac, client_ip = src_mac, src_ip
    elif dst_ip.startswith("192.168.137.") and not dst_ip.endswith(".1"):
        client_mac, client_ip = dst_mac, dst_ip

    if client_mac:
        _traffic_bytes[client_mac] = _traffic_bytes.get(client_mac, 0) + pkt_len
        _mac_to_ip[client_mac] = client_ip

    # 1. DHCP Hostname Extraction (e.g., "Rahuls-iPhone", "Galaxy-S24")
    if pkt.haslayer(DHCP):
        hostname = "Unknown Device"
        vendor_hint = "Unknown OS"
        for opt in pkt[DHCP].options:
            if isinstance(opt, tuple):
                if opt[0] == "hostname" and opt[1]:
                    hostname = opt[1].decode("utf-8", errors="ignore") if isinstance(opt[1], bytes) else str(opt[1])
                elif opt[0] == "vendor_class_id" and opt[1]:
                    vc = opt[1].decode("utf-8", errors="ignore") if isinstance(opt[1], bytes) else str(opt[1])
                    if "android" in vc.lower():
                        vendor_hint = "Android"
                    elif "msft" in vc.lower():
                        vendor_hint = "Windows"
        if hostname != "Unknown Device":
            ip_addr = _mac_to_ip.get(src_mac, "192.168.137.x")
            upsert_device(src_mac, lookup_vendor(src_mac), ip_addr, device_name=hostname, os_browser=vendor_hint)
        return

    # 2. mDNS Device Name Announcement (UDP 5353)
    if pkt.haslayer(UDP) and pkt[UDP].dport == 5353 and pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
        if qname.endswith(".local") and not qname.startswith("_"):
            friendly = qname.replace(".local", "")
            ip_addr = _mac_to_ip.get(src_mac, src_ip)
            upsert_device(src_mac, lookup_vendor(src_mac), ip_addr, device_name=friendly)

    # 3. Standard DNS Query Metadata
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0 and pkt.haslayer(UDP) and pkt[UDP].dport == 53:
        qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
        if qname and not qname.endswith(".local"):
            app_name, activity = classify_domain(qname)
            log_domain_event(src_mac, app_name, qname, "DNS")
            ip_addr = _mac_to_ip.get(src_mac, src_ip)
            upsert_device(src_mac, lookup_vendor(src_mac), ip_addr, activity=activity)

    # 4. TLS SNI Hostname Metadata (Encrypted HTTPS - domain only)
    elif pkt.haslayer(TCP) and pkt.haslayer(Raw) and pkt[TCP].dport == 443:
        sni = _extract_tls_sni(bytes(pkt[Raw].load))
        if sni:
            app_name, activity = classify_domain(sni)
            log_domain_event(src_mac, app_name, sni, "TLS_SNI")
            ip_addr = _mac_to_ip.get(src_mac, src_ip)
            upsert_device(src_mac, lookup_vendor(src_mac), ip_addr, activity=activity)

    # 5. Unencrypted Plaintext HTTP Inspection (Port 80 - full URL & User-Agent!)
    elif pkt.haslayer(TCP) and pkt.haslayer(Raw) and pkt[TCP].dport == 80:
        try:
            text = bytes(pkt[Raw].load).decode("utf-8", errors="ignore")
            if text.startswith(("GET ", "POST ")):
                lines = text.splitlines()
                req_path = lines[0].split(" ")[1] if len(lines[0].split(" ")) > 1 else "/"
                host = ""
                ua = ""
                for ln in lines[1:]:
                    if ln.lower().startswith("host:"):
                        host = ln.split(":", 1)[1].strip()
                    elif ln.lower().startswith("user-agent:"):
                        ua = ln.split(":", 1)[1].strip()
                if host:
                    full_url = f"http://{host}{req_path}"
                    log_domain_event(src_mac, "INSECURE HTTP", full_url, "HTTP_PAGE")
                    os_info = parse_user_agent(ua) if ua else "Unknown OS"
                    ip_addr = _mac_to_ip.get(src_mac, src_ip)
                    upsert_device(src_mac, lookup_vendor(src_mac), ip_addr, os_browser=os_info, activity="Viewing HTTP Page")
        except Exception:
            pass


def start_live_observer() -> tuple[threading.Event, bool]:
    stop_event = threading.Event()
    threading.Thread(target=_arp_and_bandwidth_watcher, args=(stop_event,), daemon=True).start()

    sniffing_active = False
    if SCAPY_AVAILABLE:
        def _sniff_loop():
            try:
                sniff(
                    filter="udp port 53 or udp port 67 or udp port 68 or udp port 5353 or tcp port 80 or tcp port 443",
                    prn=_process_packet,
                    store=False,
                    stop_filter=lambda _: stop_event.is_set(),
                )
            except Exception:
                pass

        threading.Thread(target=_sniff_loop, daemon=True).start()
        sniffing_active = True

    return stop_event, sniffing_active
