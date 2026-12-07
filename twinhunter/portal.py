import socket
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from db import upsert_device, log_domain_event
from sniffer import lookup_vendor, parse_user_agent

PORTAL_PORT = 80
HOTSPOT_IP = "192.168.137.1"
FW_RULE_NAME = "DepCheck_Captive_Portal_Hold"

LOGIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sign in to Wi-Fi Network — DepCheck Lab</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; max-width: 400px; width: 100%; padding: 28px; box-shadow: 0 10px 25px rgba(0,0,0,0.45); }
  .badge { display: inline-block; background: #f59e0b; color: #0f172a; font-weight: 700; font-size: 11px; padding: 4px 8px; border-radius: 4px; text-transform: uppercase; margin-bottom: 12px; }
  h2 { margin: 0 0 8px; font-size: 20px; }
  p { color: #94a3b8; font-size: 14px; line-height: 1.5; margin-bottom: 20px; }
  label { display: block; font-size: 13px; color: #cbd5e1; margin-bottom: 6px; }
  input { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #fff; margin-bottom: 14px; font-size: 14px; }
  button { width: 100%; padding: 12px; background: #22c55e; color: #052e16; font-weight: 700; border: none; border-radius: 8px; font-size: 15px; cursor: pointer; }
  .note { font-size: 12px; color: #64748b; margin-top: 14px; text-align: center; }
</style>
</head>
<body>
  <div class="card">
    <span class="badge">DepCheck Lab Demo • Security Awareness</span>
    <h2>Sign in to Wi-Fi Network</h2>
    <p>Network verification required. Enter a <strong>demo email / student ID</strong> and a <strong>dummy password</strong> to continue.</p>
    <form method="POST" action="/verify">
      <label>Demo Email / Student ID</label>
      <input type="text" name="demo_id" placeholder="e.g. demo.student@test.lab" required>
      <label>Dummy Password (Do NOT enter real passwords)</label>
      <input type="password" name="demo_pass" placeholder="Enter any dummy text" required>
      <input type="hidden" name="screen_info" id="screen_info" value="Unknown">
      <button type="submit">Sign In & Connect</button>
    </form>
    <div class="note">MDC-CS-301 Cyber Security Lab Simulation • Passwords are masked immediately.</div>
  </div>
  <script>
    document.getElementById('screen_info').value = screen.width + 'x' + screen.height + ' | ' + Intl.DateTimeFormat().resolvedOptions().timeZone;
  </script>
</body>
</html>
"""

WARNING_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Caution Report — DepCheck Security Alert</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #1a0505; color: #fef2f2; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }}
  .card {{ background: #2b0909; border: 2px solid #ef4444; border-radius: 12px; max-width: 440px; width: 100%; padding: 28px; }}
  h2 {{ color: #f87171; margin-top: 0; }}
  .box {{ background: #140303; border: 1px solid #7f1d1d; border-radius: 8px; padding: 14px; font-family: monospace; font-size: 13px; margin: 16px 0; line-height: 1.6; }}
  .tip {{ color: #86efac; font-size: 14px; line-height: 1.5; }}
</style>
</head>
<body>
  <div class="card">
    <h2>⚠️ CAUTION: See How Quickly You Gave Away Your Information!</h2>
    <p>You just tapped a Wi-Fi network, saw "Sign in to network", and submitted your details. In a real Evil Twin attack, the attacker immediately captured:</p>
    <div class="box">
      <strong>Submitted ID:</strong> {demo_id}<br>
      <strong>Password Entered:</strong> {masked_pass} (intercepted in plaintext!)<br>
      <strong>Device IP:</strong> {client_ip}<br>
      <strong>OS / Browser:</strong> {os_browser}<br>
      <strong>Screen & Timezone:</strong> {screen_info}
    </div>
    <p class="tip"><strong>Please Do Not Trust Unknown Wi-Fi Sign-In Popups:</strong> Always verify WPA2/WPA3 security, turn off Wi-Fi auto-connect, never type real email or college passwords into unexpected Wi-Fi popups, and enable Multi-Factor Authentication (MFA).</p>
  </div>
</body>
</html>
"""


def _set_portal_firewall_hold(enable: bool):
    """
    Blocks Windows ICS from forwarding hotspot client DNS/HTTPS to the real internet
    while the captive portal is active, forcing Android/iOS/Windows to show 'Sign in to network'.
    """
    subprocess.run(
        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={FW_RULE_NAME}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if enable:
        # Block forwarded internet traffic from hotspot clients (192.168.137.2 - .254)
        # while still allowing them to reach the local portal at 192.168.137.1!
        subprocess.run(
            [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={FW_RULE_NAME}",
                "dir=in",
                "action=block",
                "remoteip=192.168.137.2-192.168.137.254",
                "localip=0.0.0.0-192.168.136.255,192.168.137.2-255.255.255.255",
                "enable=yes",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def _build_dns_redirect_response(query_data: bytes, redirect_ip: str) -> bytes:
    """Builds a minimal DNS A-record response pointing any domain to 192.168.137.1."""
    if len(query_data) < 12:
        return b""
    tid = query_data[:2]
    flags = b"\x81\x80"  # Standard query response, No error
    qdcount = query_data[4:6]
    ancount = qdcount
    nscount = b"\x00\x00"
    arcount = b"\x00\x00"

    # Find end of question section
    idx = 12
    while idx < len(query_data) and query_data[idx] != 0:
        idx += 1 + query_data[idx]
    idx += 5  # null byte + QTYPE (2) + QCLASS (2)
    question = query_data[12:idx]

    ip_bytes = socket.inet_aton(redirect_ip)
    answer = (
        b"\xc0\x0c"          # Pointer to domain name at offset 12
        + b"\x00\x01"        # TYPE A
        + b"\x00\x01"        # CLASS IN
        + b"\x00\x00\x00\x0a"  # TTL 10 seconds
        + b"\x00\x04"        # RDLENGTH 4
        + ip_bytes
    )
    return tid + flags + qdcount + ancount + nscount + arcount + question + answer


def _local_dns_server(stop_event: threading.Event):
    """Binds UDP port 53 on 192.168.137.1 so all client DNS queries resolve to the local portal."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(1.0)
    try:
        sock.bind((HOTSPOT_IP, 53))
    except OSError:
        sock.close()
        return

    while not stop_event.is_set():
        try:
            data, addr = sock.recvfrom(512)
            resp = _build_dns_redirect_response(data, HOTSPOT_IP)
            if resp:
                sock.sendto(resp, addr)
        except socket.timeout:
            continue
        except Exception:
            break
    sock.close()


def _resolve_mac_from_arp(ip: str) -> str:
    try:
        out = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == ip:
                return parts[1].replace("-", ":").upper()
    except Exception:
        pass
    return f"PORTAL-{ip}"


class CaptivePortalHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        # Android (/generate_204), iOS (/hotspot-detect.html), Windows (/connecttest.txt)
        # Returning 302 Found forces the phone OS to show "Sign in to Wi-Fi network" immediately!
        if self.path not in ("/login", "/verify"):
            self.send_response(302)
            self.send_header("Location", f"http://{HOTSPOT_IP}/login")
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.end_headers()
        self.wfile.write(LOGIN_HTML.encode("utf-8"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="ignore")
        params = parse_qs(body)

        demo_id = params.get("demo_id", ["Anonymous"])[0][:60]
        raw_pass = params.get("demo_pass", [""])[0]
        screen_info = params.get("screen_info", ["Unknown"])[0][:60]
        masked_pass = "•" * min(len(raw_pass), 12) if raw_pass else "(empty)"

        client_ip = self.client_address[0]
        mac = _resolve_mac_from_arp(client_ip)
        ua = self.headers.get("User-Agent", "")
        os_browser = parse_user_agent(ua)

        upsert_device(
            mac=mac,
            vendor=lookup_vendor(mac),
            ip=client_ip,
            device_name=demo_id,
            os_browser=os_browser,
            activity="Submitted Captive Portal",
            status="ONLINE",
        )
        log_domain_event(
            mac=mac,
            app_name="CAPTIVE PORTAL",
            domain=f"Signed In: '{demo_id}' | Caution Warning Shown ({screen_info})",
            source_type="HTTP_PAGE",
        )

        response_html = WARNING_HTML_TEMPLATE.format(
            demo_id=demo_id.replace("<", "&lt;"),
            masked_pass=masked_pass,
            client_ip=client_ip,
            os_browser=os_browser,
            screen_info=screen_info.replace("<", "&lt;"),
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(response_html.encode("utf-8"))


class ManagedPortalServer(HTTPServer):
    def shutdown(self):
        _set_portal_firewall_hold(False)
        super().shutdown()


def start_captive_portal() -> tuple[HTTPServer, threading.Event, str]:
    stop_dns = threading.Event()
    _set_portal_firewall_hold(True)

    # Start local DNS responder on 192.168.137.1:53
    threading.Thread(target=_local_dns_server, args=(stop_dns,), daemon=True).start()

    port = PORTAL_PORT
    try:
        server = ManagedPortalServer(("0.0.0.0", port), CaptivePortalHandler)
    except OSError:
        port = 8080
        server = ManagedPortalServer(("0.0.0.0", port), CaptivePortalHandler)

    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, stop_dns, f"http://{HOTSPOT_IP}:{port}" if port != 80 else f"http://{HOTSPOT_IP}/login"