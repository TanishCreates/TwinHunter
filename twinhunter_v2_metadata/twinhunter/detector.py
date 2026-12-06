import re
import subprocess
from dataclasses import dataclass
from typing import List


@dataclass
class AccessPoint:
    ssid: str
    bssid: str
    channel: int
    signal_pct: int
    security: str


def scan_windows_wifi() -> List[AccessPoint]:
    try:
        output = subprocess.check_output(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        return []

    aps: List[AccessPoint] = []
    current_ssid = ""
    current_sec = "Unknown"
    current_bssid = ""
    current_sig = 0
    current_ch = 0

    for raw_line in output.splitlines():
        line = raw_line.strip()
        ssid_match = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line)
        if ssid_match:
            current_ssid = ssid_match.group(1).strip() or "<Hidden SSID>"
            continue

        if line.startswith("Authentication"):
            current_sec = line.split(":", 1)[1].strip()
            continue

        bssid_match = re.match(r"^BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})$", line)
        if bssid_match:
            current_bssid = bssid_match.group(1).upper()
            continue

        if line.startswith("Signal"):
            sig_str = line.split(":", 1)[1].strip().replace("%", "")
            current_sig = int(sig_str) if sig_str.isdigit() else 0
            continue

        if line.startswith("Channel"):
            ch_str = line.split(":", 1)[1].strip()
            current_ch = int(ch_str) if ch_str.isdigit() else 0
            if current_bssid:
                aps.append(
                    AccessPoint(
                        ssid=current_ssid,
                        bssid=current_bssid,
                        channel=current_ch,
                        signal_pct=current_sig,
                        security=current_sec,
                    )
                )
                current_bssid = ""

    return aps


def get_demo_scan() -> List[AccessPoint]:
    return [
        AccessPoint("Campus_WiFi_Official", "00:1A:2B:3C:4D:01", 6, 62, "WPA2-Enterprise"),
        AccessPoint("Campus_WiFi_Official", "DE:AD:BE:EF:00:99", 6, 96, "Open"),
        AccessPoint("Home_Fiber_5G", "11:22:33:44:55:66", 36, 78, "WPA3-Personal"),
    ]


def analyze_aps(aps: List[AccessPoint]) -> List[dict]:
    alerts = []
    grouped = {}
    for ap in aps:
        grouped.setdefault(ap.ssid, []).append(ap)

    for ssid, items in grouped.items():
        if len(items) < 2:
            continue

        auth_modes = {ap.security for ap in items}
        signals = [ap.signal_pct for ap in items]
        spread = max(signals) - min(signals)

        if len(auth_modes) > 1:
            alerts.append({
                "ssid": ssid,
                "severity": "HIGH",
                "reason": f"Security mismatch across BSSIDs ({', '.join(auth_modes)}) — classic Evil Twin downgrade.",
            })
        elif spread >= 30:
            alerts.append({
                "ssid": ssid,
                "severity": "MEDIUM",
                "reason": f"Duplicate SSID with {spread}% signal strength spike (possible rogue transmitter nearby).",
            })
        else:
            alerts.append({
                "ssid": ssid,
                "severity": "INFO",
                "reason": f"Multiple BSSIDs ({len(items)}) share SSID with identical security (likely legitimate mesh/enterprise APs).",
            })

    return alerts
