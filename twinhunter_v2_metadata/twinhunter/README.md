# TWINHUNTER — Wi-Fi Evil Twin Attack Simulation & Detection Toolkit

## Overview
A B.Tech CSE cybersecurity project demonstrating:
1. **Defensive Detection (`--defend`)**: Scans surrounding Wi-Fi BSSIDs, channels, signal levels, and authentication types on Windows 11 to flag Evil Twin anomalies (duplicate SSIDs with security downgrades or signal spikes).
2. **Metadata Observation (`--sim` / `--live`)**: Shows what an Access Point operator can see (MAC address, assigned local IP, DNS queries, TLS SNI hostnames) versus what remains protected by HTTPS encryption.

## Setup (Windows 11)
1. Install Python dependencies:
   ```cmd
   pip install -r requirements.txt
   ```
2. *(Optional for `--live` packet sniffing)* Install **Npcap** (https://npcap.com/) with WinPcap API-compatible mode enabled, turn on **Windows 11 Mobile Hotspot**, and connect your own test phone.

## Demo Commands
- **Run Defensive Scanner (Real Nearby Wi-Fi):**
  ```cmd
  python main.py --defend
  ```
- **Run Defensive Scanner (Simulated Evil Twin Alert):**
  ```cmd
  python main.py --defend --demo
  ```
- **Run Live Dashboard (Reliable Demo Simulation):**
  ```cmd
  python main.py --sim
  ```
  *(Press `Ctrl+C` during the dashboard to run `query devices`, `query events`, or `report`)*
