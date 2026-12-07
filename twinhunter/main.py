import os
import time
from datetime import datetime
from pathlib import Path
import pyfiglet

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.live import Live
from rich.layout import Layout
from rich.prompt import Prompt

from db import init_db, clear_db, fetch_all_devices, fetch_recent_events
from hotspot import start_windows_hotspot, stop_windows_hotspot
from detector import scan_windows_wifi, get_demo_scan, analyze_aps
from sniffer import start_live_observer
from simulator import start_simulation
from portal import start_captive_portal

console = Console()


def show_banner():
    os.system("cls" if os.name == "nt" else "clear")
    art = pyfiglet.figlet_format("DEPCHECK", font="slant")
    console.print(f"[bold green]{art}[/bold green]")
    console.print(
        Panel.fit(
            "[bold yellow]DEPCHECK — Evil Twin Wi-Fi Simulation, Captive Portal & Metadata Toolkit[/bold yellow]\n"
            "[dim]MDC-CS-301 Cyber Security • Tanish Saini (2025A1R124) • Educational Lab Use Only[/dim]",
            border_style="green",
        )
    )


def option_1_scan_wifi():
    console.print("\n[bold cyan][*] Scanning surrounding Wi-Fi Access Points...[/bold cyan]")
    aps = scan_windows_wifi()
    if not aps:
        console.print("[yellow][!] Windows Wi-Fi scan returned empty (is Wi-Fi turned on?). Showing sample scan.[/yellow]")
        aps = get_demo_scan()

    table = Table(title="Nearby Wi-Fi Networks & Properties", border_style="cyan", expand=True)
    table.add_column("SSID (Network Name)", style="bold white")
    table.add_column("BSSID (Router MAC)", style="cyan")
    table.add_column("Channel", style="yellow", justify="center")
    table.add_column("Signal", style="green", justify="center")
    table.add_column("Security / Auth", style="magenta")

    for ap in aps:
        table.add_row(ap.ssid, ap.bssid, str(ap.channel), f"{ap.signal_pct}%", ap.security)

    console.print(table)

    alerts = analyze_aps(aps)
    if alerts:
        for a in alerts:
            color = "red" if a["severity"] == "HIGH" else ("yellow" if a["severity"] == "MEDIUM" else "cyan")
            console.print(
                Panel(
                    f"[bold {color}][{a['severity']} ALERT] {a['ssid']}[/bold {color}]\n"
                    f"{a['reason']}\n"
                    f"[green]Protection Tip:[/green] Always verify network security type (WPA2/WPA3) and avoid auto-joining open networks.",
                    border_style=color,
                )
            )
    else:
        console.print("[bold green][+] No duplicate SSID / Evil Twin anomalies detected right now.[/bold green]")

    Prompt.ask("\n[dim]Press Enter to return to Main Menu[/dim]", default="")


def build_live_layout(ssid: str, password: str, mode_note: str) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="top", size=4),
        Layout(name="devices", ratio=1),
        Layout(name="events", ratio=1),
    )

    layout["top"].update(
        Panel(
            f"[bold green]FAKE AP ACTIVE:[/bold green] [bold white]{ssid}[/bold white]   |   "
            f"[bold yellow]Password:[/bold yellow] [bold white]{password}[/bold white]   |   "
            f"[cyan]{mode_note}[/cyan]\n"
            "[dim]Connect your test phone to this Wi-Fi network. Press Ctrl+C to stop and save report.[/dim]",
            border_style="green",
        )
    )

    dev_table = Table(title="Connected Devices — Identity, OS, Activity & Session Timestamps", border_style="green", expand=True)
    dev_table.add_column("Device Name / Portal ID", style="bold white")
    dev_table.add_column("Brand / Vendor", style="cyan")
    dev_table.add_column("MAC Address", style="dim")
    dev_table.add_column("Local IP", style="yellow")
    dev_table.add_column("OS / Browser", style="magenta")
    dev_table.add_column("Current Activity", style="bold green")
    dev_table.add_column("Status", justify="center")
    dev_table.add_column("Joined / Last Active", style="dim")

    for d in fetch_all_devices():
        status_badge = "[bold green]ONLINE[/bold green]" if d["status"] == "ONLINE" else "[bold red]LEFT[/bold red]"
        times = f"{d['first_seen']} -> {d['last_seen']}"
        dev_table.add_row(
            d["device_name"],
            d["vendor"],
            d["mac_address"],
            d["ip_address"],
            d["os_browser"],
            d["current_activity"],
            status_badge,
            times,
        )

    ev_table = Table(title="Live Apps, Websites, Captive Portal Sign-Ins & HTTP Pages", border_style="yellow", expand=True)
    ev_table.add_column("Time", style="dim", width=9)
    ev_table.add_column("Device MAC", style="cyan", width=18)
    ev_table.add_column("App / Category", style="bold green", width=18)
    ev_table.add_column("Type", style="yellow", width=10)
    ev_table.add_column("Domain / Portal Event / HTTP URL", style="white")

    for e in fetch_recent_events(limit=10):
        is_alert = e["source_type"] == "HTTP_PAGE" or e["app_name"] == "CAPTIVE PORTAL"
        domain_display = f"[bold red]{e['domain']}[/bold red]" if is_alert else e["domain"]
        type_display = "[bold red]PORTAL/HTTP[/bold red]" if is_alert else e["source_type"]
        ev_table.add_row(e["timestamp"], e["mac_address"], e["app_name"], type_display, domain_display)

    layout["devices"].update(dev_table)
    layout["events"].update(ev_table)
    return layout


def save_session_report(ssid: str):
    devices = fetch_all_devices()
    events = fetch_recent_events(limit=100)
    report_file = Path("depcheck_report.md")

    lines = [
        f"# DEPCHECK Intelligence Report — SSID: {ssid}",
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## Connected Test Devices",
        "| Device Name | Brand/Vendor | MAC Address | Local IP | OS/Browser | Last Activity | Status | Joined | Last Seen |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for d in devices:
        lines.append(
            f"| {d['device_name']} | {d['vendor']} | {d['mac_address']} | {d['ip_address']} | "
            f"{d['os_browser']} | {d['current_activity']} | {d['status']} | {d['first_seen']} | {d['last_seen']} |"
        )

    lines.extend([
        "",
        "## Observed Apps, Domains, Captive Portal & Plaintext HTTP Pages",
        "| Time | MAC Address | App/Category | Type | Domain / URL |",
        "|---|---|---|---|---|",
    ])
    for e in events:
        lines.append(f"| {e['timestamp']} | {e['mac_address']} | {e['app_name']} | {e['source_type']} | {e['domain']} |")

    report_file.write_text("\n".join(lines), encoding="utf-8")
    console.print(f"\n[bold green][+] Session report saved to: {report_file.resolve()}[/bold green]")


def run_hotspot_session(enable_portal: bool):
    title = "EVIL TWIN + AUTO-POPUP SIGN-IN PORTAL" if enable_portal else "EVIL TWIN HOTSPOT (METADATA ONLY)"
    console.print(f"\n[bold yellow]=== {title} ===[/bold yellow]")
    fake_ssid = Prompt.ask("[bold cyan]Enter the name (SSID) of the fake network to broadcast[/bold cyan]", default="Free_Campus_WiFi")
    password = Prompt.ask("[bold cyan]Enter a test Wi-Fi password (min 8 chars for Windows Hotspot)[/bold cyan]", default="12345678")

    clear_db()
    console.print(f"\n[yellow][*] Launching Windows Hotspot '{fake_ssid}'...[/yellow]")
    ok, msg = start_windows_hotspot(fake_ssid, password)

    if ok:
        console.print(f"[bold green][+] {msg}[/bold green]")
        stop_event, sniffing_ok = start_live_observer()
        portal_server = None
        stop_dns = None

        if enable_portal:
            portal_server, stop_dns, portal_url = start_captive_portal()
            note = f"Auto-Popup Sign-In Portal Active ({portal_url})"
        else:
            note = "Metadata Sniffer Active" if sniffing_ok else "ARP Observer Mode"

        try:
            with Live(build_live_layout(fake_ssid, password, note), refresh_per_second=2, console=console) as live:
                while True:
                    time.sleep(0.5)
                    live.update(build_live_layout(fake_ssid, password, note))
        except KeyboardInterrupt:
            stop_event.set()
            if stop_dns:
                stop_dns.set()
            if portal_server:
                portal_server.shutdown()
                portal_server.server_close()
            stop_windows_hotspot()
            console.print("\n[yellow][*] Hotspot stopped.[/yellow]")
            save_session_report(fake_ssid)
    else:
        console.print(f"[bold red][!] Could not start live Windows Hotspot:[/bold red] {msg}")
        use_sim = Prompt.ask(
            "[yellow]Switch to Offline Simulation Replay so you can still view the live dashboard?[/yellow]",
            choices=["y", "n"],
            default="y",
        )
        if use_sim == "y":
            stop_event = start_simulation()
            try:
                with Live(build_live_layout(fake_ssid, password, "DEMO SIMULATION MODE"), refresh_per_second=2, console=console) as live:
                    while True:
                        time.sleep(0.5)
                        live.update(build_live_layout(fake_ssid, password, "DEMO SIMULATION MODE"))
            except KeyboardInterrupt:
                stop_event.set()
                save_session_report(fake_ssid)

    Prompt.ask("\n[dim]Press Enter to return to Main Menu[/dim]", default="")


def option_4_demo_dashboard():
    clear_db()
    fake_ssid = "Demo_EvilTwin_AP"
    stop_event = start_simulation()
    try:
        with Live(build_live_layout(fake_ssid, "12345678", "OFFLINE DEMO REPLAY"), refresh_per_second=2, console=console) as live:
            while True:
                time.sleep(0.5)
                live.update(build_live_layout(fake_ssid, "12345678", "OFFLINE DEMO REPLAY"))
    except KeyboardInterrupt:
        stop_event.set()
        save_session_report(fake_ssid)
        Prompt.ask("\n[dim]Press Enter to return to Main Menu[/dim]", default="")


def main():
    init_db()
    while True:
        show_banner()
        console.print("\n[bold white]Select an Option:[/bold white]")
        console.print("  [bold cyan][1][/bold cyan] Show Nearby Wi-Fi Networks & Detect Evil Twin Anomalies")
        console.print("  [bold yellow][2][/bold yellow] Create Fake Wi-Fi Hotspot (Metadata & Live App Tracking)")
        console.print("  [bold magenta][3][/bold magenta] Create Fake Wi-Fi with Sign-In Captive Portal (Caution Awareness Demo)")
        console.print("  [bold green][4][/bold green] Offline Demo Replay (Safe Presentation Backup Mode)")
        console.print("  [bold red][5][/bold red] Exit\n")

        choice = Prompt.ask("[bold green]Enter choice[/bold green]", choices=["1", "2", "3", "4", "5"], default="1")

        if choice == "1":
            option_1_scan_wifi()
        elif choice == "2":
            run_hotspot_session(enable_portal=False)
        elif choice == "3":
            run_hotspot_session(enable_portal=True)
        elif choice == "4":
            option_4_demo_dashboard()
        elif choice == "5":
            console.print("[bold green]Goodbye![/bold green]")
            break


if __name__ == "__main__":
    main()