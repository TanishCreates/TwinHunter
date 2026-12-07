import time
import threading
from db import upsert_device, log_domain_event

SIMULATED_STREAM = [
    ("device", ("AA:BB:CC:11:22:33", "Apple, Inc.", "192.168.137.12", "Rahuls-iPhone", "iOS 18.1 / Safari", "Connected", "ONLINE")),
    ("dns", ("AA:BB:CC:11:22:33", "YouTube", "rr3---sn-gwpa-qxal.googlevideo.com", "TLS_SNI")),
    ("device", ("AA:BB:CC:11:22:33", "Apple, Inc.", "192.168.137.12", "Rahuls-iPhone", "iOS 18.1 / Safari", "Watching Video", "ONLINE")),
    ("device", ("DC:A6:32:44:55:66", "Samsung Electronics", "192.168.137.18", "Galaxy-S24-Ultra", "Android 15 / Chrome", "Connected", "ONLINE")),
    ("dns", ("DC:A6:32:44:55:66", "WhatsApp", "g.whatsapp.net", "TLS_SNI")),
    ("device", ("DC:A6:32:44:55:66", "Samsung Electronics", "192.168.137.18", "Galaxy-S24-Ultra", "Android 15 / Chrome", "Chatting / Calling", "ONLINE")),
    ("dns", ("AA:BB:CC:11:22:33", "Instagram", "i.instagram.com", "TLS_SNI")),
    ("dns", ("DC:A6:32:44:55:66", "INSECURE HTTP", "http://neverssl.com/online", "HTTP_PAGE")),
    ("dns", ("AA:BB:CC:11:22:33", "Google Services", "www.google.com", "TLS_SNI")),
]


def _worker(stop_event: threading.Event):
    idx = 0
    while not stop_event.is_set():
        kind, data = SIMULATED_STREAM[idx % len(SIMULATED_STREAM)]
        if kind == "device":
            upsert_device(*data)
        elif kind == "dns":
            log_domain_event(*data)
        idx += 1
        time.sleep(1.5)


def start_simulation() -> threading.Event:
    stop_event = threading.Event()
    t = threading.Thread(target=_worker, args=(stop_event,), daemon=True)
    t.start()
    return stop_event
