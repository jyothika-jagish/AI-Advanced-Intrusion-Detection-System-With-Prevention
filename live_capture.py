from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
import time
import threading
import numpy as np

# ---------------- CONFIG ----------------
INTERFACE = "Wi-Fi"
FLOW_TIMEOUT = 15
MONITOR_INTERVAL = 5
# ----------------------------------------

flows = defaultdict(lambda: {
    "start_time": None,
    "last_seen": None,
    "fwd_packets": 0,
    "bwd_packets": 0,
    "fwd_bytes": 0,
    "fwd_pkt_lengths": [],
    "packet_times": []
})

lock = threading.Lock()
captured_features = None


# ---------------- FLOW ID ----------------
def get_flow_id(pkt):
    if IP not in pkt:
        return None

    src = pkt[IP].src
    dst = pkt[IP].dst
    proto = pkt[IP].proto

    if TCP in pkt:
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
    elif UDP in pkt:
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
    else:
        return None

    if (src, sport) <= (dst, dport):
        return (src, dst, sport, dport, proto)
    else:
        return (dst, src, dport, sport, proto)


# ---------------- PACKET PROCESSING ----------------
def process_packet(pkt):
    flow_id = get_flow_id(pkt)
    if flow_id is None:
        return

    now = time.time()

    src_ip = pkt[IP].src
    if TCP in pkt:
        src_port = pkt[TCP].sport
    elif UDP in pkt:
        src_port = pkt[UDP].sport
    else:
        return

    with lock:
        flow = flows[flow_id]

        if flow["start_time"] is None:
            flow["start_time"] = now

        flow["last_seen"] = now
        flow["packet_times"].append(now)

        if (src_ip, src_port) == (flow_id[0], flow_id[2]):
            flow["fwd_packets"] += 1
            flow["fwd_bytes"] += len(pkt)
            flow["fwd_pkt_lengths"].append(len(pkt))
        else:
            flow["bwd_packets"] += 1


# ---------------- FINALIZE FLOW ----------------
def finalize_flow(flow_id, data):
    duration = data["last_seen"] - data["start_time"]
    total_packets = data["fwd_packets"] + data["bwd_packets"]
    packets_per_sec = total_packets / duration if duration > 0 else 0

    if len(data["packet_times"]) > 1:
        iat = np.diff(data["packet_times"])
        flow_iat_mean = np.mean(iat)
        flow_iat_std = np.std(iat)
    else:
        flow_iat_mean = 0
        flow_iat_std = 0

    fwd_pkt_len_max = max(data["fwd_pkt_lengths"]) if data["fwd_pkt_lengths"] else 0

    features = {
        "Flow Duration": duration,
        "Total Fwd Packets": data["fwd_packets"],
        "Total Backward Packets": data["bwd_packets"],
        "Total Length of Fwd Packets": data["fwd_bytes"],
        "Fwd Packet Length Max": fwd_pkt_len_max,
        "Flow IAT Mean": flow_iat_mean,
        "Flow IAT Std": flow_iat_std,
        "Flow Packets/s": packets_per_sec,
        "Source IP": flow_id[0]
    }

    return features


# ---------------- MAIN CAPTURE FUNCTION ----------------
def capture_one_flow(duration=5):
    """
    Capture packets for a short duration and return
    features of the first completed flow.
    """

    global captured_features
    captured_features = None

    flows.clear()

    def monitor():
        nonlocal duration
        start_time = time.time()

        while time.time() - start_time < duration:
            time.sleep(1)

        with lock:
            for flow_id, data in list(flows.items()):
                if data["last_seen"]:
                    result = finalize_flow(flow_id, data)
                    flows.clear()
                    return result

        return None

    sniff_thread = threading.Thread(
        target=lambda: sniff(
            iface=INTERFACE,
            prn=process_packet,
            store=False,
            timeout=duration
        )
    )

    sniff_thread.start()
    sniff_thread.join()

    with lock:
        for flow_id, data in flows.items():
            if data["last_seen"]:
                return finalize_flow(flow_id, data)

    return None       