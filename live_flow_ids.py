from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
import time
import threading
import numpy as np
import pandas as pd
import joblib

# ---------------- CONFIG ----------------
INTERFACE = "Wi-Fi"  # Ensure this matches your OS interface name
FLOW_TIMEOUT = 15
MONITOR_INTERVAL = 5
MODEL_FILE = "trained_model.pkl"
FEATURE_FILE = "feature_order.pkl"
# ----------------------------------------

# ✅ LOAD TRAINED MODEL
try:
    print("Loading trained model...")
    model = joblib.load(MODEL_FILE)
    feature_order = joblib.load(FEATURE_FILE)
    print("Model loaded successfully.\n")
except Exception as e:
    print(f"CRITICAL ERROR: Could not load model files. {e}")
    exit()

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

    # Sort tuple to ensure bidirectional consistency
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
    
    # Extract source port for direction check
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

        # Determine direction
        if (src_ip, src_port) == (flow_id[0], flow_id[2]):
            flow["fwd_packets"] += 1
            flow["fwd_bytes"] += len(pkt)
            flow["fwd_pkt_lengths"].append(len(pkt))
        else:
            flow["bwd_packets"] += 1
            # THE POWER OF 10 RULE: Analyze the flow every time we gather 15 packets!
        total_packets = flow["fwd_packets"] + flow["bwd_packets"]
        if total_packets % 15 == 0:  
            finalize_flow(flow_id, flow) 
        # 👆👆👆 --------------------------------- 👆👆👆

# ---------------- FINALIZE FLOW ----------------
def finalize_flow(flow_id, data):
    # Convert seconds to microseconds for model compatibility
    duration_s = data["last_seen"] - data["start_time"]
    duration_us = duration_s * 1000000 
    
    total_packets = data["fwd_packets"] + data["bwd_packets"]
    packets_per_sec = total_packets / duration_s if duration_s > 0 else 0

    # IAT (Inter-Arrival Time) - Also converted to microseconds
    if len(data["packet_times"]) > 1:
        iat = np.diff(data["packet_times"]) * 1000000
        flow_iat_mean = np.mean(iat)
        flow_iat_std = np.std(iat)
    else:
        flow_iat_mean = 0
        flow_iat_std = 0

    fwd_pkt_len_max = max(data["fwd_pkt_lengths"]) if data["fwd_pkt_lengths"] else 0

    # -------- FEATURE VECTOR --------
    # Must match EXACT order of feature_order.pkl
    feature_values = [
        duration_us,
        data["fwd_packets"],
        data["bwd_packets"],
        data["fwd_bytes"],
        fwd_pkt_len_max,
        flow_iat_mean,
        flow_iat_std,
        packets_per_sec
    ]

    features_df = pd.DataFrame([feature_values], columns=feature_order)

    try:
        prediction = model.predict(features_df)[0]
        probability = np.max(model.predict_proba(features_df))

        print("\n========== FLOW SUMMARY ==========")
        print(f"Flow ID: {flow_id}")
        if prediction == "BENIGN":
            print("STATUS: ✅ NORMAL")
        else:
            print(f"🚨 ATTACK DETECTED: {prediction}")
        print(f"Confidence: {round(probability * 100, 2)}%")
        print("==================================")
    except Exception as e:
        print(f"Prediction Error: {e}")

# ---------------- FLOW MONITOR ----------------
def flow_monitor():
    while True:
        time.sleep(MONITOR_INTERVAL)
        now = time.time()
        expired = []

        with lock:
            for flow_id, data in list(flows.items()):
                if data["last_seen"] and (now - data["last_seen"] > FLOW_TIMEOUT):
                    expired.append((flow_id, data))

            for fid, data in expired:
                finalize_flow(fid, data)
                del flows[fid]

# ---------------- START ----------------
if __name__ == "__main__":
    monitor_thread = threading.Thread(target=flow_monitor, daemon=True)
    monitor_thread.start()

    print(f"Starting live capture on {INTERFACE}...")
    try:
        sniff(iface=INTERFACE, prn=process_packet, store=False)
    except Exception as e:
        print(f"Sniffing Error: {e}. Try running as Administrator/Sudo.")