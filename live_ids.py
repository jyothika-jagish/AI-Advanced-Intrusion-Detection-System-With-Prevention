from scapy.all import sniff, IP

def packet_callback(pkt):
    if IP in pkt:
        print("Source:", pkt[IP].src,
              "Destination:", pkt[IP].dst,
              "Length:", len(pkt))

print("Starting live WiFi capture...")
sniff(iface="Wi-Fi", prn=packet_callback, store=False)