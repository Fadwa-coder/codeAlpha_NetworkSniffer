from scapy.all import sniff, IP
from datetime import datetime

log_file = "network_log.txt"

def process_packet(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        log = f"[{time}] {src_ip} -> {dst_ip} | Protocol: {protocol}"

        print(log)

        with open(log_file, "a") as f:
            f.write(log + "\n")

print("x Starting Network Sniffer... (Press CTRL+C to stop)")

sniff(prn=process_packet, count=30)
