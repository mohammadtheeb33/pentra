
from scapy.all import sniff, IP, TCP, UDP
from datetime import datetime
import csv
import os
import requests

FILE_NAME = "network_data.csv"
API_URL = "http://127.0.0.1:8000/packets"


def process_packet(packet):
    if IP not in packet:
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    protocol = packet[IP].proto
    packet_size = len(packet)
    timestamp = datetime.now().isoformat()

    src_port = ""
    dst_port = ""

    if TCP in packet:
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif UDP in packet:
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    file_exists = os.path.exists(FILE_NAME)

    with open(FILE_NAME, "a", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)

        if not file_exists or os.path.getsize(FILE_NAME) == 0:
            writer.writerow([
                "timestamp", "src_ip", "dst_ip", "protocol",
                "src_port", "dst_port", "packet_size"
            ])

        writer.writerow([
            timestamp, src_ip, dst_ip, protocol,
            src_port, dst_port, packet_size
        ])

    print(f"{src_ip} -> {dst_ip} | Size: {packet_size} bytes")

    packet_data = {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "packet_size": packet_size
    }

    try:
        response = requests.post(
            API_URL,
            json=packet_data,
            timeout=2
        )
        response.raise_for_status()
        print("Sent to FastAPI successfully")

    except requests.RequestException as error:
        print(f"Failed to send packet: {error}")


print("Starting network capture...")
print("Press Ctrl+C to stop.")

sniff(prn=process_packet, store=False)