
from kafka import KafkaConsumer
import json

consumer = KafkaConsumer(
    "network-packets",
    bootstrap_servers=["localhost:9092"],
    auto_offset_reset="latest",
    enable_auto_commit=True,
    value_deserializer=lambda data: json.loads(data.decode("utf-8"))
)

print("ADIS: Listening for network packets from Kafka...")

for message in consumer:
    packet = message.value

    print("\nNew packet received:")
    print(f"Source IP: {packet['src_ip']}")
    print(f"Destination IP: {packet['dst_ip']}")
    print(f"Protocol: {packet['protocol']}")
    print(f"Packet Size: {packet['packet_size']} bytes")