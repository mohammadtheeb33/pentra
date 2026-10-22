


from fastapi import FastAPI
from pydantic import BaseModel
from typing import Optional, Union
from kafka import KafkaProducer
import json

app = FastAPI(title="ADIS Packet Receiver")

producer = KafkaProducer(
    bootstrap_servers=["localhost:9092"],
    value_serializer=lambda data: json.dumps(data).encode("utf-8")
)


class Packet(BaseModel):
    timestamp: str
    src_ip: str
    dst_ip: str
    protocol: int
    src_port: Optional[Union[int, str]] = None
    dst_port: Optional[Union[int, str]] = None
    packet_size: int


@app.post("/packets")
def receive_packet(packet: Packet):
    packet_data = packet.model_dump()

    producer.send("network-packets", packet_data)
    producer.flush()

    print(
        f"Received and sent to Kafka: "
        f"{packet.src_ip} -> {packet.dst_ip} | "
        f"Size: {packet.packet_size} bytes"
    )

    return {
        "status": "received",
        "message": "Packet received and sent to Kafka"
    }


@app.get("/")
def home():
    return {"message": "ADIS API is running"}