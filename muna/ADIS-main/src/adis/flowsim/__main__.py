"""adis-flow-simulate: send the SYNTHETIC campus-lab NetFlow/IPFIX exports to a local collector.

Only for testing on this computer: the destination must be a loopback address, and the
simulated exporters send from 127.0.0.11-14 (127.0.0.99 for the unauthorized-exporter case).
Nothing is sent on any network.

    .\\.venv\\Scripts\\adis-flow-simulate.exe --collector 127.0.0.1:2055
    .\\.venv\\Scripts\\adis-flow-simulate.exe --collector 127.0.0.1:2055 --edge-cases --rounds 3
"""

import argparse
import ipaddress
import socket
import sys
import time
from collections.abc import Sequence

from adis.flowsim import scenario

EXIT_OK = 0
EXIT_USAGE = 2


def parse_target(value: str) -> tuple[str, int]:
    host, _, port = value.rpartition(":")
    try:
        address = ipaddress.ip_address(host.strip("[]"))
        port_number = int(port)
    except ValueError:
        raise argparse.ArgumentTypeError("use IP:PORT, e.g. 127.0.0.1:2055") from None
    if not address.is_loopback:
        raise argparse.ArgumentTypeError(
            "the simulator only sends to a loopback address of this computer (127.0.0.0/8 "
            "or ::1); it never sends test traffic onto a network"
        )
    if not 1 <= port_number <= 65535:
        raise argparse.ArgumentTypeError("port must be 1-65535")
    return str(address), port_number


def send(packets: Sequence[scenario.ExportPacket], target: tuple[str, int], gap: float) -> None:
    sockets: dict[str, socket.socket] = {}
    try:
        for packet in packets:
            sock = sockets.get(packet.source)
            if sock is None:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.bind((packet.source, 0))
                sockets[packet.source] = sock
            sock.sendto(packet.payload, target)
            name = scenario.EXPORTERS.get(packet.source, ("(not authorized)", "", ""))[0]
            print(f"  {packet.source:<12} {name:<21} {len(packet.payload):>5} bytes  {packet.note}")
            time.sleep(gap)
    finally:
        for sock in sockets.values():
            sock.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="adis-flow-simulate",
        description="Send SYNTHETIC NetFlow v5/v9 and IPFIX exports from simulated lab "
        "exporters (127.0.0.11-14) to a collector on this computer.",
    )
    parser.add_argument(
        "--collector", type=parse_target, default=("127.0.0.1", 2055),
        help="Collector address (loopback only). Default: 127.0.0.1:2055.",
    )  # fmt: skip
    parser.add_argument(
        "--edge-cases", action="store_true",
        help="Also send a truncated message, unknown-template data, a template change, an "
        "exporter restart, a duplicate, out-of-order packets and an unauthorized exporter.",
    )  # fmt: skip
    parser.add_argument("--rounds", type=int, default=1, help="Send the scenario N times.")
    parser.add_argument("--interval", type=float, default=10.0, help="Seconds between rounds.")
    parser.add_argument(
        "--gap", type=float, default=0.05, help="Seconds between packets (default 0.05)."
    )
    args = parser.parse_args(argv)
    if args.rounds < 1:
        parser.error("--rounds must be at least 1")

    print(scenario.SYNTHETIC_LABEL)
    for round_number in range(1, args.rounds + 1):
        packets = scenario.build(int(time.time()), edge_cases=args.edge_cases)
        print(f"Round {round_number}: {len(packets)} export packets to "
              f"{args.collector[0]}:{args.collector[1]}")
        try:
            send(packets, args.collector, args.gap)
        except OSError as exc:
            print(f"Sending failed: {exc}", file=sys.stderr)
            return EXIT_USAGE
        if round_number < args.rounds:
            time.sleep(args.interval)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
