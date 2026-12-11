#!/usr/bin/env python3
"""Analyse the three captures from the isolated WireGuard lab.

Purpose: list packet sizes and protocols, identify WireGuard messages,
and compare corresponding outer and inner IP lengths.

Method: use tshark to read captures, then decode the visible WireGuard
header without accessing keys or decrypting traffic.

Assumptions: IPv4 lab addresses, one HTTP connection, simultaneous
captures, and preserved packet order within each direction.

Limits: matching is inferred from direction, order, timing and size;
it is not cryptographic proof. Missing/reordered packets or unrelated
traffic can invalidate this method.

Testing: compare counts and selected rows with capinfos and Wireshark.
Fallback: if consistency checks fail, print the reason and stop matching.
"""
import csv
import io
import subprocess
import sys
from collections import Counter
from decimal import Decimal

FIELDS = [
    "frame.number", "frame.time_epoch", "frame.len",
    "ip.src", "ip.dst", "ip.len", "ip.hdr_len", "ip.proto",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "udp.payload", "_ws.col.Protocol",
]
TYPES = {
    1: "handshake initiation",
    2: "handshake response",
    3: "cookie reply",
    4: "transport data",
}
ADDRESS_MAP = {
    "192.0.2.1": "10.99.0.1",
    "192.0.2.2": "10.99.0.2",
}


def read_capture(path):
    command = ["tshark", "-n", "-r", path, "-T", "fields",
               "-E", "header=y", "-E", "occurrence=f"]
    for field in FIELDS:
        command.extend(["-e", field])
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        raise ValueError(result.stderr.strip())

    packets = list(csv.DictReader(io.StringIO(result.stdout), delimiter="\t"))
    if not packets:
        raise ValueError(f"{path}: empty capture")

    for p in packets:
        p["time"] = Decimal(p["frame.time_epoch"])
        p["wg_type"] = None
        p["counter"] = None
        p["receiver"] = None
        p["payload"] = b""
        if "51820" in (p["udp.srcport"], p["udp.dstport"]):
            payload = bytes.fromhex(p["udp.payload"].replace(":", ""))
            if len(payload) < 4:
                raise ValueError("Truncated WireGuard header")
            p["payload"] = payload
            p["wg_type"] = int.from_bytes(payload[:4], "little")
            if p["wg_type"] == 4:
                if len(payload) < 32:
                    raise ValueError("Truncated transport message")
                p["receiver"] = int.from_bytes(payload[4:8], "little")
                p["counter"] = int.from_bytes(payload[8:16], "little")
    return packets


def describe(p):
    if p["wg_type"] is not None:
        label = TYPES.get(p["wg_type"], f"unknown type {p['wg_type']}")
        if p["wg_type"] == 4:
            if len(p["payload"]) == 32:
                label = "transport keepalive"
            label += (
                f" receiver=0x{p['receiver']:08x}"
                f" counter={p['counter']}"
            )
        return f"WG type={p['wg_type']} {label}"
    return (next((v for k, v in p.items() if k.lower() in ("_ws.col.protocol", "protocol") and v), None) or {"6": "TCP", "17": "UDP", "1": "ICMP"}.get(p.get("ip.proto"), "Other"))


def print_capture(path, packets):
    print(f"\nCAPTURE: {path} | packets={len(packets)}")
    print(" No    Time(s) FrameB   IPB Source          Destination     Protocol")
    start = packets[0]["time"]
    for p in packets:
        print(
            f"{p['frame.number']:>3} "
            f"{p['time'] - start:>10.6f} "
            f"{p['frame.len']:>6} {p['ip.len'] or '-':>5} "
            f"{p['ip.src']:15} {p['ip.dst']:15} {describe(p)}"
        )
    counts = Counter((next((v for k, v in p.items() if k.lower() in ("_ws.col.protocol", "protocol") and v), None) or {"6": "TCP", "17": "UDP", "1": "ICMP"}.get(p.get("ip.proto"), "Other")) or "Other" for p in packets)
    print("Protocol counts:", dict(counts))
    sizes = [int(p["ip.len"]) for p in packets if p["ip.len"]]
    if sizes:
        print(f"IP bytes: min={min(sizes)}, max={max(sizes)}, total={sum(sizes)}")


def match_packets(outer, inner):
    # Handshakes and empty transport messages have no inner TCP packet.
    data = [p for p in outer
            if p["wg_type"] == 4 and len(p["payload"]) > 32]
    tcp = [p for p in inner if p["ip.proto"] == "6"]
    if len(tcp) != len(inner):
        raise ValueError("Inner capture contains non-TCP traffic")

    pairs = []
    for source, destination in [
        ("192.0.2.1", "192.0.2.2"),
        ("192.0.2.2", "192.0.2.1"),
    ]:
        outside = [p for p in data
                   if (p["ip.src"], p["ip.dst"]) == (source, destination)]
        inside = [p for p in tcp
                  if (p["ip.src"], p["ip.dst"]) ==
                  (ADDRESS_MAP[source], ADDRESS_MAP[destination])]
        if len(outside) != len(inside):
            raise ValueError(f"Unequal directional packet counts: {source}")
        if len({p["receiver"] for p in outside}) > 1:
            raise ValueError("Multiple receiver indices: possible rekey")
        counters = [p["counter"] for p in outside]
        if any(b != a + 1 for a, b in zip(counters, counters[1:])):
            raise ValueError("Transport counters are not consecutive")

        for o, i in zip(outside, inside):
            outer_size, inner_size = int(o["ip.len"]), int(i["ip.len"])
            base = int(o["ip.hdr_len"]) + 8 + 16 + 16
            padding = outer_size - inner_size - base
            # For these small packets, padding rounds to a 16-byte boundary.
            if padding != (-inner_size) % 16:
                raise ValueError("Size/padding check failed")
            elapsed = o["time"] - i["time"]
            # Both captures are at blue: incoming outer precedes inner;
            # outgoing inner precedes outer.
            if source == "192.0.2.1":
                elapsed = -elapsed
            if not Decimal("0") <= elapsed <= Decimal("0.010"):
                raise ValueError("Capture timing check failed")
            pairs.append((o, i, base, padding, elapsed))

    if len(pairs) != len(data):
        raise ValueError("Unmatched transport packets")

    print("\nOUTER / INNER COMPARISON (IP bytes; inferred pairing)")
    print("Outer# Inner# Direction OuterIP InnerIP Extra Base Pad Gap(us)")
    for o, i, base, pad, elapsed in sorted(
            pairs, key=lambda row: int(row[0]["frame.number"])):
        direction = "red>blue" if o["ip.src"] == "192.0.2.1" else "blue>red"
        extra = int(o["ip.len"]) - int(i["ip.len"])
        print(
            f"{o['frame.number']:>6} {i['frame.number']:>6} "
            f"{direction:9} {o['ip.len']:>7} {i['ip.len']:>7} "
            f"{extra:>5} {base:>4} {pad:>3} {elapsed * 1000000:>7.1f}"
        )
    print(f"Matched {len(pairs)} packets; all consistency checks passed.")
    print("Base = outer IPv4 header + UDP 8 + WG header 16 + tag 16.")
    print("Ethernet bytes are excluded. Gap is capture-hook timing, not RTT.")


def main():
    paths = sys.argv[1:] or [
        "underlay_plain.pcap", "underlay_tunnel.pcap", "inner.pcap"
    ]
    if len(paths) != 3:
        raise ValueError("Supply plain, outer and inner capture paths")
    captures = [read_capture(path) for path in paths]
    for path, packets in zip(paths, captures):
        print_capture(path, packets)
    match_packets(captures[1], captures[2])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        print(f"Analysis stopped: {error}", file=sys.stderr)
        sys.exit(1)
