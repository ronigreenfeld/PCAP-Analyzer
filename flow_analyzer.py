"""
flow_analyzer.py - General Bidirectional Flow Extraction Module (V2).

Groups TCP and UDP packets from a PCAP/PCAPNG capture into bidirectional 5-tuple
flows, identifies Client vs. Server endpoints, and collects lightweight per-packet
metadata for downstream flow feature extraction.
"""

import datetime
from typing import Any, Dict, List, Tuple

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapReader


def _format_timestamp(epoch: float) -> str:
    """Format a Unix epoch timestamp as 'YYYY-MM-DD HH:MM:SS.mmm'."""
    if not epoch:
        return "N/A"
    return datetime.datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _get_transport_payload_len(transport_layer) -> int:
    """Return the byte length of a TCP or UDP layer's application payload."""
    payload = transport_layer.payload
    if payload is None or payload.name in ("NoPayload", "Padding"):
        return 0
    return len(bytes(payload))


def extract_flows(filepath: str) -> List[Dict[str, Any]]:
    """
    Read a PCAP or PCAPNG file and group TCP/UDP packets into bidirectional flows.

    Flow Identification (Bidirectional 5-Tuple):
        Each flow is keyed by (protocol, endpoint_low, endpoint_high), where
        endpoints are (ip, port) tuples ordered canonically with min/max.
        Because ports are part of the endpoint tuple, loopback captures where
        src_ip == dst_ip == "127.0.0.1" are still grouped accurately.

    Client vs. Server Identification:
        - TCP: If a packet has SYN set and ACK not set, its sender is the Client
          and its receiver is the Server.
        - Fallback (UDP or mid-stream TCP without a SYN): The sender of the first
          observed packet in the flow is treated as the Client.

    Args:
        filepath: Path to a .pcap or .pcapng file.

    Returns:
        A list of flow dictionaries ordered by start_time, with 1-based flow_id.
    """
    # Map canonical 5-tuple key -> raw flow accumulator
    raw_flows: Dict[Tuple[str, Tuple[str, int], Tuple[str, int]], Dict[str, Any]] = {}

    with PcapReader(filepath) as reader:
        for frame_num, pkt in enumerate(reader, start=1):
            # Extract IPv4 or IPv6 addresses
            if pkt.haslayer(IP):
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
            elif pkt.haslayer(IPv6):
                src_ip = pkt[IPv6].src
                dst_ip = pkt[IPv6].dst
            else:
                continue

            # Extract TCP or UDP transport layer details
            if pkt.haslayer(TCP):
                protocol = "TCP"
                transport = pkt[TCP]
                src_port = int(transport.sport)
                dst_port = int(transport.dport)
                tcp_flags = str(transport.flags) if hasattr(transport, "flags") else ""
                payload_len = _get_transport_payload_len(transport)
            elif pkt.haslayer(UDP):
                protocol = "UDP"
                transport = pkt[UDP]
                src_port = int(transport.sport)
                dst_port = int(transport.dport)
                tcp_flags = ""
                payload_len = _get_transport_payload_len(transport)
            else:
                continue

            pkt_time = float(pkt.time) if hasattr(pkt, "time") else 0.0
            pkt_len = len(pkt)

            src_endpoint = (src_ip, src_port)
            dst_endpoint = (dst_ip, dst_port)

            # Canonical bidirectional 5-tuple key (works even when src_ip == dst_ip)
            flow_key = (
                protocol,
                min(src_endpoint, dst_endpoint),
                max(src_endpoint, dst_endpoint),
            )

            if flow_key not in raw_flows:
                raw_flows[flow_key] = {
                    "protocol": protocol,
                    # Default Client/Server to the first observed packet's sender/receiver
                    "client_endpoint": src_endpoint,
                    "server_endpoint": dst_endpoint,
                    "client_confirmed_by_syn": False,
                    "raw_packets": [],
                }

            flow = raw_flows[flow_key]

            # For TCP, a pure SYN packet (SYN=1, ACK=0) authoritatively identifies Client -> Server
            if (
                protocol == "TCP"
                and not flow["client_confirmed_by_syn"]
                and "S" in tcp_flags
                and "A" not in tcp_flags
            ):
                flow["client_endpoint"] = src_endpoint
                flow["server_endpoint"] = dst_endpoint
                flow["client_confirmed_by_syn"] = True

            flow["raw_packets"].append({
                "frame_num": frame_num,
                "timestamp": pkt_time,
                "length": pkt_len,
                "src_endpoint": src_endpoint,
                "tcp_flags": tcp_flags,
                "payload_len": payload_len,
            })

    # Finalize flows: sort packets chronologically and compute directions & metadata
    flows: List[Dict[str, Any]] = []
    for flow in raw_flows.values():
        raw_packets = sorted(flow["raw_packets"], key=lambda p: (p["timestamp"], p["frame_num"]))
        if not raw_packets:
            continue

        client_ep = flow["client_endpoint"]
        server_ep = flow["server_endpoint"]
        start_time = raw_packets[0]["timestamp"]
        end_time = raw_packets[-1]["timestamp"]
        duration_sec = round(max(0.0, end_time - start_time), 4)

        # Build lightweight packet records with direction: 1 = Client->Server, -1 = Server->Client
        packets: List[Dict[str, Any]] = []
        for p in raw_packets:
            direction = 1 if p["src_endpoint"] == client_ep else -1
            packets.append({
                "frame_num": p["frame_num"],
                "timestamp": p["timestamp"],
                "length": p["length"],
                "direction": direction,
                "tcp_flags": p["tcp_flags"],
                "payload_len": p["payload_len"],
            })

        flows.append({
            "flow_id": 0,  # Assigned below after sorting flows by start_time
            "protocol": flow["protocol"],
            "client_ip": client_ep[0],
            "client_port": client_ep[1],
            "server_ip": server_ep[0],
            "server_port": server_ep[1],
            "start_time": start_time,
            "start_time_str": _format_timestamp(start_time),
            "end_time": end_time,
            "end_time_str": _format_timestamp(end_time),
            "duration_sec": duration_sec,
            "packet_count": len(packets),
            "packets": packets,
        })

    # Order flows chronologically by start_time and assign 1-based flow_id
    flows.sort(key=lambda f: (f["start_time"], f["packets"][0]["frame_num"]))
    for idx, flow in enumerate(flows, start=1):
        flow["flow_id"] = idx

    return flows
