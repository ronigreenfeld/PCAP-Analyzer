"""
flow_analyzer.py - General Bidirectional Flow Extraction Module (V2).

Groups TCP and UDP packets from a PCAP/PCAPNG capture into bidirectional 5-tuple
flows, identifies Client vs. Server endpoints, and collects lightweight per-packet
metadata for downstream flow feature extraction.
"""

import datetime
import statistics
from typing import Any, Dict, List, Optional, Tuple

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


def extract_basic_features(flow: Dict[str, Any], max_packets: int = 30) -> Dict[str, Any]:
    """
    Extract the Section 12 basic feature set for a single bidirectional flow.

    First-N Packet Sequences (fixed length = max_packets, default 30):
        - packet_sizes: Packet lengths in bytes (zero-padded with 0).
        - packet_directions: Direction encoding where 1 = Client -> Server,
          -1 = Server -> Client, and 0 = zero-padded missing packet.
        - packet_iats: Inter-Arrival Time (seconds, rounded to 6 decimals).
          Index 0 is always 0.0; subsequent real packets are delta from the
          previous packet; missing slots are zero-padded with 0.0.

    Whole-Flow Aggregates (computed across ALL packets in the flow):
        - c2s_packets / s2c_packets: Directional packet counts.
        - c2s_bytes / s2c_bytes: Directional byte volumes.
        - duration_sec: Total flow duration in seconds.

    Args:
        flow: A flow dictionary returned by extract_flows().
        max_packets: Fixed sequence length for the per-packet vectors (default 30).

    Returns:
        A dictionary containing the padded sequences, padding metadata, and
        whole-flow directional aggregate metrics.
    """
    packets: List[Dict[str, Any]] = flow.get("packets", [])

    # --- 1. First-N packet sequences with zero-padding ---
    actual_packets_used = min(len(packets), max_packets)
    padded_count = max(0, max_packets - len(packets))

    packet_sizes: List[int] = []
    packet_directions: List[int] = []
    packet_iats: List[float] = []

    for i in range(actual_packets_used):
        pkt = packets[i]
        packet_sizes.append(int(pkt["length"]))
        # Direction encoding: 1 = Client -> Server, -1 = Server -> Client
        packet_directions.append(int(pkt["direction"]))

        # IAT is 0.0 for the first packet, and time delta from previous packet thereafter
        if i == 0:
            iat = 0.0
        else:
            iat = round(max(0.0, pkt["timestamp"] - packets[i - 1]["timestamp"]), 6)
        packet_iats.append(iat)

    # Zero-padding strategy: pad remaining slots up to max_packets using 0 / 0 / 0.0
    # (0 for direction is intentionally distinct from 1 and -1 to mark padded entries)
    if padded_count > 0:
        packet_sizes.extend([0] * padded_count)
        packet_directions.extend([0] * padded_count)
        packet_iats.extend([0.0] * padded_count)

    # --- 2. Whole-flow directional aggregates (across ALL packets in the flow) ---
    c2s_packets = sum(1 for p in packets if p["direction"] == 1)
    s2c_packets = sum(1 for p in packets if p["direction"] == -1)
    c2s_bytes = sum(int(p["length"]) for p in packets if p["direction"] == 1)
    s2c_bytes = sum(int(p["length"]) for p in packets if p["direction"] == -1)

    # --- 3. First-N packet directional aggregates (default scope for Section 12) ---
    # Computed strictly over the first `actual_packets_used` real packets (excluding zero-padding)
    first_n = packets[:actual_packets_used]
    first_n_c2s_packets = sum(1 for p in first_n if p["direction"] == 1)
    first_n_s2c_packets = sum(1 for p in first_n if p["direction"] == -1)
    first_n_c2s_bytes = sum(int(p["length"]) for p in first_n if p["direction"] == 1)
    first_n_s2c_bytes = sum(int(p["length"]) for p in first_n if p["direction"] == -1)
    first_n_duration_sec = (
        round(max(0.0, first_n[-1]["timestamp"] - first_n[0]["timestamp"]), 4)
        if len(first_n) >= 2
        else 0.0
    )

    return {
        "packet_sizes": packet_sizes,
        "packet_directions": packet_directions,
        "packet_iats": packet_iats,
        "actual_packets_used": actual_packets_used,
        "padded_count": padded_count,
        "c2s_packets": c2s_packets,
        "s2c_packets": s2c_packets,
        "c2s_bytes": c2s_bytes,
        "s2c_bytes": s2c_bytes,
        "duration_sec": flow.get("duration_sec", 0.0),
        "first_n_c2s_packets": first_n_c2s_packets,
        "first_n_s2c_packets": first_n_s2c_packets,
        "first_n_c2s_bytes": first_n_c2s_bytes,
        "first_n_s2c_bytes": first_n_s2c_bytes,
        "first_n_duration_sec": first_n_duration_sec,
    }


def extract_custom_features(
    flow: Dict[str, Any],
    max_packets: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Extract Section 13 custom flow features for behavioral and protocol analysis.

    If max_packets is provided, features are computed over the first max_packets
    real packets; otherwise, they are computed over all packets in the flow.

    Feature Groups:
        1. Byte Asymmetry Ratio: Normalized volume balance in [-1.0, +1.0].
        2. Burst Analysis: Contiguous same-direction packet runs (conversation turns).
        3. IAT Timing Statistics: Mean, population std, and max idle gap between
           consecutive packets (packet 0 is excluded because it has no predecessor).
        4. TCP Control Flags & Pure-ACK Ratio: Counts of SYN, PSH, FIN, RST, and
           zero-payload pure ACKs (None for UDP flows).

    Args:
        flow: A flow dictionary returned by extract_flows().
        max_packets: Optional cap on the number of leading packets to analyze.

    Returns:
        A dictionary containing all computed Section 13 custom features.
    """
    all_packets: List[Dict[str, Any]] = flow.get("packets", [])
    packets = all_packets[:max_packets] if max_packets is not None else all_packets

    # --- 1. Byte Asymmetry Ratio (Volume Balance) ---
    c2s_bytes = sum(int(p["length"]) for p in packets if p["direction"] == 1)
    s2c_bytes = sum(int(p["length"]) for p in packets if p["direction"] == -1)
    total_bytes = c2s_bytes + s2c_bytes

    byte_asymmetry = round((c2s_bytes - s2c_bytes) / total_bytes, 4) if total_bytes > 0 else 0.0
    if byte_asymmetry > 0.2:
        asymmetry_label = "Client-Dominated"
    elif byte_asymmetry < -0.2:
        asymmetry_label = "Server-Dominated"
    else:
        asymmetry_label = "Balanced"

    # --- 2. Burst Analysis (Contiguous Same-Direction Runs) ---
    # Each time packet direction flips (Client->Server vs Server->Client), a new burst begins.
    burst_sizes: List[int] = []
    current_dir: Optional[int] = None
    current_len = 0

    for pkt in packets:
        pkt_dir = pkt["direction"]
        if pkt_dir == current_dir:
            current_len += 1
        else:
            if current_len > 0:
                burst_sizes.append(current_len)
            current_dir = pkt_dir
            current_len = 1

    if current_len > 0:
        burst_sizes.append(current_len)

    burst_count = len(burst_sizes)
    avg_burst_size = round(sum(burst_sizes) / burst_count, 2) if burst_count > 0 else 0.0
    max_burst_size = max(burst_sizes) if burst_sizes else 0

    # --- 3. IAT Timing Statistics (Pace & Idle Gaps) ---
    # Exclude packet 0 because there is no preceding packet to form an inter-arrival interval.
    iats = [
        max(0.0, packets[i]["timestamp"] - packets[i - 1]["timestamp"])
        for i in range(1, len(packets))
    ]
    if iats:
        iat_mean = round(statistics.mean(iats), 6)
        iat_std = round(statistics.pstdev(iats), 6)  # Population std returns 0.0 safely for 1 interval
        iat_max_gap = round(max(iats), 6)
    else:
        iat_mean = 0.0
        iat_std = 0.0
        iat_max_gap = 0.0

    # --- 4. TCP Control Flags & Pure-ACK Ratio ---
    is_tcp = flow.get("protocol") == "TCP"
    if is_tcp:
        syn_count = 0
        psh_count = 0
        fin_count = 0
        rst_count = 0
        pure_ack_count = 0

        for pkt in packets:
            flags = pkt.get("tcp_flags", "")
            payload_len = int(pkt.get("payload_len", 0))

            if "S" in flags:
                syn_count += 1
            if "P" in flags:
                psh_count += 1
            if "F" in flags:
                fin_count += 1
            if "R" in flags:
                rst_count += 1

            # Pure ACK: ACK set, no SYN/FIN/RST control flags, and zero transport payload
            if (
                "A" in flags
                and "S" not in flags
                and "F" not in flags
                and "R" not in flags
                and payload_len == 0
            ):
                pure_ack_count += 1

        pure_ack_ratio_pct: Optional[float] = (
            round((pure_ack_count / len(packets)) * 100.0, 1) if packets else 0.0
        )
        tcp_flags_summary: Optional[Dict[str, int]] = {
            "SYN": syn_count,
            "PSH": psh_count,
            "FIN": fin_count,
            "RST": rst_count,
            "Pure ACK": pure_ack_count,
        }
    else:
        tcp_flags_summary = None
        pure_ack_ratio_pct = None

    return {
        "packets_analyzed": len(packets),
        "is_tcp": is_tcp,
        "byte_asymmetry": byte_asymmetry,
        "asymmetry_label": asymmetry_label,
        "burst_count": burst_count,
        "avg_burst_size": avg_burst_size,
        "max_burst_size": max_burst_size,
        "iat_mean": iat_mean,
        "iat_std": iat_std,
        "iat_max_gap": iat_max_gap,
        "tcp_flags_summary": tcp_flags_summary,
        "pure_ack_ratio_pct": pure_ack_ratio_pct,
    }


def summarize_flow_behavior(custom_features: Dict[str, Any]) -> str:
    """
    Generate a concise, rule-based 1-2 sentence behavioral summary from
    the dictionary returned by extract_custom_features() (no LLM/API calls).

    Args:
        custom_features: Dictionary produced by extract_custom_features().

    Returns:
        Human-readable English summary of volume balance, burst pattern,
        timing pace, and TCP/UDP protocol behavior.
    """
    # 1. Volume balance label (normalize casing to match sentence flow)
    raw_asymmetry = custom_features.get("asymmetry_label", "Balanced")
    asymmetry_map = {
        "Balanced": "Balanced",
        "Client-Dominated": "Client-dominated",
        "Server-Dominated": "Server-dominated",
    }
    balance_text = asymmetry_map.get(raw_asymmetry, raw_asymmetry)

    # 2. Conversation / burst pattern
    avg_burst = custom_features.get("avg_burst_size", 0.0)
    max_burst = custom_features.get("max_burst_size", 0)
    if avg_burst <= 2.5:
        burst_text = f"a request-response pattern with short bursts (avg {avg_burst} pkts)"
    else:
        burst_text = f"bulk/streaming-style bursts (avg {avg_burst} pkts, max {max_burst})"

    # 3. Timing pace (interactive idle pauses vs. rapid automated pacing)
    max_gap = custom_features.get("iat_max_gap", 0.0)
    if max_gap >= 2.0:
        pace_text = f"long idle pauses (up to {max_gap:.1f}s) typical of interactive traffic"
    else:
        pace_text = f"rapid, automated-like pacing (max gap {max_gap:.3f}s)"

    # 4. Protocol lifecycle / transport behavior
    if custom_features.get("is_tcp"):
        flags = custom_features.get("tcp_flags_summary") or {}
        if flags.get("RST", 0) > 0:
            proto_text = "abrupt reset (RST)"
        elif flags.get("FIN", 0) > 0:
            proto_text = "clean TCP teardown (FIN)"
        else:
            proto_text = "no closing FIN/RST observed"
        return (
            f"{balance_text} TCP flow showing {burst_text} and {pace_text}. "
            f"Connection lifecycle: {proto_text}."
        )

    return f"{balance_text} UDP datagram flow showing {burst_text} and {pace_text}."
