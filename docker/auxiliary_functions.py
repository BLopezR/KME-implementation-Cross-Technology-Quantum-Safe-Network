"""
auxiliary_functions.py
──────────────────────
Topology helpers, path computation, and inter-KME messaging utilities.
"""

from __future__ import annotations

import base64
import json
import socket
import time
from collections import OrderedDict
from typing import Any, Dict, Set, Tuple

import networkx as nx

from get_key import (
    get_key_idq,
    get_key_pqkd,
    get_key_qdt,
)
from constants import PORT_FORWARD, PORT_RELAY


# ---------------------------------------------------------------------------
# Topology helpers
# ---------------------------------------------------------------------------

def find_node_by_kme_ip(topology: dict, my_ip: str) -> Tuple[str | None, str | None, str | None]:
    """
    Walk the topology dict and return (domain, node, kme_key) for the entry
    whose KME IP matches *my_ip*.  Returns (None, None, None) if not found.
    """
    for domain, nodes in topology.items():
        if not isinstance(nodes, dict):
            continue
        for node, node_data in nodes.items():
            elements = (node_data or {}).get("elements", {})
            if not isinstance(elements, dict):
                continue
            for elem_name, elem_value in elements.items():
                if not isinstance(elem_name, str) or not elem_name.startswith("kme"):
                    continue
                if isinstance(elem_value, list) and len(elem_value) >= 1 and elem_value[0] == my_ip:
                    return domain, node, elem_name
    return None, None, None


def build_topology_graph_and_border_colors(
    dic_ips: Dict[str, Dict[str, Any]],
    my_node: str,
) -> Tuple[nx.MultiGraph, Set[str]]:
    """
    Build a MultiGraph from dic_ips and compute the set of *neighbor domains*
    (colors of nodes that are adjacent to any node in my_node's domain via an
    inter-domain edge).

    Returns (G, neighbor_domains).
    """
    G: nx.MultiGraph = nx.MultiGraph()

    # Nodes + color attribute
    for color, nodes in dic_ips.items():
        for node in nodes:
            G.add_node(node, color=color)

    # Edges + interdomain flag
    for nodes_in_color in dic_ips.values():
        for node, props in nodes_in_color.items():
            for neighbor in props.get("neighbours", {}):
                if node in G and neighbor in G:
                    G.add_edge(
                        node,
                        neighbor,
                        interdomain=(G.nodes[node]["color"] != G.nodes[neighbor]["color"]),
                    )

    if my_node not in G:
        raise KeyError(f"my_node='{my_node}' not found in graph nodes")

    my_color = G.nodes[my_node]["color"]

    neighbor_domains: Set[str] = {
        G.nodes[nbr]["color"]
        for node in G.nodes
        if G.nodes[node]["color"] == my_color
        for nbr in G.neighbors(node)
        if G.nodes[nbr]["color"] != my_color
    }

    return G, neighbor_domains


def _same_subnet24(a: str, b: str) -> bool:
    return a.rsplit(".", 1)[0] == b.rsplit(".", 1)[0]


def build_kme_dic(dic_ips: dict, my_node: str | None = None,
                  my_addrs: list[str] | None = None) -> Dict[str, str]:
    """
    Return {node: ip} with the address *this* viewer should use to reach each
    KME. A kmeN element may list several IPs (multi-homed hosts). For each
    peer we pick the first address sharing a /24 with one of the viewer's own
    addresses, falling back to the first listed address.

    Because the choice is per viewer, the same dict can also resolve the source
    IP of an incoming relay back to a node name.
    """
    all_addrs: Dict[str, list] = {}
    for color_group in dic_ips.values():
        for node, data in color_group.items():
            for key, value in data["elements"].items():
                if key.startswith("kme"):
                    all_addrs[node] = [v for v in value if isinstance(v, str)]
                    break

    mine = list(my_addrs or [])
    if my_node is not None:
        mine += all_addrs.get(my_node, [])

    kme_dic: Dict[str, str] = {}
    for node, addrs in all_addrs.items():
        chosen = next((a for a in addrs for m in mine if _same_subnet24(a, m)), addrs[0])
        kme_dic[node] = chosen
    return kme_dic


# ---------------------------------------------------------------------------
# One-time pad over link keys
# ---------------------------------------------------------------------------
# Sizes follow ETSI GS QKD 014: the SAE asks for a key of `size` BITS, and the
# same number of bits is requested from every link device. Devices return the
# key base64-encoded; we decode it and XOR byte by byte. A link key shorter
# than the end-to-end key is rejected instead of being repeated, because a
# repeated pad is no longer a one-time pad.

def _link_pad(link_key_b64: bytes, needed: int, what: str = "link key") -> bytes:
    try:
        pad = base64.b64decode(link_key_b64, validate=True)
    except Exception as e:
        raise RuntimeError(f"{what} is not valid base64: {link_key_b64[:40]!r}") from e
    if len(pad) < needed:
        raise RuntimeError(
            f"{what} has {len(pad)} bytes but the end-to-end key needs {needed}; "
            f"the device size unit may not be bits"
        )
    return pad[:needed]


def otp_encrypt(ete_key: bytes, link_key_b64: bytes) -> str:
    """XOR the e2e key with the decoded link key; returns hex ciphertext."""
    pad = _link_pad(link_key_b64, len(ete_key))
    return bytes(x ^ y for x, y in zip(ete_key, pad)).hex()


def otp_decrypt(cipher_hex: str, link_key_b64: bytes) -> bytes:
    """Inverse of otp_encrypt."""
    cipher = bytes.fromhex(cipher_hex)
    pad = _link_pad(link_key_b64, len(cipher))
    return bytes(x ^ y for x, y in zip(cipher, pad))


# ---------------------------------------------------------------------------
# QKD key dispatch
# ---------------------------------------------------------------------------

def _parse_etsi_key(raw: bytes, device: str, ksid: str | None) -> Tuple[bytes, str | None]:
    """
    Parse a standard ETSI-014 {"keys":[{"key":..,"key_ID":..}]} envelope.

    Raises a clear RuntimeError if the device returned an error payload
    ({"error": ...}) instead of a key, so a failed request can never be
    mistaken for key material downstream (which would corrupt the OTP).
    """
    data = json.loads(raw.decode("utf-8"))
    if isinstance(data, dict) and "error" in data:
        raise RuntimeError(
            f"QKD device '{device}' returned an error instead of a key "
            f"({'enc' if ksid is None else 'dec'}_keys): {data['error']}"
        )
    try:
        info = data["keys"][0]
        return info["key"].encode(), info.get("key_ID")
    except (KeyError, IndexError, TypeError) as e:
        raise RuntimeError(
            f"QKD device '{device}' returned an unexpected payload: {data!r}"
        ) from e


def fetch_qkd_key(
    dic_ips: dict,
    device: str,
    neighbour: str,
    size: int,
    ksid: str | None,
) -> Tuple[bytes, str | None]:
    """
    Dispatch to the correct get_key_* function based on device prefix.

    Returns (key_bytes, key_ID).
    key_ID is None for dec_keys calls on devices that do not echo it back
    (Quditto). Raises ValueError for unknown device types, and RuntimeError if
    a device returns an error payload instead of a key.

    To support a new type of key source, write an adapter in get_key.py and
    add a branch here for the prefix of its element names in topology.yaml.
    """
    if device.startswith("pqkd"):
        raw = get_key_pqkd(dic=dic_ips, device=device, neighbour=neighbour, size=size, KSID=ksid)
        return _parse_etsi_key(raw, device, ksid)

    elif device.startswith("qdt"):
        # get_key_qdt raises on failure, so an error can never be used as a key
        key_bytes, key_id = get_key_qdt(
            dic=dic_ips, device=device, neighbour=neighbour, size=size, KSID=ksid
        )
        return key_bytes, key_id

    elif device.startswith("idq"):
        raw = get_key_idq(dic=dic_ips, device=device, size=size, KSID=ksid)
        return _parse_etsi_key(raw, device, ksid)

    else:
        raise ValueError(f"Unknown device type: '{device}'")


# ---------------------------------------------------------------------------
# Path computation
# ---------------------------------------------------------------------------

def compute_next_segment(
    src: str,
    dst: str,
    G: nx.MultiGraph,
    my_domain: str,
    dic_ips: dict,
    kme_dic: Dict[str, str],
) -> Tuple[OrderedDict, str]:
    """
    Compute the shortest path from *src* to *dst*, then crop it to stay within
    *my_domain* plus at most one border hop.

    Returns:
        chosen_path – OrderedDict {node: kme_ip} for hops after src (exclusive)
        my_device   – the QKD element on the link src → first_hop
    """
    full_path = nx.shortest_path(G, source=src, target=dst)

    cropped = [full_path[0]]
    for node in full_path[1:]:
        cropped.append(node)
        if G.nodes[node]["color"] != my_domain:
            break  # stop after the first out-of-domain hop

    # Build ordered {node → kme_ip} for every hop after src
    chosen_path: OrderedDict = OrderedDict(
        (node, kme_dic[node])
        for node in cropped[1:]
        if node in kme_dic
    )

    if not chosen_path:
        raise RuntimeError(f"No next-hop found from '{src}' toward '{dst}'")

    first_hop = next(iter(chosen_path))

    # Look up which QKD device connects src to first_hop
    src_neighbours = dic_ips[my_domain][src]["neighbours"]
    if first_hop not in src_neighbours:
        raise KeyError(
            f"Node '{src}' has no neighbour entry for '{first_hop}' in domain '{my_domain}'"
        )
    my_device = src_neighbours[first_hop]

    return chosen_path, my_device


# ---------------------------------------------------------------------------
# Inter-KME messaging
# ---------------------------------------------------------------------------

def send_path_instructions(
    petition_id: str,
    chosen_path: OrderedDict,
    size: int,
    dst: str,
) -> Tuple[str, str]:
    """
    Walk the relay chain, telling each intermediate KME its next hop via
    PORT_FORWARD.  The last KME in the chain receives next_hop=None (end actor).

    Returns (my_next_hop_node, my_next_hop_ip) — the first hop that the
    *calling* KME must handle directly.
    """
    items       = list(chosen_path.items())   # [(node, ip), ...]
    my_next_hop = items[0]                    # (node, ip) for THIS KME
    relay_chain = items[1:]                   # hops to be informed via socket

    next_hop = my_next_hop
    for hop in relay_chain:
        print(f"[send_path_instructions] petition={petition_id} tell {next_hop[0]} "
              f"({next_hop[1]}) next_hop={hop} dst={dst}")
        _tcp_send(next_hop[1], PORT_FORWARD, [petition_id, list(hop), size, dst])
        time.sleep(0.1)   # brief pause to avoid race on the receiving end
        next_hop = hop

    # Last hop in the chain → it is the end actor; signal with next_hop=None
    print(f"[send_path_instructions] petition={petition_id} tell {next_hop[0]} "
          f"({next_hop[1]}) next_hop=None (end actor) dst={dst}")
    _tcp_send(next_hop[1], PORT_FORWARD, [petition_id, None, size, dst])

    return my_next_hop   # (node, ip)

def plan_group_fanout(
    petition_id: str,
    my_node: str,
    dsts: list[str],
    G: nx.MultiGraph,
    my_domain: str,
    dic_ips: dict,
    kme_dic: Dict[str, str],
    size: int,
) -> list[Tuple[str, str]]:
    """
    Plan the next level of a group-key relay from *my_node* and send the
    instructions it needs. Returns the (node, ip) hops this KME must send one
    encrypted copy of the key to.

    Destinations are grouped by the first hop of their shortest path, so a
    neighbour never receives two instructions (or two keys) for the same
    petition:
      * a first hop serving ONE destination gets an ordinary single-dst relay
        (domain-cropped, exactly like initial_actor);
      * a first hop serving SEVERAL destinations is told to act as a fork
        ([petition, None, size, [dsts]]) and repeats this planning itself.
    The tree is therefore built hop by hop and every node handles each
    petition exactly once.
    """
    groups: "OrderedDict[str, list[str]]" = OrderedDict()
    for d in dsts:
        first_hop = nx.shortest_path(G, source=my_node, target=d)[1]
        groups.setdefault(first_hop, []).append(d)

    hops: list[Tuple[str, str]] = []
    for first_hop, group in groups.items():
        if len(group) == 1:
            chosen_path, _ = compute_next_segment(
                my_node, group[0], G, my_domain, dic_ips, kme_dic
            )
            hops.append(tuple(send_path_instructions(petition_id, chosen_path, size, group[0])))
        else:
            ip = kme_dic[first_hop]
            print(f"[plan_group_fanout] petition={petition_id} tell {first_hop} ({ip}) "
                  f"to fork for {group}")
            _tcp_send_await_ack(ip, PORT_FORWARD, [petition_id, None, size, group])
            hops.append((first_hop, ip))
    return hops

def send_encrypted_key(
    dst_ip: str,
    petition_id: str,
    key_id: str,
    ete_key_encrypted: str,
    sender: str | None = None,
) -> None:
    """Send (petition_id, key_ID, encrypted_ete_key, sender_node) to the next-hop KME.

    *sender* is this KME's node name. The receiver uses it to choose the link
    device instead of guessing the previous node from the TCP source address,
    which NAT (Docker/kind, multi-homed hosts) can rewrite.
    """
    print(f"[send_encrypted_key] petition={petition_id} -> {dst_ip} sender={sender} "
          f"key_ID={key_id} enc_len={len(ete_key_encrypted) if ete_key_encrypted else 0}")
    if key_id is None:
        # Defensive: a None key_ID will make the receiver re-fetch a fresh
        # (non-matching) key on dec_keys. Surface it here instead of corrupting
        # the OTP silently.
        print(f"[send_encrypted_key] WARNING petition={petition_id}: key_ID is None!")
    _tcp_send(dst_ip, PORT_RELAY, [petition_id, key_id, ete_key_encrypted, sender])


# ---------------------------------------------------------------------------
# Internal helper
# ---------------------------------------------------------------------------

TCP_CONNECT_TIMEOUT = 5.0   # seconds; a peer KME that can't be reached fails fast


def _tcp_send(host: str, port: int, payload: list) -> None:
    """Encode *payload* as a newline-terminated JSON frame and send it."""
    with socket.create_connection((host, port), timeout=TCP_CONNECT_TIMEOUT) as s:
        s.sendall(json.dumps(payload).encode() + b"\n")

def _tcp_send_await_ack(host: str, port: int, payload: list, timeout: float = 10.0) -> None:
    """Send *payload* and block until the remote sends back 'ACK\\n'."""
    with socket.create_connection((host, port), timeout=TCP_CONNECT_TIMEOUT) as s:
        s.sendall(json.dumps(payload).encode() + b"\n")
        s.settimeout(timeout)
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(64)
            if not chunk:
                raise ConnectionError(f"Connection closed waiting for ACK from {host}:{port}")
            buf += chunk
        if not buf.strip().startswith(b"ACK"):
            raise ValueError(f"Unexpected response from {host}:{port}: {buf!r}")