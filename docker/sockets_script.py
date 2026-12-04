"""
sockets_script.py
─────────────────
TCP socket servers for inter-KME communication.

  run_next_hop_server  – listens for path-instruction messages on PORT_NEXT_HOP
  run_prev_hop_server  – listens for encrypted-key relay messages on PORT_PREV_HOP
"""

from __future__ import annotations

import json
import socket
import threading
from queue import Queue
from typing import Any, Callable, Dict, Optional, Tuple
import time as _time
import networkx as nx

from constants import PORT_FORWARD


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

class ReplyQueueRegistry:
    """Thread-safe map: petition_id → Queue."""

    def __init__(self) -> None:
        self._lock   = threading.Lock()
        self._queues: Dict[str, Queue] = {}

    def create(self, petition_id: str) -> Queue:
        q = Queue()
        with self._lock:
            self._queues[petition_id] = q
        return q

    def get(self, petition_id: str) -> Optional[Queue]:
        with self._lock:
            return self._queues.get(petition_id)

    def delete(self, petition_id: str) -> None:
        with self._lock:
            self._queues.pop(petition_id, None)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _recv_until_newline(conn: socket.socket, chunk_size: int = 4096) -> bytes:
    """Receive bytes until a newline is found; returns the line without trailing newline."""
    buf = b""
    while True:
        part = conn.recv(chunk_size)
        if not part:
            break
        buf += part
        if b"\n" in buf:
            line, _rest = buf.split(b"\n", 1)
            return line
    return buf


# ---------------------------------------------------------------------------
# Next-hop server  (PORT_NEXT_HOP / NodePort PORT_FORWARD)
# ---------------------------------------------------------------------------

def run_next_hop_server(
    host: str,
    port: int,
    port_forward: int,
    G: nx.Graph,
    my_node: str,
    my_domain: str,
    registry: ReplyQueueRegistry,
    middle_actor: Callable[..., Any],
    end_actor: Callable[..., Any],
    group_fork_actor: Callable[..., Any],
    dic_ips: dict,
    kme_dic: dict[str, str],
    keys_dic: dict,
    keys_dic_lock: threading.Lock,
) -> None:
    """Blocking accept-loop for path-instruction messages."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen()
        print(f"[next-hop server] listening on {host}:{port}")

        while True:
            conn, addr = s.accept()
            t = threading.Thread(
                target=_handle_next_hop,
                args=(
                    dic_ips, conn, addr,
                    G, my_node, my_domain,
                    registry, middle_actor, end_actor, group_fork_actor,
                    kme_dic, keys_dic, keys_dic_lock,
                    port_forward,
                ),
                daemon=True,
            )
            t.start()


def _handle_next_hop(
    dic_ips: dict,
    conn: socket.socket,
    addr: Tuple[str, int],
    G: nx.Graph,
    my_node: str,
    my_domain: str,
    registry: ReplyQueueRegistry,
    middle_actor: Callable[..., Any],
    end_actor: Callable[..., Any],
    group_fork_actor: Callable[..., Any],
    kme_dic: dict[str, str],
    keys_dic: dict,
    keys_dic_lock: threading.Lock,
    port_forward: int,
) -> None:
    with conn:
        print(f"[next-hop] connection from {addr}")
        raw  = _recv_until_newline(conn)
        data = json.loads(raw.decode("utf-8"))

        # After unpacking:
        petition_id, next_hop, size, dst = data[0], data[1], data[2], data[3]

        # dst is a list → this node is on the group trunk
        is_group = isinstance(dst, list)

        q = registry.create(str(petition_id))
        conn.sendall(b"ACK\n")

        if is_group:
                    # next_hop=None means we ARE the fork node; otherwise we're a trunk middle
                    if next_hop is None:
                        t = threading.Thread(
                            target=group_fork_actor,
                            args=(
                                dic_ips, G, petition_id, dst, size, my_domain, my_node, kme_dic, q,
                                keys_dic, keys_dic_lock,   # ← add these
                            ),
                            daemon=True,
                        )
                        print("[next-hop] dispatching group_fork_actor")
                    else:
                        # Trunk middle node — behaves like regular middle_actor but dst stays a list
                        t = threading.Thread(
                            target=middle_actor,
                            args=(
                                dic_ips, G, petition_id, next_hop, size, dst, my_domain, my_node, kme_dic, q,
                                keys_dic, keys_dic_lock,   # ← add these
                            ),
                            daemon=True,
                        )
                        print("[next-hop] dispatching middle_actor (group trunk)")
        elif dst != my_node:
            t = threading.Thread(
                target=middle_actor,
                args=(
                    dic_ips, G, petition_id, next_hop, size, dst, my_domain, my_node, kme_dic, q,
                    keys_dic, keys_dic_lock,   # ← add these
                ),
                daemon=True,
            )
            print("[next-hop] dispatching middle_actor")
        else:
            t = threading.Thread(
                target=end_actor,
                args=(dic_ips, my_domain, my_node, petition_id, size, kme_dic, keys_dic, keys_dic_lock, q),
                daemon=True,
            )
            print("[next-hop] dispatching end_actor")

        t.start()


# ---------------------------------------------------------------------------
# Prev-hop server  (PORT_PREV_HOP / NodePort PORT_RELAY)
# ---------------------------------------------------------------------------

def run_prev_hop_server(
    host: str,
    port: int,
    registry: ReplyQueueRegistry,
) -> None:
    """Blocking accept-loop for encrypted-key relay messages."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen()
        print(f"[prev-hop server] listening on {host}:{port}")

        while True:
            conn, addr = s.accept()
            t = threading.Thread(
                target=_handle_prev_hop,
                args=(conn, addr, registry),
                daemon=True,
            )
            t.start()


def _handle_prev_hop(
    conn: socket.socket,
    addr: Tuple[str, int],
    registry: ReplyQueueRegistry,
) -> None:
    with conn:
        prev_ip = addr[0]
        print(f"[prev-hop] connection from {prev_ip}")

        raw  = _recv_until_newline(conn)
        data = json.loads(raw.decode("utf-8"))

        petition_id, prev_ksid, ete_key_encrypted = data[0], data[1], data[2]
        print(
            f"[prev-hop] petition={petition_id} key_ID={prev_ksid}"
        )

        deadline = _time.time() + 5.0   # wait up to 5 seconds
        q = None
        while _time.time() < deadline:
            q = registry.get(str(petition_id))
            if q:
                break
            _time.sleep(0.05)

        if q:
            q.put((prev_ksid, ete_key_encrypted, prev_ip))
            print(f"[prev-hop] enqueued for petition {petition_id}")
        else:
            print(f"[prev-hop] WARNING: no queue for petition_id={petition_id} after timeout")