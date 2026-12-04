"""
kme.py
──────
General KME entry point.

Starts three servers:
  • HTTP (PORT_HTTP / NodePort 30005) – ETSI-014 REST interface for SAEs
  • next-hop TCP (PORT_NEXT_HOP)      – receives path instructions from peer KMEs
  • prev-hop TCP (PORT_PREV_HOP)      – receives encrypted key relay from peer KMEs
"""

from __future__ import annotations

import base64
import json
import socket
import threading
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlparse

import os

import yaml

from auxiliary_functions import (
    build_kme_dic,
    build_topology_graph_and_border_colors,
    find_node_by_kme_ip,
)
from constants import PORT_FORWARD, PORT_HTTP, PORT_NEXT_HOP, PORT_PREV_HOP
from roles import end_actor, initial_actor, middle_actor, group_initial_actor, group_fork_actor
from sockets_script import ReplyQueueRegistry, run_next_hop_server, run_prev_hop_server

# ---------------------------------------------------------------------------
# Topology
# ---------------------------------------------------------------------------

with open("topology.yaml", "r") as fh:
    dic_ips: dict = yaml.safe_load(fh)

dic_ips.pop("ssh", None)


# ---------------------------------------------------------------------------
# Self-identification
# ---------------------------------------------------------------------------

hostname = socket.gethostname()
my_ip    = socket.gethostbyname(hostname)

# Prefer an explicit env-var injected by the k8s deployment patch so the
# container always knows its identity, even behind NAT or in kind clusters
# where the pod IP does not match the topology's KME IP.
_env_node = os.environ.get("KME_NODE_NAME")
if _env_node:
    # Find the domain for this node name directly
    my_domain, my_node, my_kme = None, None, None
    for domain, nodes in dic_ips.items():
        if _env_node in nodes:
            my_domain = domain
            my_node   = _env_node
            for k in nodes[_env_node]["elements"]:
                if k.startswith("kme"):
                    my_kme = k
                    break
            break
    if my_node is None:
        raise RuntimeError(f"KME_NODE_NAME='{_env_node}' not found in topology.yaml")
else:
    my_domain, my_node, my_kme = find_node_by_kme_ip(dic_ips, my_ip)

if my_node is None:
    raise RuntimeError(
        f"Could not map my_ip={my_ip} to any KME entry in topology.yaml. "
        "Set KME_NODE_NAME env-var to override."
    )

print(f"[init] domain={my_domain}  node={my_node}  kme={my_kme}  ip={my_ip}")

# node → KME IP, as reachable from THIS node (handles multi-homed KMEs)
kme_dic: dict[str, str] = build_kme_dic(dic_ips, my_node=my_node)
print(f"[init] kme_dic={kme_dic}")

# ---------------------------------------------------------------------------
# Graph
# ---------------------------------------------------------------------------

G, neighbor_domains = build_topology_graph_and_border_colors(dic_ips, my_node)

# ---------------------------------------------------------------------------
# Key store
# ---------------------------------------------------------------------------

keys_dic:      dict[str, bytes] = {}
keys_dic_lock: threading.Lock   = threading.Lock()


def retrieve_key(key_id: str) -> tuple[bytes | None, str]:
    with keys_dic_lock:
        return keys_dic.get(key_id), key_id


# ---------------------------------------------------------------------------
# Shared registry
# ---------------------------------------------------------------------------

registry = ReplyQueueRegistry()


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class KMEHandler(BaseHTTPRequestHandler):
    """
    ETSI-014 style interface:
      GET /api/v1/keys/enc_keys?src=NODE&dst=NODE&size=BITS
      GET /api/v1/keys/dec_keys?key_ID=UUID
    """

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"[HTTP] {self.address_string()} - {fmt % args}")

    def _send_json(self, status: int, body: dict) -> None:
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    @staticmethod
    def _get_param(params: dict, *names: str) -> str | None:
        """Return the first present query param among *names* (case-insensitive)."""
        lowered = {k.lower(): v for k, v in params.items()}
        for name in names:
            v = lowered.get(name.lower())
            if v:
                return v[0]
        return None

    def do_GET(self) -> None:
        # Any failure (device error, unknown node, unreachable peer) is returned
        # to the SAE as HTTP 500 with its cause instead of dropping the connection.
        try:
            self._handle_get()
        except Exception as e:
            traceback.print_exc()
            try:
                self._send_json(500, {"error": f"{type(e).__name__}: {e}"})
            except Exception:
                pass

    def _handle_get(self) -> None:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        src    = self._get_param(params, "src")
        size   = self._get_param(params, "size")
        key_id = self._get_param(params, "key_ID", "key_id", "keyID")

        # dst can be multi-valued for group keys — keep the full list
        lowered = {k.lower(): v for k, v in params.items()}
        dsts    = lowered.get("dst", [])          # list, e.g. ["node7", "node8"]
        dst     = dsts[0] if len(dsts) == 1 else None   # single-dst convenience

        print(f"[HTTP] path={parsed.path} params={params} "
              f"(src={src} dst={dsts} size={size} key_id={key_id})")

        ete_key    = None
        ete_key_id = None

        # size is in bits (ETSI GS QKD 014); keys are whole bytes
        if size is not None:
            if not size.isdigit() or int(size) <= 0 or int(size) % 8:
                self._send_json(400, {"error": f"size must be a positive multiple of 8 bits, got {size!r}"})
                return

        print(f"[DEBUG] path={parsed.path!r} dsts={dsts!r} size={size!r} key_id={key_id!r} "
              f"len_dsts={len(dsts)}")

        if parsed.path.endswith("/enc_keys") and size and not key_id and len(dsts) == 1:
            print("[HTTP] enc_keys → initial_actor")
            ete_key, ete_key_id = initial_actor(
                dic_ips, G, src, dst, int(size),
                my_domain, my_node, kme_dic, PORT_FORWARD,
            )

        elif parsed.path.endswith("/enc_keys") and size and len(dsts) >= 2:
            print(f"[HTTP] grp_keys → group_initial_actor dsts={dsts}")
            ete_key, ete_key_id = group_initial_actor(
                dic_ips, G, src, dsts, int(size),
                my_domain, my_node, kme_dic,
            )

        elif parsed.path.endswith("/dec_keys") and key_id and not size:
            print(f"[HTTP] dec_keys → retrieve_key(key_ID={key_id})")
            ete_key, ete_key_id = retrieve_key(key_id)
            if ete_key is None:
                print(f"[HTTP] dec_keys: key_ID={key_id} not found in store")
                self._send_json(404, {"error": f"key_ID {key_id} not found"})
                return

        if ete_key:
            self._send_json(200, {
                "key":    base64.b64encode(ete_key).decode("ascii"),
                "key_ID": ete_key_id,
            })
        else:
            self._send_json(500, {"error": "Key not found or generation failed"})


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    t_next = threading.Thread(
        target=run_next_hop_server,
        args=(
            "0.0.0.0", PORT_NEXT_HOP, PORT_FORWARD,
            G, my_node, my_domain,
            registry, middle_actor, end_actor, group_fork_actor,
            dic_ips, kme_dic, keys_dic, keys_dic_lock,
        ),
        daemon=True,
    )
    t_prev = threading.Thread(
        target=run_prev_hop_server,
        args=("0.0.0.0", PORT_PREV_HOP, registry),
        daemon=True,
    )
    t_next.start()
    t_prev.start()

    web_server = ThreadedHTTPServer(("0.0.0.0", PORT_HTTP), KMEHandler)
    print(f"[HTTP] listening on 0.0.0.0:{PORT_HTTP}")
    try:
        web_server.serve_forever()
    except KeyboardInterrupt:
        web_server.shutdown()
        web_server.server_close()
        print("KME server stopped")