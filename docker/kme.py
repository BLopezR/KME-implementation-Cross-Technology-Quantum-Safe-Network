"""
kme.py
──────
KME entry point.

Starts three servers:
  • HTTP (PORT_HTTP / NodePort 30005) – ETSI GS QKD 014 interface for SAEs
  • next-hop TCP (PORT_NEXT_HOP)      – receives path instructions from peer KMEs
  • prev-hop TCP (PORT_PREV_HOP)      – receives encrypted keys relayed by peer KMEs
"""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import threading
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlparse

import yaml

from auxiliary_functions import (
    build_kme_dic,
    build_topology_graph_and_border_colors,
    find_node_by_kme_ip,
)
from constants import PORT_FORWARD, PORT_HTTP, PORT_NEXT_HOP, PORT_PREV_HOP
from roles import end_actor, group_fork_actor, group_initial_actor, initial_actor, middle_actor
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

# Deployment sets KME_NODE_NAME to the node name of this KME. Without
# it, the KME looks for its own IP address among the kme elements of the
# topology, which fails inside kind clusters, where the pod IP differs.
_env_node = os.environ.get("KME_NODE_NAME")
if _env_node:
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


class UnsupportedRequest(Exception):
    """A well-formed request this KME cannot serve (maps to HTTP 400)."""


# ETSI GS QKD 014 path: /api/v1/keys/{SAE_ID}/{enc_keys|dec_keys|status}
_ETSI_PATH = re.compile(r"/api/v1/keys/(?P<sae>[^/]+)/(?P<op>enc_keys|dec_keys|status)/?$")

# Values advertised in GET .../status and used as ETSI GS QKD 014 defaults.
# Keys are generated on demand, so the counts are nominal.
DEFAULT_KEY_SIZE    = 256      # bits, used when a request omits size
MAX_KEY_PER_REQUEST = 128
MAX_KEY_SIZE        = 8192
MIN_KEY_SIZE        = 8
MAX_KEY_COUNT       = 100000
MAX_SAE_ID_COUNT    = 16       # additional_slave_SAE_IDs per request


def _generate_key(src: str, dsts: list[str], size: int) -> tuple[bytes | None, str | None]:
    """Create one end-to-end key from *src* to *dsts* (size in bits)."""
    unknown = [d for d in dsts if d not in G.nodes]
    if unknown:
        raise UnsupportedRequest(f"unknown SAE ID(s) {unknown}: not a node in topology.yaml")

    if len(dsts) == 1:
        print("[HTTP] enc_keys → initial_actor")
        return initial_actor(dic_ips, G, src, dsts[0], size,
                             my_domain, my_node, kme_dic, PORT_FORWARD)

    print(f"[HTTP] grp_keys → group_initial_actor dsts={dsts}")
    return group_initial_actor(dic_ips, G, src, dsts, size,
                               my_domain, my_node, kme_dic)


class KMEHandler(BaseHTTPRequestHandler):
    """
    ETSI GS QKD 014 interface (no client certificates; the master SAE is the
    node of this KME):
      GET  /api/v1/keys/{slave_SAE_ID}/enc_keys?number=N&size=BITS
      POST /api/v1/keys/{slave_SAE_ID}/enc_keys   {number, size, additional_slave_SAE_IDs}
      GET  /api/v1/keys/{master_SAE_ID}/dec_keys?key_ID=UUID
      POST /api/v1/keys/{master_SAE_ID}/dec_keys  {key_IDs: [{key_ID}]}
      GET  /api/v1/keys/{slave_SAE_ID}/status
      → {"keys": [{"key_ID": ..., "key": ...}]}, errors as {"message": ...}
    SAE IDs are node names from topology.yaml.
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
        # Any failure (device error, unreachable peer) is returned to the SAE
        # with its cause instead of dropping the connection.
        try:
            parsed = urlparse(self.path)
            m = _ETSI_PATH.search(parsed.path)
            if m:
                self._handle_etsi(m.group("op"), m.group("sae"),
                                  parse_qs(parsed.query), body=None)
            else:
                self._etsi_error(404, f"unknown path {parsed.path}")
        except Exception as e:
            traceback.print_exc()
            try:
                self._etsi_error(500, f"{type(e).__name__}: {e}")
            except Exception:
                pass

    def do_POST(self) -> None:
        try:
            path = urlparse(self.path).path
            m = _ETSI_PATH.search(path)
            if not m or m.group("op") == "status":
                self._etsi_error(404, f"unknown path {path}")
                return
            length = int(self.headers.get("Content-Length") or 0)
            body   = json.loads(self.rfile.read(length) or b"{}")
            self._handle_etsi(m.group("op"), m.group("sae"), {}, body=body)
        except ValueError as e:
            self._etsi_error(400, f"invalid request body: {e}")
        except Exception as e:
            traceback.print_exc()
            try:
                self._etsi_error(500, f"{type(e).__name__}: {e}")
            except Exception:
                pass

    # -----------------------------------------------------------------------
    # ETSI GS QKD 014 interface
    # -----------------------------------------------------------------------

    def _etsi_error(self, status: int, message: str) -> None:
        self._send_json(status, {"message": message})

    @staticmethod
    def _int_field(value: object, name: str, default: int) -> int:
        if value is None or value == "":
            return default
        try:
            return int(value)
        except (TypeError, ValueError):
            raise UnsupportedRequest(f"{name} must be an integer, got {value!r}")

    def _handle_etsi(self, op: str, sae: str, params: dict, body: dict | None) -> None:
        """
        *sae* is the slave SAE for enc_keys/status and the master SAE for
        dec_keys. Without client certificates the caller is assumed to be the
        SAE attached to this KME, so src = my_node.
        """
        print(f"[HTTP] ETSI-014 {'POST' if body is not None else 'GET'} "
              f"op={op} SAE={sae} params={params} body={body}")
        try:
            if op == "status":
                self._etsi_status(sae)
            elif op == "enc_keys":
                self._etsi_enc_keys(sae, params, body)
            else:
                self._etsi_dec_keys(sae, params, body)
        except UnsupportedRequest as e:
            self._etsi_error(400, str(e))
        except Exception as e:
            traceback.print_exc()
            self._etsi_error(503, f"{type(e).__name__}: {e}")

    def _etsi_status(self, slave: str) -> None:
        if slave not in G.nodes:
            raise UnsupportedRequest(f"unknown SAE ID {slave!r}: not a node in topology.yaml")
        with keys_dic_lock:
            stored = len(keys_dic)
        self._send_json(200, {
            "source_KME_ID":       my_node,
            "target_KME_ID":       slave,
            "master_SAE_ID":       my_node,
            "slave_SAE_ID":        slave,
            "key_size":            DEFAULT_KEY_SIZE,
            "stored_key_count":    stored,
            "max_key_count":       MAX_KEY_COUNT,
            "max_key_per_request": MAX_KEY_PER_REQUEST,
            "max_key_size":        MAX_KEY_SIZE,
            "min_key_size":        MIN_KEY_SIZE,
            "max_SAE_ID_count":    MAX_SAE_ID_COUNT,
        })

    def _etsi_enc_keys(self, slave: str, params: dict, body: dict | None) -> None:
        if body is not None:
            number     = body.get("number")
            size       = body.get("size")
            additional = body.get("additional_slave_SAE_IDs") or []
            if isinstance(additional, str):          # tolerate "" / "a,b"
                additional = [s for s in additional.split(",") if s.strip()]
            if body.get("extension_mandatory"):
                raise UnsupportedRequest("extension_mandatory is not supported by this KME")
        else:
            number     = self._get_param(params, "number")
            size       = self._get_param(params, "size")
            additional = []

        number = self._int_field(number, "number", 1)
        size   = self._int_field(size, "size", DEFAULT_KEY_SIZE)

        if not 1 <= number <= MAX_KEY_PER_REQUEST:
            raise UnsupportedRequest(f"number must be 1..{MAX_KEY_PER_REQUEST}, got {number}")
        if not MIN_KEY_SIZE <= size <= MAX_KEY_SIZE or size % 8:
            raise UnsupportedRequest(
                f"size must be a multiple of 8 in {MIN_KEY_SIZE}..{MAX_KEY_SIZE} bits, got {size}")
        if len(additional) > MAX_SAE_ID_COUNT:
            raise UnsupportedRequest(f"at most {MAX_SAE_ID_COUNT} additional_slave_SAE_IDs")

        dsts = [slave] + [str(s) for s in additional if str(s) != slave]
        keys = []
        for _ in range(number):
            ete_key, ete_key_id = _generate_key(my_node, dsts, size)
            if not ete_key or not ete_key_id:
                raise RuntimeError("key generation failed")
            keys.append({"key_ID": ete_key_id,
                         "key":    base64.b64encode(ete_key).decode("ascii")})
        self._send_json(200, {"keys": keys})

    def _etsi_dec_keys(self, master: str, params: dict, body: dict | None) -> None:
        if body is not None:
            key_ids = [k.get("key_ID") for k in body.get("key_IDs") or []
                       if isinstance(k, dict)]
        else:
            key_ids = [self._get_param(params, "key_ID", "key_id", "keyID")]
        key_ids = [k for k in key_ids if k]
        if not key_ids:
            raise UnsupportedRequest("key_ID is required")

        keys = []
        for kid in key_ids:
            ete_key, _ = retrieve_key(kid)
            if ete_key is None:
                # ETSI GS QKD 014: the whole request fails if any key_ID is unknown
                raise UnsupportedRequest(f"key_ID {kid} not found")
            keys.append({"key_ID": kid,
                         "key":    base64.b64encode(ete_key).decode("ascii")})
        print(f"[HTTP] dec_keys master_SAE={master} returned {len(keys)} key(s)")
        self._send_json(200, {"keys": keys})


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    t_next = threading.Thread(
        target=run_next_hop_server,
        args=(
            "0.0.0.0", PORT_NEXT_HOP,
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
