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
import re
import socket
import threading
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlparse

import os
import secrets
import uuid

import yaml

from auxiliary_functions import (
    build_kme_dic,
    build_topology_graph_and_border_colors,
    find_node_by_kme_ip,
)
from constants import PORT_FORWARD, PORT_HTTP, PORT_NEXT_HOP, PORT_PREV_HOP
from interdomain import NODEPORT_HTTP, InterDomain, NotifyingKeyStore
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

keys_dic:      NotifyingKeyStore = NotifyingKeyStore()
keys_dic_lock: threading.Lock    = threading.Lock()


def retrieve_key(key_id: str) -> tuple[bytes | None, str]:
    with keys_dic_lock:
        return keys_dic.get(key_id), key_id


# ---------------------------------------------------------------------------
# Shared registry
# ---------------------------------------------------------------------------

registry = ReplyQueueRegistry()


# ---------------------------------------------------------------------------
# Inter-domain (EHU <-> UC3M) support
# ---------------------------------------------------------------------------

CONTROLLER_URL = os.environ.get("CONTROLLER_URL") or None
print(f"[init] controller={CONTROLLER_URL or 'none (inter-domain routing disabled)'}")


def _relay_existing_key(dst: str, key: bytes, key_id: str) -> None:
    """Relay an already existing key inside UC3M, keeping its key_ID."""
    initial_actor(dic_ips, G, my_node, dst, len(key) * 8,
                  my_domain, my_node, kme_dic, PORT_FORWARD,
                  ete_key=key, ete_key_id=key_id)


interdomain = InterDomain(my_node, kme_dic, NODEPORT_HTTP, CONTROLLER_URL,
                          keys_dic, keys_dic_lock, _relay_existing_key)
keys_dic.hook = interdomain.on_key_stored


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class UnsupportedRequest(Exception):
    """A well-formed request this KME cannot serve (maps to HTTP 400)."""


# ETSI GS QKD 014 path: /api/v1/keys/{SAE_ID}/{enc_keys|dec_keys|status}
# (the legacy /api/v1/keys/enc_keys has no SAE segment, so it never matches)
_ETSI_PATH = re.compile(r"/api/v1/keys/(?P<sae>[^/]+)/(?P<op>enc_keys|dec_keys|status)/?$")

# Values advertised in GET .../status and used as ETSI-014 defaults.
# Keys are generated on demand, so the counts are nominal.
DEFAULT_KEY_SIZE    = 256      # bits, used when an ETSI request omits size
MAX_KEY_PER_REQUEST = 128
MAX_KEY_SIZE        = 8192
MIN_KEY_SIZE        = 8
MAX_KEY_COUNT       = 100000
MAX_SAE_ID_COUNT    = 16       # additional_slave_SAE_IDs per request


def _generate_key(src: str, dsts: list[str], size: int) -> tuple[bytes | None, str | None]:
    """
    Create one end-to-end key from *src* to *dsts* (size in bits).
    Shared by the legacy and the ETSI-014 interfaces.
    """
    if len(dsts) == 1 and dsts[0] not in G.nodes:
        # Destination in another domain: the controller picks a UC3M
        # boundary KME and registers the key there; we relay it to that
        # boundary under the same key_ID, and the boundary pushes it on.
        dst        = dsts[0]
        ete_key_id = str(uuid.uuid4())
        boundary   = interdomain.request_route(src, dst, size, ete_key_id)
        if boundary == my_node:
            ete_key = secrets.token_bytes(size // 8)
            with keys_dic_lock:
                keys_dic[ete_key_id] = ete_key           # hook pushes it to the peer
            return ete_key, ete_key_id
        print(f"[HTTP] enc_keys (inter-domain) → initial_actor to boundary {boundary}")
        return initial_actor(dic_ips, G, src, boundary, size,
                             my_domain, my_node, kme_dic, PORT_FORWARD,
                             ete_key_id=ete_key_id)

    if len(dsts) == 1:
        print("[HTTP] enc_keys → initial_actor")
        return initial_actor(dic_ips, G, src, dsts[0], size,
                             my_domain, my_node, kme_dic, PORT_FORWARD)

    if any(d not in G.nodes for d in dsts):
        raise UnsupportedRequest("group keys to other domains are not supported")

    print(f"[HTTP] grp_keys → group_initial_actor dsts={dsts}")
    return group_initial_actor(dic_ips, G, src, dsts, size,
                               my_domain, my_node, kme_dic)


class KMEHandler(BaseHTTPRequestHandler):
    """
    Two SAE-facing interfaces, served side by side:

    Legacy (unchanged):
      GET /api/v1/keys/enc_keys?src=NODE&dst=NODE&size=BITS
      GET /api/v1/keys/dec_keys?key_ID=UUID
      → {"key": ..., "key_ID": ...}

    ETSI GS QKD 014 (no client certificates; the master SAE is this KME's node):
      GET  /api/v1/keys/{slave_SAE_ID}/enc_keys?number=N&size=BITS
      POST /api/v1/keys/{slave_SAE_ID}/enc_keys   {number, size, additional_slave_SAE_IDs}
      GET  /api/v1/keys/{master_SAE_ID}/dec_keys?key_ID=UUID
      POST /api/v1/keys/{master_SAE_ID}/dec_keys  {key_IDs: [{key_ID}]}
      GET  /api/v1/keys/{slave_SAE_ID}/status
      → {"keys": [{"key_ID": ..., "key": ...}]}, errors as {"message": ...}
    The SAE_ID is a node name; an unknown one is treated as an SAE of
    another domain and routed through the UC3M controller.

    Inter-domain (ETSI GS QKD 020 style):
      POST /kmapi/v1/ext_keys        key pushed by the peer domain's boundary KME
      POST /kmapi/v1/ext_keys/ack    peer confirms its target SAE has our key
      POST /kme/v1/outbound          controller registers an outbound key here
      GET  /kme/v1/delivered?key_ID  is the key stored here? (no key material)
      GET  /kme/v1/ext_status?key_ID inter-domain status of a key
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
            parsed = urlparse(self.path)
            m = _ETSI_PATH.search(parsed.path)
            if m:
                self._handle_etsi(m.group("op"), m.group("sae"),
                                  parse_qs(parsed.query), body=None)
            else:
                self._handle_get()
        except Exception as e:
            traceback.print_exc()
            try:
                self._send_json(500, {"error": f"{type(e).__name__}: {e}"})
            except Exception:
                pass

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body   = json.loads(self.rfile.read(length) or b"{}")
            path   = urlparse(self.path).path
            print(f"[HTTP] POST {path} from {self.client_address[0]}")
            m = _ETSI_PATH.search(path)
            if m and m.group("op") != "status":
                self._handle_etsi(m.group("op"), m.group("sae"), {}, body=body)
            elif path.endswith("/kmapi/v1/ext_keys/ack"):
                self._send_json(200, interdomain.handle_ack(body))
            elif path.endswith("/kmapi/v1/ext_keys"):
                code, reply = interdomain.handle_ext_keys(body, lambda n: n in G.nodes)
                self._send_json(code, reply)
            elif path.endswith("/kme/v1/outbound"):
                self._send_json(200, interdomain.register_outbound(body))
            else:
                self._send_json(404, {"error": f"unknown path {path}"})
        except (ValueError, KeyError) as e:
            self._send_json(400, {"error": f"{type(e).__name__}: {e}"})
        except Exception as e:
            traceback.print_exc()
            try:
                self._send_json(500, {"error": f"{type(e).__name__}: {e}"})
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
        Standard ETSI-014 request. *sae* is the slave SAE for enc_keys/status
        and the master SAE for dec_keys. Without client certificates the caller
        is assumed to be the SAE attached to this KME, so src = my_node.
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
        with keys_dic_lock:
            stored = len(keys_dic)
        self._send_json(200, {
            "source_KME_ID":       my_node,
            "target_KME_ID":       slave if slave in G.nodes else "external",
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
                # ETSI-014: the whole request fails if any key_ID is unknown
                raise UnsupportedRequest(f"key_ID {kid} not found")
            keys.append({"key_ID": kid,
                         "key":    base64.b64encode(ete_key).decode("ascii")})
        print(f"[HTTP] dec_keys (ETSI-014) master_SAE={master} returned {len(keys)} key(s)")
        self._send_json(200, {"keys": keys})

    # -----------------------------------------------------------------------
    # Legacy interface (src/dst in the query string) and internal endpoints
    # -----------------------------------------------------------------------

    def _handle_get(self) -> None:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path.endswith("/kme/v1/delivered"):
            kid = self._get_param(params, "key_ID", "key_id")
            with keys_dic_lock:
                present = kid in keys_dic
            self._send_json(200, {"key_ID": kid, "delivered": present})
            return
        if parsed.path.endswith("/kme/v1/ext_status"):
            kid = self._get_param(params, "key_ID", "key_id")
            st  = interdomain.status(kid) if kid else None
            if st is None:
                self._send_json(404, {"error": f"no inter-domain state for key_ID {kid}"})
            else:
                self._send_json(200, {"key_ID": kid, **st})
            return
        src    = self._get_param(params, "src")
        size   = self._get_param(params, "size")
        key_id = self._get_param(params, "key_ID", "key_id", "keyID")

        # dst can be multi-valued for group keys — keep the full list
        lowered = {k.lower(): v for k, v in params.items()}
        dsts    = lowered.get("dst", [])          # list, e.g. ["node7", "node8"]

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

        if (parsed.path.endswith("/enc_keys") and size and dsts
                and (len(dsts) >= 2 or not key_id)):
            try:
                ete_key, ete_key_id = _generate_key(src, dsts, int(size))
            except UnsupportedRequest as e:
                self._send_json(400, {"error": str(e)})
                return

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
