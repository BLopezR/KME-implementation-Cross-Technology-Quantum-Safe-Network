"""
interdomain.py
──────────────
Inter-domain key delivery for a UC3M KME (EHU–UC3M interoperation, slides 4–5).

Roles a KME can play here:

  * SOURCE KME   – an SAE asks for a key whose destination is not in the UC3M
                   topology. The KME asks the UC3M controller for a route
                   (request_route), then relays the key inside UC3M to the
                   boundary KME the controller chose, using the normal relay.

  * BOUNDARY KME (outbound) – the controller registers the petition here first
                   (register_outbound). When the relayed key is stored, the
                   key-store hook (on_key_stored) pushes it to the peer domain's
                   boundary KME with ETSI 020  POST …/kmapi/v1/ext_keys.

  * BOUNDARY KME (inbound) – the peer domain's boundary KME pushes a key with
                   ext_keys (handle_ext_keys). The key is relayed inside UC3M to
                   the target SAE's KME under the key_ID the peer domain chose,
                   and once it is there an ACK is POSTed to ack_callback_url.

The key_ID is the same end to end, so the SAEs on both sides refer to one key
with one ID. State is kept in memory, like the rest of the KME.
"""

from __future__ import annotations

import base64
import json
import threading
import time
import uuid
from typing import Callable

import requests

CONTROLLER_TIMEOUT = 30      # s, route negotiation includes the peer controller
EXT_KEYS_TIMEOUT   = 15      # s, POST ext_keys to the peer boundary KME
DELIVERY_TIMEOUT   = 120     # s, wait for an inbound key to reach its target KME
DELIVERY_POLL      = 1.0     # s


class InterDomain:
    def __init__(
        self,
        my_node: str,
        kme_dic: dict[str, str],
        http_port: int,
        controller_url: str | None,
        keys_dic: dict,
        keys_dic_lock: threading.Lock,
        relay: Callable[[str, bytes, str], None],
    ) -> None:
        """
        relay(dst, ete_key, key_id) must start the normal UC3M relay of
        *ete_key* from this node to *dst* under *key_id* (initial_actor).
        """
        self.my_node        = my_node
        self.kme_dic        = kme_dic
        self.http_port      = http_port
        self.controller_url = controller_url.rstrip("/") if controller_url else None
        self.keys_dic       = keys_dic
        self.keys_lock      = keys_dic_lock
        self.relay          = relay

        self.lock     = threading.Lock()
        self.outbound: dict[str, dict] = {}   # key_ID → registration + status
        self.inbound:  dict[str, dict] = {}   # key_ID → status

    # ── source KME ──────────────────────────────────────────────────────────

    def request_route(self, src: str, dst: str, size: int, key_id: str) -> str:
        """Ask the UC3M controller for a route to an external SAE.
        Returns the UC3M boundary node the key must be relayed to."""
        if not self.controller_url:
            raise RuntimeError(
                f"destination {dst!r} is not in the UC3M topology and no "
                f"CONTROLLER_URL is configured for inter-domain routing"
            )
        body = {
            "request_id":       str(uuid.uuid4()),
            "key_ID":           key_id,
            "initiator_sae_id": src,
            "target_sae_id":    dst,
            "initiator_kme":    self.my_node,
            "size":             size,
        }
        print(f"[interdomain] key_ID={key_id} asking controller for route {src} -> {dst}")
        r = requests.post(f"{self.controller_url}/controller/v1/kme_request",
                          json=body, timeout=CONTROLLER_TIMEOUT)
        data = r.json() if r.content else {}
        if r.status_code != 200 or not _truthy(data.get("accepted")):
            raise RuntimeError(
                f"controller refused route to {dst!r}: HTTP {r.status_code} "
                f"{data.get('reason') or data.get('error') or data}"
            )
        boundary = data["boundary_node"]
        print(f"[interdomain] key_ID={key_id} route accepted: UC3M boundary={boundary} "
              f"peer boundary={data.get('peer_boundary_kme')}")
        return boundary

    # ── boundary KME, outbound ──────────────────────────────────────────────

    def register_outbound(self, reg: dict) -> dict:
        """Called by the controller before the key is relayed here."""
        required = ("key_ID", "ext_keys_url", "initiator_sae_id", "target_sae_id")
        missing = [k for k in required if not reg.get(k)]
        if missing:
            raise ValueError(f"missing fields: {missing}")
        with self.lock:
            self.outbound[reg["key_ID"]] = dict(reg, status="registered",
                                               registered_at=time.time())
        print(f"[interdomain] key_ID={reg['key_ID']} outbound registered -> "
              f"{reg['ext_keys_url']}")
        return {"status": "registered", "key_ID": reg["key_ID"]}

    def on_key_stored(self, key_id: str) -> None:
        """Key-store hook: runs whenever a key is stored in this KME."""
        with self.lock:
            reg = self.outbound.get(key_id)
            if not reg or reg["status"] != "registered":
                return
            reg["status"] = "pushing"
        threading.Thread(target=self._push_ext_keys, args=(key_id,), daemon=True).start()

    def _push_ext_keys(self, key_id: str) -> None:
        with self.keys_lock:
            key = self.keys_dic.get(key_id)
        reg = self.outbound[key_id]
        body = {
            "keys": [{"key_ID": key_id, "key": base64.b64encode(key).decode("ascii")}],
            "initiator_sae_id":   reg["initiator_sae_id"],
            "target_sae_id":      reg["target_sae_id"],
            "ack_callback_url":   reg.get("ack_callback_url") or self._my_ack_url(),
            "extension_optional": {"controller_request_id": reg.get("request_id")},
        }
        try:
            r = requests.post(reg["ext_keys_url"], json=body, timeout=EXT_KEYS_TIMEOUT)
            ok = 200 <= r.status_code < 300
            self._set_out(key_id, status="pushed" if ok else "push_failed",
                          push_http=r.status_code, push_reply=r.text[:300])
            print(f"[interdomain] key_ID={key_id} ext_keys -> {reg['ext_keys_url']} "
                  f"HTTP {r.status_code}")
        except requests.RequestException as e:
            self._set_out(key_id, status="push_failed", push_error=str(e))
            print(f"[interdomain] key_ID={key_id} ext_keys push FAILED: {e}")

    def handle_ack(self, body: dict) -> dict:
        """Peer domain confirms its target SAE has the key."""
        ids = _key_ids(body)
        for kid in ids:
            self._set_out(kid, status="acknowledged", ack=body, acked_at=time.time())
        print(f"[interdomain] ACK received for {ids}: {body.get('status')}")
        return {"status": "ok", "key_IDs": ids}

    # ── boundary KME, inbound ───────────────────────────────────────────────

    def handle_ext_keys(self, body: dict, known_node: Callable[[str], bool]) -> tuple[int, dict]:
        target = body.get("target_sae_id")
        keys   = body.get("keys") or []
        if not target or not keys:
            return 400, {"error": "target_sae_id and keys are required"}
        if not known_node(target):
            return 404, {"error": f"target_sae_id {target!r} is not in this domain"}

        accepted = []
        for k in keys:
            kid = k.get("key_ID") or k.get("key_id")
            try:
                key = base64.b64decode(k["key"], validate=True)
            except Exception:
                return 400, {"error": f"key for key_ID={kid!r} is not valid base64"}
            if not kid or not key:
                return 400, {"error": "every key needs key_ID and key"}
            with self.lock:
                self.inbound[kid] = {"status": "relaying", "target": target,
                                     "initiator": body.get("initiator_sae_id"),
                                     "ack_callback_url": body.get("ack_callback_url")}
            threading.Thread(target=self._deliver_inbound,
                             args=(kid, key, target, body), daemon=True).start()
            accepted.append(kid)
        print(f"[interdomain] ext_keys accepted {accepted} for {target} "
              f"from {body.get('initiator_sae_id')}")
        return 200, {"status": "accepted", "key_IDs": accepted}

    def _deliver_inbound(self, kid: str, key: bytes, target: str, body: dict) -> None:
        try:
            if target == self.my_node:
                with self.keys_lock:
                    self.keys_dic[kid] = key
                delivered = True
            else:
                self.relay(target, key, kid)
                delivered = self._wait_delivered(target, kid)
        except Exception as e:
            print(f"[interdomain] key_ID={kid} inbound relay to {target} FAILED: "
                  f"{type(e).__name__}: {e}")
            delivered = False

        status = "delivered" if delivered else "failed"
        with self.lock:
            self.inbound[kid]["status"] = status
        print(f"[interdomain] key_ID={kid} inbound {status} at {target}")

        ack_url = body.get("ack_callback_url")
        if ack_url:
            ack = {"key_IDs": [kid], "target_sae_id": target, "status": status}
            try:
                r = requests.post(ack_url, json=ack, timeout=EXT_KEYS_TIMEOUT)
                print(f"[interdomain] key_ID={kid} ACK ({status}) -> {ack_url} HTTP {r.status_code}")
            except requests.RequestException as e:
                print(f"[interdomain] key_ID={kid} ACK to {ack_url} FAILED: {e}")

    def _wait_delivered(self, target: str, kid: str) -> bool:
        url = f"http://{self.kme_dic[target]}:{self.http_port}/kme/v1/delivered"
        deadline = time.time() + DELIVERY_TIMEOUT
        while time.time() < deadline:
            try:
                r = requests.get(url, params={"key_ID": kid}, timeout=5)
                if r.ok and r.json().get("delivered"):
                    return True
            except requests.RequestException:
                pass
            time.sleep(DELIVERY_POLL)
        return False

    # ── status ──────────────────────────────────────────────────────────────

    def status(self, key_id: str) -> dict | None:
        with self.lock:
            if key_id in self.outbound:
                s = {k: v for k, v in self.outbound[key_id].items()}
                return {"direction": "outbound", **s}
            if key_id in self.inbound:
                return {"direction": "inbound", **self.inbound[key_id]}
        return None

    # ── helpers ─────────────────────────────────────────────────────────────

    def _set_out(self, key_id: str, **fields) -> None:
        with self.lock:
            if key_id in self.outbound:
                self.outbound[key_id].update(fields)

    def _my_ack_url(self) -> str:
        return f"http://{self.kme_dic[self.my_node]}:{self.http_port}/kmapi/v1/ext_keys/ack"


def _truthy(v) -> bool:
    """The slides write accepted as the string "true"; accept both forms."""
    return v is True or (isinstance(v, str) and v.strip().lower() == "true")


def _key_ids(body: dict) -> list[str]:
    ids = body.get("key_IDs") or body.get("key_ids") or []
    ids = [i.get("key_ID") if isinstance(i, dict) else i for i in ids]
    for k in ("key_ID", "key_id"):
        if body.get(k):
            ids.append(body[k])
    return [i for i in ids if i]


class NotifyingKeyStore(dict):
    """dict that calls *hook(key)* after every store, so the boundary KME learns
    that a relayed key has arrived without changing the relay roles."""

    def __init__(self) -> None:
        super().__init__()
        self.hook: Callable[[str], None] | None = None

    def __setitem__(self, key, value) -> None:
        super().__setitem__(key, value)
        if self.hook:
            try:
                self.hook(key)
            except Exception as e:
                print(f"[keys] store hook failed for {key}: {e}")


# PORT used by peers to reach this KME's HTTP interface (NodePort)
NODEPORT_HTTP = 30005