"""
get_key.py
──────────
Adapters: one function per type of key source. Each one requests a link key
from a key source (enc_keys when KSID is None, dec_keys for that KSID otherwise).
fetch_qkd_key in auxiliary_functions.py picks the adapter from the prefix of
the element name in topology.yaml.
"""

import ast
import json

import requests

# Seconds to wait for a key source before giving up
DEVICE_TIMEOUT = 10   # physical devices
QDT_TIMEOUT    = 30   # Quditto: long emulated links are slow (150 km: ~8.5 s)

# ---------------------------------------------------------------------------
# Client certificates for the QKD devices used in this work (mutual TLS).
# Place them in the certs/ folder before building the image.
# ---------------------------------------------------------------------------
CERT_FILE_A = './certs/ETSIA.pem'
CERT_FILE_B = './certs/ETSIB.pem'
KEY_FILE_A  = './certs/ETSIA-key.pem'
KEY_FILE_B  = './certs/ETSIB-key.pem'

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_device_data(dic: dict, device: str) -> list:
    """Return the element-data list for *device* from any node in the topology."""
    for color in dic.values():
        for node in color.values():
            elements = node.get("elements", {})
            if device in elements:
                return elements[device]
    raise KeyError(f"Device '{device}' not found in topology")


# ---------------------------------------------------------------------------
# QKD devices used in this work (prefix idq) – ETSI GS QKD 014, HTTPS + mTLS
# ---------------------------------------------------------------------------

def get_key_idq(dic: dict, device: str, size: int, KSID: str | None) -> bytes:
    """
    enc_keys → GET  /api/v1/keys/{consumer}/enc_keys?size=<size>
    dec_keys → POST /api/v1/keys/{consumer}/dec_keys  body: {key_IDs:[{key_ID:...}]}

    The SAE role is encoded in the topology element data:
      elem[1] == "ConsumerA"  →  this KME plays the *slave* role  → use cert B
      elem[1] == "ConsumerB"  →  this KME plays the *master* role → use cert A
    """
    elem = _get_device_data(dic, device)
    ip   = elem[0]
    cons = elem[1]

    # Choose certificate pair based on which role *this* container is playing.
    # "ConsumerA" is the alice/master side → present cert B (bob side).
    # "ConsumerB" is the bob/slave  side → present cert A (alice side).
    cert = (CERT_FILE_B, KEY_FILE_B) if "A" in cons else (CERT_FILE_A, KEY_FILE_A)

    try:
        if KSID is None:
            url      = f"https://{ip}:443/api/v1/keys/{cons}/enc_keys?size={size}"
            response = requests.get(url, cert=cert, verify=False, timeout=DEVICE_TIMEOUT)
        else:
            url      = f"https://{ip}:443/api/v1/keys/{cons}/dec_keys"
            payload  = {"key_IDs": [{"key_ID": KSID}]}
            response = requests.post(
                url,
                timeout=DEVICE_TIMEOUT,
                json=payload,
                headers={"Content-Type": "application/json"},
                cert=cert,
                verify=False,
            )
        response.raise_for_status()
        return response.content
    except requests.exceptions.RequestException as e:
        return json.dumps({"error": str(e)}).encode("utf-8")


# ---------------------------------------------------------------------------
# Quditto nodes (prefix qdt) – plain HTTP, non-standard API
# ---------------------------------------------------------------------------

def get_key_qdt(dic: dict, device: str, neighbour: str, size: int, KSID: str | None) -> tuple[bytes, str | None]:
    """
    enc_keys → GET /api/v1/keys/{qnode}/enc_keys?size=<size>
    dec_keys → GET /api/v1/keys/{qnode}/dec_keys?key_ID=<KSID>

    NOTE: the Quditto interface is non-standard. Unlike ETSI-014 (which uses POST with
    a {key_IDs:[{key_ID:...}]} body for dec_keys), this device serves *both*
    enc_keys and dec_keys over GET. Sending POST returns 405 Method Not Allowed.

    Quditto wraps its response in an outer JSON list whose first element
    is a *string-encoded* dict:  ["{'key': '...', 'key_ID': '...'}"]

    Returns (key_bytes, key_ID).  key_ID is None for dec_keys responses because
    the device does not echo it back.
    """
    elem     = _get_device_data(dic, device)
    ip       = elem[0]
    qnode    = "q" + neighbour          # e.g. "node3" → "qnode3"

    try:
        if KSID is None:
            url      = f"http://{ip}:8000/api/v1/keys/{qnode}/enc_keys?size={size}"
            response = requests.get(url, timeout=QDT_TIMEOUT)
        else:
            url      = f"http://{ip}:8000/api/v1/keys/{qnode}/dec_keys?key_ID={KSID}"
            response = requests.get(url, timeout=QDT_TIMEOUT)

        response.raise_for_status()
        outer_list = json.loads(response.content.decode("utf-8"))
        key_data   = ast.literal_eval(outer_list[0])   # unwrap the string-encoded dict
        key        = key_data["key"]

        # The inner dict is non-standard and the name of the ID field varies
        # between versions ("key_ID", "key_id", "keyID", "id").
        key_id = (
            key_data.get("key_ID")
            or key_data.get("key_id")
            or key_data.get("keyID")
            or key_data.get("id")
        )

        if KSID is None and key_id is None:
            # enc_keys must return an ID; without it the peer cannot get the key
            print(f"[get_key_qdt] ERROR enc_keys returned no key_ID; "
                  f"inner keys present={list(key_data.keys())} device={device} qnode={qnode}")
            raise RuntimeError(
                f"Quditto enc_keys for {qnode} returned no key_ID (got fields {list(key_data.keys())})"
            )

        print(f"[get_key_qdt] {'enc' if KSID is None else 'dec'} "
              f"device={device} qnode={qnode} size={size} key_ID={key_id}")
        return key.encode(), key_id

    except requests.exceptions.RequestException as e:
        # Raise instead of returning the error, so it can never be used as a key
        print(f"[get_key_qdt] RequestException device={device} qnode={qnode}: {e}")
        raise RuntimeError(
            f"Quditto {'enc' if KSID is None else 'dec'}_keys failed for {qnode} "
            f"({device} @ {ip}): {e}"
        ) from e


# ---------------------------------------------------------------------------
# PQC-based devices used in this work (prefix pqkd) – ETSI GS QKD 014, plain HTTP
# ---------------------------------------------------------------------------

def get_key_pqkd(dic: dict, device: str, neighbour: str, size: int, KSID: str | None) -> bytes:
    """
    enc_keys → GET /api/v1/keys/{sae}/enc_keys?size=<size>
    dec_keys → GET /api/v1/keys/{sae}/dec_keys?key_ID=<KSID>

    elem[1] is either a single SAE ID (single-target device) or a dict
    {neighbour_node: SAE_ID} for a device connected to several peers.
    """
    elem = _get_device_data(dic, device)
    ip   = elem[0]
    sae  = elem[1][neighbour] if isinstance(elem[1], dict) else elem[1]

    try:
        if KSID is None:
            url      = f"http://{ip}:8082/api/v1/keys/{sae}/enc_keys?size={size}"
            response = requests.get(url, timeout=DEVICE_TIMEOUT)
        else:
            url      = f"http://{ip}:8082/api/v1/keys/{sae}/dec_keys?key_ID={KSID}"
            response = requests.get(url, timeout=DEVICE_TIMEOUT)

        response.raise_for_status()
        return response.content
    except requests.exceptions.RequestException as e:
        return json.dumps({"error": str(e)}).encode("utf-8")
