import requests
import ast
import json

# Seconds to wait for a QKD/PQC device before giving up
DEVICE_TIMEOUT = 10

# ---------------------------------------------------------------------------
# Certificate paths for IDQ devices (mTLS)
# ---------------------------------------------------------------------------
CERT_FILE_A = './ETSIA.pem'
CERT_FILE_B = './ETSIB.pem'
KEY_FILE_A  = './ETSIA-key.pem'
KEY_FILE_B  = './ETSIB-key.pem'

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
# IDQ (id Quantique)  – HTTPS + mTLS, ETSI-014
# ---------------------------------------------------------------------------

def get_key_idq(dic: dict, device: str, size: int, KSID: str | None) -> bytes:
    """
    enc_keys → GET  /api/v1/keys/{consumer}/enc_keys?size=<size>
    dec_keys → POST /api/v1/keys/{consumer}/dec_keys  body: {key_IDs:[{key_ID:...}]}

    The IDQ SAE role is encoded in the topology element data:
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
# QD2 (ID Quantique QKD 2) – plain HTTP, non-standard API
# ---------------------------------------------------------------------------

def get_key_qd2(dic: dict, device: str, neighbour: str, size: int, KSID: str | None) -> tuple[bytes, str | None]:
    """
    enc_keys → GET /api/v1/keys/{qnode}/enc_keys?size=<size>
    dec_keys → GET /api/v1/keys/{qnode}/dec_keys?key_ID=<KSID>

    NOTE: this QD2 device is non-standard. Unlike ETSI-014 (which uses POST with
    a {key_IDs:[{key_ID:...}]} body for dec_keys), this device serves *both*
    enc_keys and dec_keys over GET. Sending POST returns 405 Method Not Allowed.

    The QD2 device wraps its response in an outer JSON list whose first element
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
            response = requests.get(url, timeout=DEVICE_TIMEOUT)
        else:
            # This device serves dec_keys over GET with a key_ID query param
            # (POST returns 405 Method Not Allowed).
            url      = f"http://{ip}:8000/api/v1/keys/{qnode}/dec_keys?key_ID={KSID}"
            response = requests.get(url, timeout=DEVICE_TIMEOUT)

        response.raise_for_status()
        outer_list = json.loads(response.content.decode("utf-8"))
        key_data   = ast.literal_eval(outer_list[0])   # unwrap the string-encoded dict
        key        = key_data["key"]

        # The inner dict is non-standard and the ID field name varies between
        # firmware versions ("key_ID", "key_id", "keyID", "id"). The previous
        # code only looked for "key_ID" and silently returned None on a miss,
        # which later made the dec side re-route to enc_keys and fetch a *fresh*
        # (non-matching) key -> OTP garbage -> fromhex() crash several hops away.
        key_id = (
            key_data.get("key_ID")
            or key_data.get("key_id")
            or key_data.get("keyID")
            or key_data.get("id")
        )

        if KSID is None and key_id is None:
            # enc_keys MUST return an ID; if it does not, fail loudly here
            # rather than corrupting the relay downstream.
            print(f"[get_key_qd2] ERROR enc_keys returned no key_ID; "
                  f"inner keys present={list(key_data.keys())} device={device} qnode={qnode}")
            raise RuntimeError(
                f"QD2 enc_keys for {qnode} returned no key_ID (got fields {list(key_data.keys())})"
            )

        print(f"[get_key_qd2] {'enc' if KSID is None else 'dec'} "
              f"device={device} qnode={qnode} size={size} key_ID={key_id}")
        return key.encode(), key_id

    except requests.exceptions.RequestException as e:
        # Do NOT return the error as if it were a key. The previous behaviour
        # returned json.dumps({"error":...}).encode(), which is *bytes* and so
        # slipped past fetch_qkd_key's isinstance(...,bytes) guard, becoming the
        # OTP pad and crashing later in bytes.fromhex(). Fail loudly here.
        print(f"[get_key_qd2] RequestException device={device} qnode={qnode}: {e}")
        raise RuntimeError(
            f"QD2 {'enc' if KSID is None else 'dec'}_keys failed for {qnode} "
            f"({device} @ {ip}): {e}"
        ) from e


# ---------------------------------------------------------------------------
# PQKD (Post-Quantum KD) – plain HTTP, standard ETSI-014
# ---------------------------------------------------------------------------

def get_key_pqkd(dic: dict, device: str, neighbour: str, size: int, KSID: str | None) -> bytes:
    """
    enc_keys → GET /api/v1/keys/{sae}/enc_keys?size=<size>
    dec_keys → GET /api/v1/keys/{sae}/dec_keys?key_ID=<KSID>

    elem[1] is either a single SAE ID (single-target device) or a dict
    {neighbour_node: SAE_ID} for multi-target devices such as pQKD1 / pQKD4.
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


# ---------------------------------------------------------------------------
# EHU – plain HTTP, custom payload
# ---------------------------------------------------------------------------

def get_key_ehu(dic: dict, device: str, size: int, KSID: str | None) -> bytes:
    """
    enc_keys → POST /api/v1/keys/{slave_SAE_ID}/enc_keys
               body: {number, size, additional_slave_SAE_IDs, extension_mandatory (master SAE), ...}

    dec_keys → GET  /api/v1/keys/{slave_SAE_ID}/dec_keys?key_ID=<KSID>
               (EHU does not implement a POST dec_keys endpoint)
    """
    elem = _get_device_data(dic, device)
    if len(elem) < 3 or elem[0] is None:
        return json.dumps({"error": f"Device '{device}' not found or incomplete in topology"}).encode("utf-8")

    kms_ip, slave_SAE_ID, master_SAE_ID = elem[0], elem[1], elem[2]
    headers = {"Content-Type": "application/json"}

    try:
        if KSID is None:
            url     = f"http://{kms_ip}:5001/api/v1/keys/{slave_SAE_ID}/enc_keys"
            payload = {
                "number":                   1,
                "size":                     int(size),
                "additional_slave_SAE_IDs": "",
                "extension_mandatory":      str(master_SAE_ID),
                "extension_optional":       "",
            }
            response = requests.post(url, json=payload, headers=headers, timeout=DEVICE_TIMEOUT)
        else:
            url      = f"http://{kms_ip}:5001/api/v1/keys/{slave_SAE_ID}/dec_keys?key_ID={KSID}"
            response = requests.get(url, headers=headers, timeout=DEVICE_TIMEOUT)

        response.raise_for_status()
        return response.content
    except requests.exceptions.RequestException as e:
        return json.dumps({"error": str(e)}).encode("utf-8")
