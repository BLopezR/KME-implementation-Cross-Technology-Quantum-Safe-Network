"""
roles.py
────────
The three roles a KME may play during a key-relay session.

  initial_actor – SAE-facing KME that originates the end-to-end key
  middle_actor  – intermediate KME(s) that relay the encrypted key
  end_actor     – destination KME that stores the recovered key
"""

from __future__ import annotations

import secrets
import threading
import uuid
from queue import Queue

import networkx as nx

from auxiliary_functions import (
    compute_next_segment,
    fetch_qkd_key,
    otp_decrypt,
    otp_encrypt,
    send_encrypted_key,
    send_path_instructions,
)


# ---------------------------------------------------------------------------
# Previous-hop identification
# ---------------------------------------------------------------------------

def _resolve_prev_node(
    role: str,
    petition_id: str,
    prev_node_ip: str,
    sender: str | None,
    kme_dic: dict[str, str],
    dic_ips: dict,
    my_domain: str,
    my_node: str,
) -> str:
    """
    Return the node that sent this relay.

    Each relay message carries the node name of its sender. The TCP source
    address is used only if the name is missing, because NAT (Docker/kind,
    multi-homed hosts) can rewrite it.
    """
    neighbours = dic_ips[my_domain][my_node]["neighbours"]
    by_ip = next((n for n, ip in kme_dic.items() if ip == prev_node_ip), None)

    if sender is not None:
        if sender not in neighbours:
            raise RuntimeError(
                f"{role}: petition={petition_id} sender '{sender}' is not a "
                f"neighbour of {my_node} (neighbours: {list(neighbours)})"
            )
        if by_ip is not None and by_ip != sender:
            print(f"[{role}] petition={petition_id} note: sender={sender} but source "
                  f"IP {prev_node_ip} maps to {by_ip}; using sender")
        return sender

    if by_ip is None:
        raise RuntimeError(
            f"{role}: cannot find node for IP {prev_node_ip} "
            f"(the relay message carried no sender node name)"
        )
    return by_ip


# ---------------------------------------------------------------------------
# initial_actor
# ---------------------------------------------------------------------------

def initial_actor(
    dic_ips: dict,
    G: nx.Graph,
    src: str,
    dst: str,
    sz: int,
    my_domain: str,
    my_node: str,
    kme_dic: dict[str, str],
    port_forward: int,
) -> tuple[bytes, str]:
    """
    Called at the SAE-facing KME that originates the key request.

    1. Generate a random end-to-end key + UUID.
    2. Compute the path segment within my_domain (+ first border hop).
    3. Propagate path instructions to all intermediate KMEs.
    4. Fetch a QKD key toward the first hop and OTP-encrypt the e2e key with it.
    5. Send the encrypted e2e key toward the next hop.
    6. Return (ete_key, ete_key_id) to the HTTP handler.
    """
    ete_key    = secrets.token_bytes(sz // 8)   # sz is in bits (ETSI 014)
    ete_key_id = str(uuid.uuid4())
    print(f"[initial_actor] petition={ete_key_id} src={src} dst={dst} size={sz} "
          f"domain={my_domain} node={my_node}")

    chosen_path, _ = compute_next_segment(src, dst, G, my_domain, dic_ips, kme_dic)
    print(f"[initial_actor] petition={ete_key_id} chosen_path={list(chosen_path.items())}")
    my_next_hop     = send_path_instructions(ete_key_id, chosen_path, sz, dst)
    print(f"[initial_actor] petition={ete_key_id} my_next_hop={my_next_hop}")

    # Fetch QKD key toward the immediate next hop
    my_device          = dic_ips[my_domain][my_node]["neighbours"][my_next_hop[0]]
    key, key_id        = fetch_qkd_key(dic_ips, my_device, my_next_hop[0], sz, ksid=None)

    # Fail loudly here if the QKD device did not hand back an ID. Without it the
    # downstream KME cannot run dec_keys and would silently fetch a fresh,
    # non-matching key, corrupting the OTP and crashing in bytes.fromhex().
    if key_id is None:
        raise RuntimeError(
            f"[initial_actor] petition={ete_key_id}: enc_keys on device "
            f"'{my_device}' toward '{my_next_hop[0]}' returned key_ID=None; aborting."
        )
    print(f"[initial_actor] petition={ete_key_id} fetched enc key via device={my_device} "
          f"toward={my_next_hop[0]} key_ID={key_id} key_len={len(key)}")

    ete_key_enc = otp_encrypt(ete_key, key)

    send_encrypted_key(my_next_hop[1], ete_key_id, key_id, ete_key_enc, sender=my_node)
    print(f"[initial_actor] petition={ete_key_id} relayed encrypted key to "
          f"{my_next_hop[0]} ({my_next_hop[1]})")

    return ete_key, ete_key_id


# ---------------------------------------------------------------------------
# middle_actor
# ---------------------------------------------------------------------------

def middle_actor(
    dic_ips: dict,
    G: nx.Graph,
    petition_id: str,
    my_next_hop_info: list | None,
    size: int,
    dst,                                   # str (single dst) OR list (group trunk)
    my_domain: str,
    my_node: str,
    kme_dic: dict[str, str],
    reply_q: Queue,
    keys_dic: dict = None,                 # needed only for the group-trunk case
    keys_dic_lock: threading.Lock = None,  # needed only for the group-trunk case
) -> None:
    """
    Called at intermediate KMEs that relay the encrypted key.

    my_next_hop_info is the [node, ip] pair forwarded by the previous KME,
    or None when this KME sits at a domain border and must compute its own
    outgoing segment.

    dst is normally a single destination string. For group-key trunk relays
    it is instead a list of all remaining destinations — in that case this
    node must also check whether it is itself one of them and, if so, store
    the key locally in addition to forwarding it onward.
    """
    prev_ksid, ete_key_enc, prev_node_ip, sender = reply_q.get()
    print(f"[middle_actor] petition={petition_id} received relay: "
          f"prev_ksid={prev_ksid} sender={sender} from_ip={prev_node_ip} "
          f"enc_len={len(ete_key_enc) if ete_key_enc else 0}")

    if prev_ksid is None:
        raise RuntimeError(
            f"[middle_actor] petition={petition_id}: previous hop sent key_ID=None; "
            f"cannot run dec_keys. The upstream KME failed to propagate the QKD key_ID."
        )

    prev_node = _resolve_prev_node("middle_actor", petition_id, prev_node_ip, sender,
                                   kme_dic, dic_ips, my_domain, my_node)
    print(f"[middle_actor] petition={petition_id} prev_node={prev_node}")

    prev_dev = dic_ips[my_domain][my_node]["neighbours"][prev_node]
    key, _   = fetch_qkd_key(dic_ips, prev_dev, prev_node, size, ksid=prev_ksid)
    print(f"[middle_actor] petition={petition_id} fetched dec key via device={prev_dev} "
          f"from={prev_node} key_ID={prev_ksid} key_len={len(key)}")
    ete_key  = otp_decrypt(ete_key_enc, key)
    print(f"[middle_actor] petition={petition_id} decrypted e2e key ok ({len(ete_key)} bytes)")

    # ── Group-trunk case: this node may itself be one of the destinations ──
    is_group = isinstance(dst, list)
    if is_group and my_node in dst:
        if keys_dic is None or keys_dic_lock is None:
            raise RuntimeError(
                f"[middle_actor] petition={petition_id}: node {my_node} is a group "
                f"destination but keys_dic was not provided to middle_actor"
            )
        with keys_dic_lock:
            keys_dic[petition_id] = ete_key
        print(f"[middle_actor] petition={petition_id} stored locally "
              f"(this trunk node is also a destination); ready for dec_keys retrieval")

    # Determine next hop
    if my_next_hop_info is None:
        remaining = [d for d in dst if d != my_node] if is_group else dst
        if is_group and not remaining:
            print(f"[middle_actor] petition={petition_id} no remaining destinations "
                  f"after storing locally; done")
            return
        chosen_path, _ = compute_next_segment(my_node, remaining, G, my_domain, dic_ips, kme_dic)
        my_next_hop    = send_path_instructions(petition_id, chosen_path, size, remaining)
    else:
        my_next_hop = tuple(my_next_hop_info)
    print(f"[middle_actor] petition={petition_id} forwarding to {my_next_hop}")

    fwd_dev         = dic_ips[my_domain][my_node]["neighbours"][my_next_hop[0]]
    fwd_key, fwd_id = fetch_qkd_key(dic_ips, fwd_dev, my_next_hop[0], size, ksid=None)
    if fwd_id is None:
        raise RuntimeError(
            f"[middle_actor] petition={petition_id}: enc_keys on device '{fwd_dev}' "
            f"toward '{my_next_hop[0]}' returned key_ID=None; aborting."
        )
    print(f"[middle_actor] petition={petition_id} fetched fwd key via device={fwd_dev} "
          f"toward={my_next_hop[0]} key_ID={fwd_id}")
    ete_key_enc = otp_encrypt(ete_key, fwd_key)

    send_encrypted_key(my_next_hop[1], petition_id, fwd_id, ete_key_enc, sender=my_node)
    print(f"[middle_actor] petition={petition_id} relayed encrypted key to "
          f"{my_next_hop[0]} ({my_next_hop[1]})")


# ---------------------------------------------------------------------------
# end_actor
# ---------------------------------------------------------------------------

def end_actor(
    dic_ips: dict,
    my_domain: str,
    my_node: str,
    petition_id: str,
    size: int,
    kme_dic: dict[str, str],
    keys_dic: dict,
    keys_dic_lock: threading.Lock,
    reply_q: Queue,
) -> None:
    """
    Called at the destination KME; recovers the e2e key and stores it.
    """
    prev_ksid, ete_key_enc, prev_node_ip, sender = reply_q.get()
    print(f"[end_actor] petition={petition_id} received relay: "
          f"prev_ksid={prev_ksid} sender={sender} from_ip={prev_node_ip}")

    if prev_ksid is None:
        raise RuntimeError(
            f"[end_actor] petition={petition_id}: previous hop sent key_ID=None; "
            f"cannot run dec_keys to recover the end-to-end key."
        )

    prev_node = _resolve_prev_node("end_actor", petition_id, prev_node_ip, sender,
                                   kme_dic, dic_ips, my_domain, my_node)

    prev_dev  = dic_ips[my_domain][my_node]["neighbours"][prev_node]
    key, _    = fetch_qkd_key(dic_ips, prev_dev, prev_node, size, ksid=prev_ksid)
    print(f"[end_actor] petition={petition_id} fetched dec key via device={prev_dev} "
          f"from={prev_node} key_ID={prev_ksid}")

    ete_key  = otp_decrypt(ete_key_enc, key)

    with keys_dic_lock:
        keys_dic[petition_id] = ete_key
    print(f"[end_actor] petition={petition_id} stored e2e key ({len(ete_key)} bytes); "
          f"ready for dec_keys retrieval")

def _send_key_to_hops(
    role: str,
    petition_id: str,
    ete_key: bytes,
    hops: list[tuple],
    dic_ips: dict,
    my_domain: str,
    my_node: str,
    size: int,
) -> None:
    """Encrypt *ete_key* with a fresh link key per hop and send the copies in
    parallel. A failing branch is logged and does not stop the others."""
    def _one(hop: tuple) -> None:
        try:
            dev         = dic_ips[my_domain][my_node]["neighbours"][hop[0]]
            key, key_id = fetch_qkd_key(dic_ips, dev, hop[0], size, ksid=None)
            if key_id is None:
                raise RuntimeError(f"enc_keys on '{dev}' returned key_ID=None")
            send_encrypted_key(hop[1], petition_id, key_id, otp_encrypt(ete_key, key),
                               sender=my_node)
            print(f"[{role}] petition={petition_id} sent key to {hop[0]}")
        except Exception as e:
            print(f"[{role}] petition={petition_id} branch via {hop[0]} FAILED: "
                  f"{type(e).__name__}: {e}")

    threads = [threading.Thread(target=_one, args=(h,), daemon=True) for h in hops]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


def group_initial_actor(
    dic_ips: dict,
    G: nx.Graph,
    src: str,
    dsts: list[str],
    sz: int,
    my_domain: str,
    my_node: str,
    kme_dic: dict[str, str],
) -> tuple[bytes, str]:
    """
    Originates a group key toward multiple destinations.

    Destinations sharing a first hop travel together as one copy; that hop
    becomes a fork and splits them further (see plan_group_fanout).
    """
    from auxiliary_functions import plan_group_fanout

    ete_key    = secrets.token_bytes(sz // 8)   # sz is in bits (ETSI 014)
    ete_key_id = str(uuid.uuid4())
    print(f"[group_initial_actor] petition={ete_key_id} src={src} dsts={dsts} size={sz}")

    hops = plan_group_fanout(ete_key_id, my_node, dsts, G, my_domain, dic_ips, kme_dic, sz)
    print(f"[group_initial_actor] petition={ete_key_id} first hops={[h[0] for h in hops]}")
    _send_key_to_hops("group_initial_actor", ete_key_id, ete_key, hops,
                      dic_ips, my_domain, my_node, sz)
    return ete_key, ete_key_id


def group_fork_actor(
    dic_ips: dict,
    G: nx.Graph,
    petition_id: str,
    dsts: list[str],
    size: int,
    my_domain: str,
    my_node: str,
    kme_dic: dict[str, str],
    reply_q: Queue,
    keys_dic: dict,
    keys_dic_lock: threading.Lock,
) -> None:
    """
    Runs on a node that serves several destinations of a group key.
    Decrypts the key once, stores it if this node is a destination, then
    plans the next level of the tree for the remaining destinations.
    """
    from auxiliary_functions import plan_group_fanout

    prev_ksid, ete_key_enc, prev_node_ip, sender = reply_q.get()
    print(f"[group_fork_actor] petition={petition_id} received relay "
          f"sender={sender} from_ip={prev_node_ip}")

    if prev_ksid is None:
        raise RuntimeError(
            f"[group_fork_actor] petition={petition_id}: key_ID=None from prev hop"
        )

    prev_node = _resolve_prev_node("group_fork_actor", petition_id, prev_node_ip, sender,
                                   kme_dic, dic_ips, my_domain, my_node)

    prev_dev = dic_ips[my_domain][my_node]["neighbours"][prev_node]
    key, _   = fetch_qkd_key(dic_ips, prev_dev, prev_node, size, ksid=prev_ksid)
    ete_key  = otp_decrypt(ete_key_enc, key)
    print(f"[group_fork_actor] petition={petition_id} decrypted e2e key ({len(ete_key)} bytes)")

    if my_node in dsts:
        with keys_dic_lock:
            keys_dic[petition_id] = ete_key
        print(f"[group_fork_actor] petition={petition_id} stored locally "
              f"(this node is a destination); ready for dec_keys retrieval")

    remaining = [d for d in dsts if d != my_node]
    if not remaining:
        print(f"[group_fork_actor] petition={petition_id} no further branches; done")
        return

    hops = plan_group_fanout(petition_id, my_node, remaining, G, my_domain,
                             dic_ips, kme_dic, size)
    _send_key_to_hops("group_fork_actor", petition_id, ete_key, hops,
                      dic_ips, my_domain, my_node, size)
    print(f"[group_fork_actor] petition={petition_id} all branches handled; done")