# KME implementation for a cross-technology quantum-safe network

This repository contains the Key Management Entity (KME) used in the testbed described in:

> B. Lopez, A. Diaz-Bricio, I. Vidal and F. Valera, "A Cross-Technology Cloud-Native Framework to enable Experimental Hybrid Quantum-Safe Networks," *IEEE Access*, under review.

The testbed combines three technology domains (physical QKD, PQC-based key delivery and emulated QKD) and runs one KME per site as a containerised microservice. Each KME serves the SAEs (Secure Application Entities) attached to it and relays end-to-end keys hop by hop to the KMEs of other sites, across domains based on different technologies.

> **Research prototype.** This code was written for a laboratory demonstration. It does not authenticate SAEs or peer KMEs and is not intended for production use (see [Security considerations](#security-considerations)).

## How it works

- **One KME per site.** Every KME reads the same `topology.yaml`, which lists the domains, the sites, the devices at each site and which device serves each link.
- **Key generation.** When an SAE requests a key, its KME generates the end-to-end key and its key ID with the operating system's cryptographically secure random number generator.
- **Hop-by-hop relay.** On every hop, the sending KME obtains a link key from the device that serves that hop (QKD device, pQKD device or Quditto node), uses it as a one-time pad over the end-to-end key and sends the ciphertext together with the link-key ID. The receiving KME retrieves the matching link key from its own device, decrypts the end-to-end key and repeats the process towards its next hop. Intermediate KMEs are trusted: they handle the end-to-end key in plaintext.
- **Routing.** Routes are the shortest path in number of hops over the KME topology. Each KME computes the route within its own domain up to the first KME of the next domain, which computes the next segment. Capacity, trust policy and key availability are not checked in advance.
- **Group keys.** A key requested for several destinations is relayed as a tree: destinations whose routes share their first hop receive one copy, which is duplicated where the routes diverge.
- **Retrieval.** The destination KME stores the key in memory, and the slave SAE retrieves it with the key ID that the master SAE sends to it.

## Repository layout

```
docker/
  kme.py                  entry point: HTTP server for SAEs and the two inter-KME servers
  roles.py                relay roles: initial, middle, end and group-fork KMEs
  auxiliary_functions.py  topology graph, routing, one-time pad, inter-KME messaging
  sockets_script.py       TCP servers for inter-KME messages
  get_key.py              clients for each device type
  interdomain.py          inter-domain extension (see below)
  constants.py            ports
  topology_example.yaml   example topology (documentation addresses only)
k8s/
  cluster.yaml            kind cluster definition (one cluster per site)
  deployment.yaml         KME Deployment and NodePort Service
```

## Requirements

- Python 3.10 or later
- Python packages: `networkx`, `PyYAML`, `requests`

```bash
pip install networkx PyYAML requests
```

- For IDQ devices only: the mutual-TLS client certificates and keys `ETSIA.pem`, `ETSIA-key.pem`, `ETSIB.pem` and `ETSIB-key.pem` in the KME's working directory. They are specific to each installation and are **not included** in this repository.

## Configuration

### Topology

Copy the example and adapt it to your deployment:

```bash
cp docker/topology_example.yaml docker/topology.yaml
```

The comments at the top of the example describe the format. In short:

```yaml
<domain>:                      # one key per technology domain
  <node>:                      # one entry per site
    elements:
      kme1:  ["<KME IP>"]      # several IPs for multi-homed hosts
      <device>: [...]          # devices, identified by name prefix: idq*, pqkd*, qd2*
    neighbours:
      <neighbour node>: <device of this site that serves the link>
```

Device names must be unique across the file, and every link must appear in both nodes. Neighbouring nodes in different domains form an inter-domain (bridge) link.

### Environment variables

| Variable | Purpose |
|---|---|
| `KME_NODE_NAME` | Node name of this KME in `topology.yaml` (e.g. `node1`). If unset, the KME looks for its own IP address among the `kmeN` entries. |
| `CONTROLLER_URL` | Optional. Controller used by the inter-domain extension. If unset, inter-domain routing is disabled. |

### Ports

| Purpose | Listens on (container) | Peers dial (NodePort) |
|---|---|---|
| Path instructions from peer KMEs | 65432 | 30003 |
| Encrypted key relay from peer KMEs | 65431 | 30001 |
| HTTP interface for SAEs | 65435 | 30005 |

KMEs listen on the container ports but contact their peers on the NodePorts defined in `constants.py`. This matches the Kubernetes deployment below. To run the KMEs directly on hosts without Kubernetes, either forward the NodePorts to the listen ports or set `PORT_FORWARD` and `PORT_RELAY` in `constants.py` to the listen ports.

## Running

### Directly with Python

```bash
cd docker
cp topology_example.yaml topology.yaml      # then edit it
KME_NODE_NAME=node1 python3 kme.py
```

Repeat on every site, with the same `topology.yaml` and each site's own node name (see the note on ports above).

### On Kubernetes (one kind cluster per site)

The testbed runs one single-node [kind](https://kind.sigs.k8s.io/) cluster per site (`kindest/node:v1.26.6`), with the KME as one pod. No container image is published: build one that contains the files of `docker/`, the dependencies listed above and, if you use IDQ devices, the certificates, and set it in the `image:` field of `k8s/deployment.yaml`. Then, on each site:

```bash
kind create cluster --name kme --config k8s/cluster.yaml
kubectl apply -f k8s/deployment.yaml

# Provide the topology and the node name to the pod
kubectl create configmap topology --from-file=topology.yaml=docker/topology.yaml
kubectl patch deployment kme --type=merge -p '{
  "spec": {"template": {"spec": {
    "volumes": [{"name": "topology-vol", "configMap": {"name": "topology"}}],
    "containers": [{
      "name": "kme",
      "env": [{"name": "KME_NODE_NAME", "value": "node1"}],
      "volumeMounts": [{"name": "topology-vol",
                        "mountPath": "/home/ubuntu/topology.yaml",
                        "subPath": "topology.yaml"}]
    }]
  }}}
}'
```

Adjust `mountPath` to the working directory of your image.

## SAE interface

The SAE ID of each SAE is the node name of the KME it is attached to. The master SAE is the SAE of the KME that receives the request; SAEs are not authenticated.

### ETSI GS QKD 014

| Request | Purpose |
|---|---|
| `GET /api/v1/keys/{slave_SAE_ID}/status` | Status (nominal values: keys are generated on demand) |
| `GET /api/v1/keys/{slave_SAE_ID}/enc_keys?number=N&size=BITS` | Get key |
| `POST /api/v1/keys/{slave_SAE_ID}/enc_keys` | Get key; body `{"number", "size", "additional_slave_SAE_IDs"}` for multi-SAE keys |
| `GET /api/v1/keys/{master_SAE_ID}/dec_keys?key_ID=UUID` | Get key with key ID |
| `POST /api/v1/keys/{master_SAE_ID}/dec_keys` | Get key with key IDs; body `{"key_IDs": [{"key_ID": ...}]}` |

Keys are returned as `{"keys": [{"key_ID": ..., "key": <base64>}]}`, and errors as `{"message": ...}`. The size is in bits, a multiple of 8 between 8 and 8192 (default 256); at most 128 keys per request and 16 additional slave SAEs. `extension_mandatory` is not supported.

Example: a group key from the SAE of `node7` for the SAEs of `node2` and `node4`.

```bash
# Master SAE, attached to the KME of node7
curl -X POST http://<KME7>:30005/api/v1/keys/node2/enc_keys \
     -H 'Content-Type: application/json' \
     -d '{"number": 1, "size": 128, "additional_slave_SAE_IDs": ["node4"]}'

# Slave SAE, attached to the KME of node2, once it has received the key ID
curl "http://<KME2>:30005/api/v1/keys/node7/dec_keys?key_ID=<key_ID>"
```

### Simplified interface

The KMEs also accept a simplified form, with the source and destinations in the query string:

```
GET /api/v1/keys/enc_keys?src=NODE&dst=NODE[&dst=NODE...]&size=BITS
GET /api/v1/keys/dec_keys?key_ID=UUID
→ {"key": <base64>, "key_ID": ...}
```

## Inter-KME protocol

KMEs exchange newline-terminated JSON messages over TCP:

- **Path instruction** (port 65432): `[key_ID, next_hop, size, destination]`. `next_hop` is `[node, ip]`, or `null` for the last KME of a segment; a list of destinations marks a group-key fork.
- **Relay message** (port 65431): `[key_ID, link_key_ID, ciphertext]`, where the ciphertext is the end-to-end key XORed with the link key, in hexadecimal.

A KME identifies the previous KME by the source address of the relay message. Timeouts: 5 s to connect to a peer KME, 10 s for a device response, 5 s to wait for the path instruction that matches a relay message. A failure stops the relay at that hop.

## Supported devices

| Prefix | Device | Access |
|---|---|---|
| `idq` | ID Quantique Cerberis XGR (QKD) | ETSI GS QKD 014 over HTTPS with mutual TLS |
| `pqkd` | Quantum Blockchains pQKD (PQC-based) | ETSI GS QKD 014 over HTTP, port 8082; multi-target devices use one SAE ID per neighbour |
| `qd2` | [Quditto](https://github.com/Networks-it-uc3m/Quditto) emulated QKD node | ETSI GS QKD 014-based API over HTTP, port 8000, with a non-standard response format |
| `qehu` | Key management system of an external domain | Used by the inter-domain extension |

## Inter-domain extension

`interdomain.py` and the `qehu` device type were added after the experiment reported in the paper and are not described there. They let a KME exchange keys with the boundary KME of an independently operated domain, using an interface in the style of ETSI GS QKD 014 / 020 (`/kmapi/v1/ext_keys`, `/kmapi/v1/ext_keys/ack`), with routes negotiated through the controller set in `CONTROLLER_URL`. They are inactive unless `CONTROLLER_URL` is set.

## Security considerations

This implementation follows a trusted-relay model and assumes that all KMEs, devices and SAEs are inside a single secure site:

- SAEs are not authenticated, and any client that reaches a KME and knows a key ID can retrieve the key.
- KMEs are not authenticated to each other, and inter-KME messages are neither encrypted nor integrity-protected (the end-to-end key itself is protected by the one-time pad).
- Every KME on a route handles the end-to-end key in plaintext.
- SAE–KME traffic and KME–device traffic are plain HTTP, except for the IDQ devices (mutual TLS, without verification of the server certificate).
- Keys are kept in memory until the KME restarts and are not erased after retrieval.
- Delivery of a group key is not atomic, and there is no retry or invalidation mechanism.

## Citation

If you use this code, please cite the article above. A BibTeX entry will be added once it is published.

## License

This project is licensed under the [Apache License 2.0](LICENSE), the same license as Quditto.

## Acknowledgements

This work has been partially funded by the project 6GINSPIRE PID2022-137329OB-C42 (MCIN/AEI/10.13039/501100011033), by the project MADQuantum-CM (European Union NextGeneration-EU, Madrid Government and PRTR), and by the EU Horizon Europe project Quantum Security Networks Partnership (QSNP), grant 101114043.
