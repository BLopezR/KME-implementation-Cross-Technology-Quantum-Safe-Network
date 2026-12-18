# --- PORTS -----------------------------------------------
# Internal listen ports (inside the container / pod)
PORT_NEXT_HOP = 65432   # receives (petition_id, next_hop, size, dst) from the previous KME
PORT_PREV_HOP = 65431   # receives (petition_id, key_ID, encrypted_key, sender_node) from the previous KME
PORT_HTTP     = 65435   # ETSI-014 REST interface for SAEs (NodePort 30005)
 
# NodePort values exposed on the host / k8s Service — used when dialling peer KMEs
PORT_FORWARD  = 30003   # forwards path instructions to peer KMEs   (maps to PORT_NEXT_HOP)
PORT_RELAY    = 30001   # sends encrypted key + key_ID to peer KMEs (maps to PORT_PREV_HOP)
 