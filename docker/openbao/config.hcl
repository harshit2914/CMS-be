# OpenBao server for the CMS keys (ADR-008). Same file locally and on servers.
# Reachable only on the compose network (no published port), so the listener is plain HTTP inside it.

ui            = false
disable_mlock = true                 # recommended with integrated (raft) storage

api_addr     = "http://openbao:8200"
cluster_addr = "http://openbao:8201"

storage "raft" {
  path    = "/openbao/file"          # a named volume; the image owns this folder
  node_id = "vnx-cms-openbao-1"
}

# Every request (sign, encrypt, decrypt) is logged with who made it; values are HMAC'd, never written in clear.
# OpenBao turns audit devices on from config only, not by API.
audit "file" "file" {
  options {
    file_path = "/openbao/logs/audit.log"
  }
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}
