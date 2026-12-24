cluster_name = "homelab"
api_addr     = "https://192.168.9.164:8200"
cluster_addr = "https://192.168.9.164:8201"
ui           = false

storage "raft" {
  path    = "/var/lib/openbao"
  node_id = "bao-pve"
}

listener "tcp" {
  address         = "192.168.9.164:8200"
  cluster_address = "192.168.9.164:8201"
  tls_cert_file   = "/etc/openbao/tls.crt"
  tls_key_file    = "/etc/openbao/tls.key"
  tls_min_version = "tls13"
  telemetry { disallow_metrics = true }
}

listener "tcp" {
  address         = "127.0.0.1:8200"
  tls_cert_file   = "/etc/openbao/tls.crt"
  tls_key_file    = "/etc/openbao/tls.key"
  tls_min_version = "tls13"
  telemetry { disallow_metrics = true }
}

listener "tcp" {
  address         = "192.168.9.164:8202"
  tls_cert_file   = "/etc/openbao/tls.crt"
  tls_key_file    = "/etc/openbao/tls.key"
  tls_min_version = "tls13"
  telemetry {
    metrics_only                   = true
    unauthenticated_metrics_access = true
  }
}

seal "static" {
  current_key_id = "20261224-1"
  current_key    = "file:///etc/openbao-seal/seal.key"
}

telemetry {
  prometheus_retention_time = "24h"
  disable_hostname          = true
}

# Relative to the service's working directory: a restored copy needs this block unchanged.
audit "file" "file" {
  options { file_path = "audit.log" }
}
