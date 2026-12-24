# C56.01: образец для takt-openbao; takt-install подставляет адреса и TLS.
# Только loopback без TLS: центр и OpenBao на одном узле; иначе — listener с TLS (C05/C11/C13).
disable_mlock = true
ui = false
api_addr = "http://127.0.0.1:8200"
cluster_addr = "https://127.0.0.1:8201"
storage "raft" {
  path = "/var/lib/takt-bao"
  node_id = "takt-1"
}
listener "tcp" {
  address = "127.0.0.1:8200"
  tls_disable = true
}

# C11: private persistent audit; tokens and secret fields retain default HMAC masking.
audit "file" "surveyscan" {
  description = "SurveyScan local development audit"
  options {
    file_path = "/var/lib/takt-bao/surveyscan-audit.jsonl"
    log_raw = "false"
  }
}
