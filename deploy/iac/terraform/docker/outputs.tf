output "console" {
  description = "Where the GTFO console/API listens on the Docker host (loopback). HTTPS unless tls_disable is set; the default cert is self-signed."
  value       = "${var.tls_disable ? "http" : "https"}://127.0.0.1:${var.console_port}"
}

output "loki" {
  description = "Bundled Loki ready/query endpoint on the Docker host (loopback)."
  value       = "http://127.0.0.1:3100"
}

output "project" {
  description = "Compose project name (use with `docker compose -p` / `docker ps` filters)."
  value       = "gtfo"
}
