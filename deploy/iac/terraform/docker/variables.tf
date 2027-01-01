variable "compose_dir" {
  description = "Absolute path to deploy/ (holds docker-compose.yml, loki-config.yml, Dockerfile). The compose build context resolves relative to this directory, so it must point at the real repo tree on the machine that runs `terraform apply`."
  type        = string
}

variable "generated_dir" {
  description = "Where Terraform writes the env file and compose override (the env file holds the feed password, mode 0600). Point it at a gitignored path (e.g. a data dir) or outside the repo."
  type        = string
}

variable "docker_context" {
  description = "Docker context to deploy to. Must point at a LOCAL Linux engine: the compose build context and loki-config bind mount resolve on this machine."
  type        = string
  default     = "default"
}

variable "shell" {
  description = "Interpreter for local-exec. PowerShell 7 works on Windows and Linux; on a plain Linux host use [\"sh\", \"-c\"]."
  type        = list(string)
  default     = ["pwsh", "-NoProfile", "-NonInteractive", "-Command"]
}

variable "gtfo_image" {
  description = "Image ref/tag for the gtfo console service. The compose file still builds from deploy/Dockerfile and tags the result as this ref, so a custom value renames the locally built image."
  type        = string
  default     = "gtfo:0.1"
}

variable "console_port" {
  description = "Host port (bound to 127.0.0.1) the gtfo console/API is published on. The container always listens on 8960; this is the host side of the mapping."
  type        = number
  default     = 8960

  validation {
    condition     = var.console_port >= 1 && var.console_port <= 65535
    error_message = "console_port must be a TCP port (1-65535)."
  }
}

variable "data_dir" {
  description = "In-container path for GTFO_DATA_DIR. The gtfo-data named volume is mounted here and the entrypoint writes the self-signed TLS pair to <data_dir>/tls. Leave it at /data (the volume mount point) unless you also remount the volume."
  type        = string
  default     = "/data"
}

# ---- TLS (HTTPS is on by default; the entrypoint auto-generates a self-signed cert) ----------

variable "tls_disable" {
  description = "Opt out of TLS and serve plain HTTP (behind a TLS-terminating reverse proxy or on a trusted management LAN). Sets GTFO_TLS_DISABLE=1."
  type        = bool
  default     = false
}

variable "tls_cn" {
  description = "Common Name for the auto-generated self-signed certificate (entrypoint default: gtfo). Empty keeps the entrypoint default."
  type        = string
  default     = ""
}

variable "tls_san" {
  description = "Extra comma-separated SAN entries for the self-signed certificate, e.g. \"DNS:gtfo.example.lan,IP:192.0.2.10\". DNS:localhost,IP:127.0.0.1 are always included. Empty keeps the entrypoint default."
  type        = string
  default     = ""
}

variable "cookie_secure" {
  description = "Set the session cookie's Secure flag even when TLS is disabled (use with tls_disable when a reverse proxy terminates TLS). Sets GTFO_COOKIE_SECURE=1."
  type        = bool
  default     = false
}

# ---- telemetry backend (bundled Loki by default) ---------------------------------------------

variable "telemetry_backend" {
  description = "Telemetry sink: memory | loki | elastic. Default loki uses the bundled lightweight Loki service."
  type        = string
  default     = "loki"

  validation {
    condition     = contains(["memory", "loki", "elastic"], var.telemetry_backend)
    error_message = "telemetry_backend must be one of: memory, loki, elastic."
  }
}

variable "telemetry_url" {
  description = "Telemetry endpoint. Default points at the bundled loki service on the compose network."
  type        = string
  default     = "http://loki:3100"
}

variable "features" {
  description = "GTFO_FEATURES flags. \"mock\" adds a MOCK/LIVE switch with invented data to the console; leave empty in production."
  type        = string
  default     = ""
}

# ---- feed auth (secret) ----------------------------------------------------------------------

variable "feed_user" {
  description = "Username for HTTP Basic on the firewall feeds (GTFO_FEED_USER). Empty leaves the feeds open to anyone who can reach GTFO."
  type        = string
  sensitive   = true
  default     = ""
}

variable "feed_password" {
  description = "Password/bearer token for the firewall feeds (GTFO_FEED_PASSWORD; >= 16 chars). Empty leaves the feeds open to anyone who can reach GTFO."
  type        = string
  sensitive   = true
  default     = ""
}

# ---- detection rules (docs/SPEC.md section 8) -------------------------------------------------

variable "detect_api_key" {
  description = "Key GTFO uses at the detection engine (GTFO_DETECT_API_KEY): an Elastic API key, or a bearer token for Loki. Empty for the bundled Loki."
  type        = string
  sensitive   = true
  default     = ""
}

variable "reserved_approvers" {
  description = "Accounts that may never approve a profile or a detection, comma separated (GTFO_RESERVED_APPROVERS)."
  type        = string
  default     = ""
}
