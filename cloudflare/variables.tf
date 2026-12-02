variable "api_token" {
  description = "Api token that has access to run the terraform towards Cloudflare"
  type        = string
}

variable "account_id" {
  description = "Account id, retrieve from Cloudflare Dashboard"
  type        = string
}

variable "zone" {
  description = "The zone where resources will be created"
  type        = string
}

variable "zone_id" {
  description = "The zone where resources will be created"
  type        = string
}

variable "allowed_countries" {
  description = "Country that'll be excluded in the Geoblock Filters"
  type        = list(string)
  default     = ["MY", "SG"]
}

variable "email_route" {
  description = "Email routing address"
  type        = string
}

variable "email_relay_route" {
  description = "Email relay routing address"
  type        = string
}

variable "spf_record" {
  description = "SPF record"
  type        = string
}

variable "dkim_record" {
  description = "DKIM record"
  type        = string
}

variable "oracle_instance" {
  description = "Oracle instance ip"
  type        = string
}

variable "oracle_account_one" {
  description = "Oracle account one instance ip"
  type        = string
}

variable "primary" {
  description = "The primary endpoint that most of the domain/record associated with."
  type        = string
}

variable "cf_access_allowed_emails" {
  description = "List of emails allowed to authenticate via Cloudflare Access"
  type        = list(string)
}

variable "cf_access_fileshare_emails" {
  description = "Additional emails allowed to access the file share (f.zone)"
  type        = list(string)
  default     = []
}

variable "scrape_machine_allowed_ips" {
  description = "Sources allowed to reach scrape /mcp, /token, /register. Anthropic outbound ranges (platform.claude.com/docs/en/api/ip-addresses, checked 2026-12-02); add any other external MCP client. Backend bearer auth stays required."
  type        = list(string)
  default     = ["160.79.104.0/21", "153.61.208.0/20"]
  validation {
    condition     = length(var.scrape_machine_allowed_ips) > 0
    error_message = "scrape_machine_allowed_ips needs at least one IP or CIDR (an empty set is an invalid expression)."
  }
}
