# Locals block to handle dynamic Cloudflare expression creation
locals {
  # If allowed_countries = ["MY", "SG"],
  # countries will be ["ip.geoip.country ne \"MY\"", "ip.geoip.country ne \"SG\""]
  countries = [for c in var.allowed_countries : "ip.geoip.country ne \"${c}\""]
  # Eg, "ip.geoip.country ne \"MY\" and ip.geoip.country ne \"SG\""
  # https://developers.cloudflare.com/ruleset-engine/rules-language/
  geoblock_whitelist = "(${join(" and ", local.countries)})"
}

resource "cloudflare_ruleset" "geoblock" {
  kind    = "zone"
  name    = "default"
  phase   = "http_request_firewall_custom"
  zone_id = var.zone_id
  # scrape MCP rules must precede the skip below: a matching skip ends
  # evaluation of this ruleset, so later rules would never see scrape traffic.
  rules = [
    {
      action      = "block"
      description = "scrape: block public admin (use 127.0.0.1:8765 on the host)"
      enabled     = true
      expression  = "(http.host eq \"scrape.${var.zone}\" and (http.request.uri.path eq \"/admin\" or starts_with(http.request.uri.path, \"/admin/\")))"
    },
    {
      action      = "block"
      description = "scrape: machine endpoints only from allowlisted sources (Anthropic outbound)"
      enabled     = true
      expression  = "(http.host eq \"scrape.${var.zone}\" and (http.request.uri.path in {\"/mcp\" \"/token\" \"/token/\" \"/register\" \"/register/\"} or starts_with(http.request.uri.path, \"/mcp/\")) and not (ip.src in {${join(" ", var.scrape_machine_allowed_ips)}}))"
    },
    {
      action      = "skip"
      description = "Skip geoblock for tunnel hostname"
      enabled     = true
      expression  = "(http.host eq \"g.${var.zone}\") or (http.host eq \"f.${var.zone}\") or (http.host eq \"scrape.${var.zone}\")"
      action_parameters = {
        ruleset = "current"
      }
      logging = {
        enabled = true
      }
    },
    {
      action      = "block"
      description = "Blocking countries that are not in the whitelist."
      enabled     = true
      expression  = local.geoblock_whitelist
    },
  ]
}

# DNS records, formerly module "dns" (app.terraform.io/ahlooii/dns/cloudflare 2.0.3),
# inlined because that module is v4-only. Same for_each keys ("<name>-<value>"), so
# the moved block below carries every instance over without recreating it.
locals {
  dns_map_of_records = {
    "${var.primary}" = [
      { name = "@", proxied = true },
    ],
    "${var.zone}" = [
      { name = "jellyfin", proxied = true },
      { name = "auth", proxied = true },
      { name = "librespeed", proxied = true },
      { name = "syncthing", proxied = true },
      { name = "nextcloud", proxied = true },
    ],
    "${var.email_route}" = [
      { name = "mail", proxied = false },
      { name = "webmail", proxied = false },
      { name = var.zone, proxied = false, priority = 10, type = "MX" },
    ],
    "${var.email_relay_route}" = [
      { name = var.zone, proxied = false, priority = 20, type = "MX" },
    ],
    "${var.spf_record}" = [
      { name = var.zone, proxied = false, type = "TXT" },
    ],
    "${var.dkim_record}" = [
      { name = "x._domainkey", proxied = false, type = "TXT" },
    ],
  }

  dns_records = flatten([
    for target, recs in local.dns_map_of_records : [
      for rec in recs : {
        name     = rec.name
        value    = target
        proxied  = rec.proxied
        type     = lookup(rec, "type", "CNAME")
        priority = lookup(rec, "priority", null)
      }
    ]
  ])
}

resource "cloudflare_dns_record" "dns" {
  for_each = { for rec in local.dns_records : "${rec.name}-${rec.value}" => rec }

  zone_id = var.zone_id
  # v5 stores fully qualified names; the for_each key keeps the short one.
  name     = each.value.name == "@" || each.value.name == var.zone ? var.zone : "${each.value.name}.${var.zone}"
  content  = each.value.value
  type     = each.value.type
  ttl      = 1 # automatic; live value (the module passed ttl = null)
  proxied  = each.value.proxied
  priority = each.value.priority
}

moved {
  from = module.dns.cloudflare_record.this
  to   = cloudflare_dns_record.dns
}

# Cloudflare Access — protect SSH tunnel with service token auth
resource "cloudflare_zero_trust_access_service_token" "tunnel_ssh" {
  account_id = var.account_id
  name       = "tunnel-ssh"
}

moved {
  from = cloudflare_access_service_token.tunnel_ssh
  to   = cloudflare_zero_trust_access_service_token.tunnel_ssh
}

# v4 app-scoped policies can't be moved to v5 (account-level only), so each app
# carries its policy inline. The old entries leave state by `terraform state rm`.
resource "cloudflare_zero_trust_access_application" "g" {
  zone_id                   = var.zone_id
  name                      = "g-ssh-tunnel"
  domain                    = "g.${var.zone}"
  type                      = "self_hosted"
  session_duration          = "720h"
  skip_interstitial         = true
  app_launcher_visible      = false
  auto_redirect_to_identity = false

  policies = [{
    name       = "Service token auth"
    decision   = "non_identity"
    precedence = 1
    include = [{
      service_token = { token_id = cloudflare_zero_trust_access_service_token.tunnel_ssh.id }
    }]
  }]
}

moved {
  from = cloudflare_access_application.g
  to   = cloudflare_zero_trust_access_application.g
}

output "access_client_id" {
  description = "CF-Access-Client-Id for SSH tunnel"
  value       = cloudflare_zero_trust_access_service_token.tunnel_ssh.client_id
  sensitive   = true
}

output "access_client_secret" {
  description = "CF-Access-Client-Secret for SSH tunnel"
  value       = cloudflare_zero_trust_access_service_token.tunnel_ssh.client_secret
  sensitive   = true
}

# Cloudflare Tunnel — oracle_account_one
# SSH:  cloudflared access ssh --hostname g.ahlooii.com
resource "random_id" "tunnel_secret_oracle_account_one" {
  byte_length = 32
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "oracle_account_one" {
  account_id    = var.account_id
  name          = "oracle-account-one"
  tunnel_secret = random_id.tunnel_secret_oracle_account_one.b64_std
  config_src    = "cloudflare"
}

moved {
  from = cloudflare_tunnel.oracle_account_one
  to   = cloudflare_zero_trust_tunnel_cloudflared.oracle_account_one
}

# No MoveState for tunnel config: the v4 entry leaves state by `terraform state rm`
# and v5 writes the same config again (identical ingress, not a tunnel recreate).
resource "cloudflare_zero_trust_tunnel_cloudflared_config" "oracle_account_one" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.oracle_account_one.id

  config = {
    ingress = [
      { hostname = "g.${var.zone}", service = "ssh://localhost:2279" },
      { hostname = "git.${var.zone}", service = "http://localhost:3000" },
      { hostname = "f.${var.zone}", service = "http://localhost:5000" },
      { hostname = "scrape.${var.zone}", service = "http://127.0.0.1:8765" },
      { service = "http_status:404" },
    ]
  }
}

resource "cloudflare_dns_record" "g" {
  zone_id = var.zone_id
  name    = "g.${var.zone}"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.oracle_account_one.id}.cfargotunnel.com"
  type    = "CNAME"
  ttl     = 1
  proxied = true
}

moved {
  from = cloudflare_record.g
  to   = cloudflare_dns_record.g
}

resource "cloudflare_dns_record" "oracle_a1" {
  zone_id = var.zone_id
  name    = "oracle-a1.${var.zone}"
  content = var.oracle_account_one
  type    = "A"
  ttl     = 1
  proxied = true
}

moved {
  from = cloudflare_record.oracle_a1
  to   = cloudflare_dns_record.oracle_a1
}

resource "cloudflare_dns_record" "wireguard" {
  zone_id = var.zone_id
  name    = "wireguard.${var.zone}"
  content = "oracle-a1.${var.zone}"
  type    = "CNAME"
  ttl     = 1
  proxied = false
}

moved {
  from = cloudflare_record.wireguard
  to   = cloudflare_dns_record.wireguard
}

resource "cloudflare_dns_record" "git" {
  zone_id = var.zone_id
  name    = "git.${var.zone}"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.oracle_account_one.id}.cfargotunnel.com"
  type    = "CNAME"
  ttl     = 1
  proxied = true
}

moved {
  from = cloudflare_record.git
  to   = cloudflare_dns_record.git
}

resource "cloudflare_dns_record" "f" {
  zone_id = var.zone_id
  name    = "f.${var.zone}"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.oracle_account_one.id}.cfargotunnel.com"
  type    = "CNAME"
  ttl     = 1
  proxied = true
}

moved {
  from = cloudflare_record.f
  to   = cloudflare_dns_record.f
}

resource "cloudflare_dns_record" "scrape" {
  zone_id = var.zone_id
  name    = "scrape.${var.zone}"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.oracle_account_one.id}.cfargotunnel.com"
  type    = "CNAME"
  ttl     = 1
  proxied = true
}

moved {
  from = cloudflare_record.scrape
  to   = cloudflare_dns_record.scrape
}

resource "cloudflare_zero_trust_access_application" "f" {
  zone_id                   = var.zone_id
  name                      = "f-file-share"
  domain                    = "f.${var.zone}"
  type                      = "self_hosted"
  session_duration          = "720h"
  skip_interstitial         = true
  app_launcher_visible      = false
  auto_redirect_to_identity = false

  # Require a security key (YubiKey) after the email login.
  mfa_config = {
    allowed_authenticators = ["security_key"]
  }

  policies = [{
    name       = "Email OTP auth"
    decision   = "allow"
    precedence = 1
    include = [
      for e in distinct(concat(var.cf_access_allowed_emails, var.cf_access_fileshare_emails)) : { email = { email = e } }
    ]
  }]
}

moved {
  from = cloudflare_access_application.f
  to   = cloudflare_zero_trust_access_application.f
}

resource "cloudflare_zero_trust_access_application" "git" {
  zone_id                   = var.zone_id
  name                      = "git-access"
  domain                    = "git.${var.zone}"
  type                      = "self_hosted"
  session_duration          = "720h"
  skip_interstitial         = true
  app_launcher_visible      = false
  auto_redirect_to_identity = false

  # Require a security key (YubiKey) after the email login.
  mfa_config = {
    allowed_authenticators = ["security_key"]
  }

  policies = [{
    name       = "Email OTP auth"
    decision   = "allow"
    precedence = 1
    include    = [for e in var.cf_access_allowed_emails : { email = { email = e } }]
  }]
}

moved {
  from = cloudflare_access_application.git
  to   = cloudflare_zero_trust_access_application.git
}

output "tunnel_token_oracle_account_one" {
  description = "Token for cloudflared on Oracle account one"
  value = base64encode(jsonencode({
    a = var.account_id
    t = cloudflare_zero_trust_tunnel_cloudflared.oracle_account_one.id
    s = random_id.tunnel_secret_oracle_account_one.b64_std
  }))
  sensitive = true
}

# kasm Access app: deliberately left out of code (live in the dashboard only).

import {
  to = cloudflare_zero_trust_organization.this
  id = var.account_id
}

# Zero Trust organization: account-wide Access settings. Values match live except MFA.
resource "cloudflare_zero_trust_organization" "this" {
  account_id                                  = var.account_id
  name                                        = "ahlooii.cloudflareaccess.com"
  auth_domain                                 = "ahlooii.cloudflareaccess.com"
  deny_unmatched_requests                     = false
  deny_unmatched_requests_exempted_zone_names = []

  # Lets apps require MFA (the apps opt in with mfa_config); not forced on every app.
  mfa_configuration_allowed = true
  mfa_required_for_all_apps = false
  mfa_config = {
    allowed_authenticators = ["security_key"]
    session_duration       = "24h"
  }
}
