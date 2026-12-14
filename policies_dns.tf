resource "cloudflare_zero_trust_gateway_policy" "dns_threats" {
  account_id  = var.account_id
  name        = local.policy_names.dns_threats
  description = local.policy_descriptions.dns_threats
  filters     = ["dns"]
  action      = "block"
  precedence  = 1000
  enabled     = true
  traffic     = format("any(dns.security_category[*] in {%s})", join(" ", sort([for n in coalesce(var.config.dns_security_categories, var.config.security_categories) : tostring(n)])))
  rule_settings = {
    block_page_enabled = true
    block_reason       = local.block_messages.dns_threats
    notification_settings = {
      enabled = true
      msg     = local.block_messages.dns_threats
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "dns_blocklist" {
  account_id  = var.account_id
  name        = local.policy_names.dns_blocklist
  description = local.policy_descriptions.dns_blocklist
  filters     = ["dns"]
  action      = "block"
  precedence  = 1100
  enabled     = length(var.config.block_domains) > 0
  traffic     = format("any(dns.domains[*] in $%s)", cloudflare_zero_trust_list.this["block_domains"].id)
  rule_settings = {
    block_page_enabled = true
    block_reason       = local.block_messages.dns_blocklist
    notification_settings = {
      enabled = true
      msg     = local.block_messages.dns_blocklist
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "dns_resolved_ip" {
  account_id  = var.account_id
  name        = local.policy_names.dns_resolved_ip
  description = local.policy_descriptions.dns_resolved_ip
  filters     = ["dns"]
  action      = "block"
  precedence  = 1150
  enabled     = true
  traffic     = format("any(dns.resolved_ips[*] in $%s)", cloudflare_zero_trust_list.this["block_ips"].id)
  rule_settings = {
    block_page_enabled = true
    block_reason       = local.block_messages.dns_resolved_ip
    notification_settings = {
      enabled = true
      msg     = local.block_messages.dns_resolved_ip
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "dns_allowlist" {
  account_id    = var.account_id
  name          = local.policy_names.dns_allowlist
  description   = local.policy_descriptions.dns_allowlist
  filters       = ["dns"]
  action        = "allow"
  precedence    = 1200
  enabled       = length(var.config.domain_exceptions) > 0
  traffic       = format("any(dns.domains[*] in $%s)", cloudflare_zero_trust_list.this["domain_exceptions"].id)
  rule_settings = {}
}

resource "cloudflare_zero_trust_gateway_policy" "dns_aup" {
  account_id  = var.account_id
  name        = local.policy_names.dns_aup
  description = local.policy_descriptions.dns_aup
  filters     = ["dns"]
  action      = "block"
  precedence  = 1400
  enabled     = length(var.config.aup_categories) > 0
  traffic     = format("any(dns.content_category[*] in {%s}) and not(any(dns.domains[*] in $%s))", join(" ", [for n in(length(var.config.aup_categories) > 0 ? var.config.aup_categories : toset([1])) : tostring(n)]), cloudflare_zero_trust_list.this["domain_exceptions"].id)
  rule_settings = {
    block_page_enabled = true
    block_reason       = local.block_messages.dns_aup
    notification_settings = {
      enabled = true
      msg     = local.block_messages.dns_aup
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "dns_safesearch" {
  account_id    = var.account_id
  name          = local.policy_names.dns_safesearch
  description   = local.policy_descriptions.dns_safesearch
  filters       = ["dns"]
  action        = "safesearch"
  precedence    = 1500
  enabled       = var.config.safe_search
  traffic       = "any(dns.content_category[*] in {145})"
  rule_settings = {}
}

resource "cloudflare_zero_trust_gateway_policy" "dns_youtube" {
  account_id    = var.account_id
  name          = local.policy_names.dns_youtube
  description   = local.policy_descriptions.dns_youtube
  filters       = ["dns"]
  action        = "ytrestricted"
  precedence    = 1600
  enabled       = var.config.youtube_restricted
  traffic       = "any(dns.domains[*] == \"youtube.com\")"
  rule_settings = {}
}

locals {
  dns_exception_clause = format("not(any(dns.domains[*] in $%s))", cloudflare_zero_trust_list.this["domain_exceptions"].id)
  dns_optional_blocks = { for k, v in {
    dns_phishing = { precedence = 1350, enabled = var.config.phishing_domain_regex != "", traffic = format("any(dns.domains[*] matches %s) and %s", jsonencode(var.config.phishing_domain_regex), local.dns_exception_clause) }
    dns_geo      = { precedence = 1440, enabled = length(var.config.blocked_countries) > 0, traffic = format("any(dns.dst.geo.country[*] in {%s}) and %s", join(" ", [for c in sort(tolist(var.config.blocked_countries)) : jsonencode(c)]), local.dns_exception_clause) }
    dns_tld      = { precedence = 1460, enabled = length(var.config.blocked_tld_regexes) > 0, traffic = format("(%s) and %s", join(" or ", [for r in var.config.blocked_tld_regexes : format("any(dns.domains[*] matches %s)", jsonencode(r))]), local.dns_exception_clause) }
  } : k => v if v.enabled }
}
resource "cloudflare_zero_trust_gateway_policy" "dns_optional" {
  for_each    = local.dns_optional_blocks
  account_id  = var.account_id
  name        = local.policy_names[each.key]
  description = local.policy_descriptions[each.key]
  filters     = ["dns"]
  action      = "block"
  precedence  = each.value.precedence
  enabled     = true
  traffic     = each.value.traffic
  rule_settings = {
    block_page_enabled = true
    block_reason       = local.block_messages[each.key]
    notification_settings = {
      enabled = true
      msg     = local.block_messages[each.key]
    }
  }
}
