resource "cloudflare_zero_trust_gateway_policy" "http_threats" {
  account_id  = var.account_id
  name        = local.policy_names.http_threats
  description = local.policy_descriptions.http_threats
  filters     = ["http"]
  action      = "block"
  precedence  = 30000
  enabled     = true
  traffic     = format("any(http.request.uri.security_category[*] in {%s})", join(" ", sort([for n in coalesce(var.config.http_security_categories, var.config.security_categories) : tostring(n)])))
  rule_settings = {
    block_page   = null # Inherit account-level block behavior.
    block_reason = local.block_messages.http_threats
    notification_settings = {
      enabled = true
      msg     = local.block_messages.http_threats
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "http_tls_bypass" {
  account_id  = var.account_id
  name        = local.policy_names.http_tls_bypass
  description = local.policy_descriptions.http_tls_bypass
  filters     = ["http"]
  action      = "off"
  precedence  = 22400
  enabled     = length(var.config.tls_bypass_hosts) > 0 || var.config.do_not_inspect_apps
  traffic = join(" or ", concat(
    [format("any(domains[*] in $%s)", cloudflare_zero_trust_list.this["tls_bypass"].id)],
    var.config.do_not_inspect_apps ? [format("(any(app.type.ids[*] in {16}) and not(any(app.statuses[*] == \"unapproved\")) and not(any(domains[*] in $%s)))", cloudflare_zero_trust_list.this["block_domains"].id)] : []
  ))
  rule_settings = { notification_settings = { enabled = false } }
}

resource "cloudflare_zero_trust_gateway_policy" "http_blocklist" {
  account_id  = var.account_id
  name        = local.policy_names.http_blocklist
  description = local.policy_descriptions.http_blocklist
  filters     = ["http"]
  action      = "block"
  precedence  = 30200
  enabled     = length(var.config.block_domains) > 0
  traffic     = format("any(http.request.domains[*] in $%s)", cloudflare_zero_trust_list.this["block_domains"].id)
  rule_settings = {
    block_page   = null # Inherit account-level block behavior.
    block_reason = local.block_messages.http_blocklist
    notification_settings = {
      enabled = true
      msg     = local.block_messages.http_blocklist
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "http_doh" {
  count       = var.config.block_doh_hosts ? 1 : 0
  account_id  = var.account_id
  name        = local.policy_names.http_doh
  description = local.policy_descriptions.http_doh
  filters     = ["http"]
  action      = "block"
  precedence  = 30300
  enabled     = true
  traffic     = format("any(http.request.domains[*] in {%s})", join(" ", [for h in sort(tolist(var.config.encrypted_dns_hosts)) : jsonencode(h)]))
  rule_settings = {
    block_page   = null # Inherit account-level block behavior.
    block_reason = local.block_messages.http_doh
    notification_settings = {
      enabled = true
      msg     = local.block_messages.http_doh
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "http_connect" {
  account_id  = var.account_id
  name        = local.policy_names.http_connect
  description = local.policy_descriptions.http_connect
  filters     = ["http"]
  action      = "block"
  precedence  = 30400
  enabled     = true
  traffic     = "http.request.method == \"CONNECT\""
  rule_settings = {
    block_page   = null # Inherit account-level block behavior.
    block_reason = local.block_messages.http_connect
    notification_settings = {
      enabled = true
      msg     = local.block_messages.http_connect
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "http_aup" {
  account_id  = var.account_id
  name        = local.policy_names.http_aup
  description = local.policy_descriptions.http_aup
  filters     = ["http"]
  action      = "block"
  precedence  = 30500
  enabled     = length(local.http_aup_categories) > 0
  traffic     = format("any(http.request.uri.content_category[*] in {%s}) and not(any(http.request.domains[*] in $%s))", join(" ", [for n in(length(local.http_aup_categories) > 0 ? local.http_aup_categories : toset([1])) : tostring(n)]), cloudflare_zero_trust_list.this["domain_exceptions"].id)
  rule_settings = {
    block_page   = null # Inherit account-level block behavior.
    block_reason = local.block_messages.http_aup
    notification_settings = {
      enabled = true
      msg     = local.block_messages.http_aup
    }
  }
}

locals {
  http_aup_categories = coalesce(var.config.http_aup_categories, var.config.aup_categories)
}
resource "cloudflare_zero_trust_gateway_policy" "http_apps" {
  count       = var.config.block_unapproved_apps || length(var.config.blocked_app_ids) > 0 ? 1 : 0
  account_id  = var.account_id
  name        = local.policy_names.http_apps
  description = local.policy_descriptions.http_apps
  filters     = ["http"]
  action      = "block"
  precedence  = 30550
  enabled     = true
  traffic = join(" or ", concat(
    var.config.block_unapproved_apps ? ["any(app.statuses[*] == \"unapproved\")"] : [],
    length(var.config.blocked_app_ids) > 0 ? [format("any(app.ids[*] in {%s})", join(" ", [for n in sort(tolist(var.config.blocked_app_ids)) : tostring(n)]))] : []
  ))
  rule_settings = {
    block_page   = null
    block_reason = local.block_messages.http_apps
    notification_settings = {
      enabled = true
      msg     = local.block_messages.http_apps
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "http_isolate" {
  count       = local.use_isolation ? 1 : 0
  account_id  = var.account_id
  name        = local.policy_names.http_isolate
  description = local.policy_descriptions.http_isolate
  filters     = ["http"]
  action      = "isolate"
  precedence  = 31775
  enabled     = true
  traffic = join(" or ", concat(
    length(var.config.isolation_categories) > 0 ? [format("any(content_categories[*] in {%s})", join(" ", [for n in sort(tolist(var.config.isolation_categories)) : tostring(n)]))] : [],
    [format("any(domains[*] in $%s)", cloudflare_zero_trust_list.this["isolate_domains"].id)]
  ))
  rule_settings = { biso_admin_controls = { version = "v2", copy = "disabled", paste = "disabled", upload = "disabled", download = "disabled", printing = "disabled", keyboard = "enable_read_only_actions" } }
}

resource "cloudflare_zero_trust_gateway_policy" "app_redirects" {
  for_each    = var.config.app_redirects
  account_id  = var.account_id
  name        = "All-HTTP-${each.value.label}-Redirect"
  description = "Redirects ${each.value.label} (app IDs ${join(", ", [for n in sort(tolist(each.value.app_ids)) : tostring(n)])}) to the sanctioned alternative ${each.value.target_uri}."
  filters     = ["http"]
  action      = "redirect"
  precedence  = 22490 + each.value.slot * 10
  enabled     = true
  traffic     = format("any(app.ids[*] in {%s})", join(" ", [for n in sort(tolist(each.value.app_ids)) : tostring(n)]))
  rule_settings = {
    redirect = { target_uri = each.value.target_uri, preserve_path_and_query = false, include_context = false }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "http_ai" {
  count       = var.config.block_unsanctioned_ai ? 1 : 0
  account_id  = var.account_id
  name        = local.policy_names.http_ai
  description = local.policy_descriptions.http_ai
  filters     = ["http"]
  action      = "block"
  precedence  = 30675
  enabled     = true
  traffic     = "(any(app.type.ids[*] in {25}) and not(any(app.statuses[*] == \"approved\"))) or (any(content_categories[*] in {184}) and not(any(app.statuses[*] == \"approved\")))"
  rule_settings = {
    block_page   = null
    block_reason = local.block_messages.http_ai
    notification_settings = {
      enabled = true
      msg     = local.block_messages.http_ai
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "http_mcp" {
  count       = var.config.block_unsanctioned_mcp ? 1 : 0
  account_id  = var.account_id
  name        = local.policy_names.http_mcp
  description = local.policy_descriptions.http_mcp
  filters     = ["http"]
  action      = "block"
  precedence  = 30800
  enabled     = true
  traffic     = format("experimental.is_mcp and not(any(domains[*] in $%s))", cloudflare_zero_trust_list.this["mcp_exceptions"].id)
  rule_settings = {
    block_page   = null
    block_reason = local.block_messages.http_mcp
    notification_settings = {
      enabled = true
      msg     = local.block_messages.http_mcp
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "http_sandbox" {
  count         = length(var.config.sandbox_domains) > 0 ? 1 : 0
  account_id    = var.account_id
  name          = local.policy_names.http_sandbox
  description   = local.policy_descriptions.http_sandbox
  filters       = ["http"]
  action        = "quarantine"
  precedence    = 31050
  enabled       = true
  traffic       = format("any(domains[*] in $%s)", cloudflare_zero_trust_list.this["sandbox_domains"].id)
  rule_settings = { quarantine = { file_types = var.config.sandbox_file_types } }
}

resource "cloudflare_zero_trust_gateway_policy" "http_in_review" {
  count         = var.config.isolate_in_review_apps ? 1 : 0
  account_id    = var.account_id
  name          = local.policy_names.http_in_review
  description   = local.policy_descriptions.http_in_review
  filters       = ["http"]
  action        = "isolate"
  precedence    = 31550
  enabled       = true
  traffic       = "any(app.statuses[*] == \"in_review\")"
  rule_settings = { biso_admin_controls = { version = "v2", copy = "remote_only", paste = "remote_only", upload = "disabled", download = "disabled", printing = "disabled", keyboard = "enable_read_only_actions" } }
}

resource "cloudflare_zero_trust_gateway_policy" "http_tenant_google" {
  account_id    = var.account_id
  name          = local.policy_names.http_tenant_google
  description   = local.policy_descriptions.http_tenant_google
  filters       = ["http"]
  action        = "allow"
  precedence    = 33000
  enabled       = var.config.enable_tenant_restrictions
  traffic       = "http.request.host in {\"accounts.google.com\" \"mail.google.com\" \"drive.google.com\"}"
  rule_settings = { add_headers = { "X-Googapps-Allowed-Domains" = [var.config.google_tenant] } }
}

resource "cloudflare_zero_trust_gateway_policy" "http_tenant_microsoft" {
  account_id    = var.account_id
  name          = local.policy_names.http_tenant_microsoft
  description   = local.policy_descriptions.http_tenant_microsoft
  filters       = ["http"]
  action        = "allow"
  precedence    = 34000
  enabled       = var.config.enable_tenant_restrictions
  traffic       = "http.request.host in {\"login.microsoftonline.com\" \"login.microsoft.com\" \"login.windows.net\"}"
  rule_settings = { add_headers = { "Restrict-Access-To-Tenants" = [var.config.microsoft_tenant], "Restrict-Access-Context" = [var.config.microsoft_directory_id] } }
}

# DLP detector, profile and upload policy
resource "cloudflare_zero_trust_dlp_entry" "demo" {
  count      = var.config.enable_dlp && var.config.dlp_demo_marker ? 1 : 0
  account_id = var.account_id
  name       = "Synthetic demonstration marker"
  type       = "custom"
  enabled    = true
  pattern    = { regex = "CF_DEMO_SECRET_[0-9]{8}" }
}
resource "cloudflare_zero_trust_dlp_custom_profile" "demo" {
  count               = var.config.enable_dlp && var.config.dlp_demo_marker ? 1 : 0
  account_id          = var.account_id
  name                = "Synthetic demonstration marker - NOT a PII detector"
  description         = "Detects CF_DEMO_SECRET_ followed by 8 digits; synthetic test data only."
  allowed_match_count = 0
  shared_entries      = [{ entry_id = cloudflare_zero_trust_dlp_entry.demo[0].id, entry_type = "custom", enabled = true }]
}
resource "cloudflare_zero_trust_gateway_policy" "dlp" {
  count       = var.config.enable_dlp ? 1 : 0
  account_id  = var.account_id
  name        = local.policy_names.dlp
  description = local.policy_descriptions.dlp
  filters     = ["http"]
  action      = "block"
  enabled     = true
  precedence  = 32000
  traffic = format("any(dlp.profiles[*] in {%s}) and http.body_phase == \"upload\"%s",
    join(" ", [for id in concat(cloudflare_zero_trust_dlp_custom_profile.demo[*].id, sort(tolist(var.config.dlp_profile_ids))) : jsonencode(id)]),
    join("", [for key, list in cloudflare_zero_trust_list.this : format(" and not(any(http.request.domains[*] in $%s))", list.id) if key == "dlp_exempt"])
  )
  rule_settings = {
    block_page   = null
    block_reason = local.block_messages.dlp
    payload_log  = { enabled = false }
    notification_settings = {
      enabled = true
      msg     = local.block_messages.dlp
    }
  }
}

moved {
  from = cloudflare_zero_trust_gateway_policy.http_isolate
  to   = cloudflare_zero_trust_gateway_policy.http_isolate[0]
}

resource "cloudflare_zero_trust_dlp_custom_profile" "policies" {
  for_each             = var.config.enable_dlp ? var.config.dlp_policies : {}
  account_id           = var.account_id
  name                 = "${each.value.label}_${title(replace(each.value.confidence_threshold, "_", " "))}"
  description          = "${length(each.value.entry_ids)} predefined detectors, ${each.value.confidence_threshold} confidence."
  allowed_match_count  = each.value.allowed_match_count
  confidence_threshold = each.value.confidence_threshold
  ocr_enabled          = each.value.ocr_enabled
  ai_context_enabled   = each.value.ai_context_enabled
  shared_entries       = [for id in each.value.entry_ids : { entry_id = id, entry_type = "predefined", enabled = true }]
}
resource "cloudflare_zero_trust_gateway_policy" "dlp_policies" {
  for_each    = cloudflare_zero_trust_dlp_custom_profile.policies
  account_id  = var.account_id
  name        = "All-DLP-${var.config.dlp_policies[each.key].label}-Block"
  description = "Blocks uploads matching the ${each.value.name} DLP profile (${length(var.config.dlp_policies[each.key].entry_ids)} detectors, ${var.config.dlp_policies[each.key].confidence_threshold} confidence); payload logging disabled."
  filters     = ["http"]
  action      = "block"
  enabled     = true
  precedence  = 32000 + var.config.dlp_policies[each.key].slot * 100
  traffic     = format("any(dlp.profiles[*] in {%s}) and http.body_phase == \"upload\"", jsonencode(each.value.id))
  rule_settings = {
    block_page   = null
    block_reason = "This site is blocked due to policy: All-DLP-${var.config.dlp_policies[each.key].label}-Block"
    payload_log  = { enabled = false }
    notification_settings = {
      enabled = true
      msg     = "This site is blocked due to policy: All-DLP-${var.config.dlp_policies[each.key].label}-Block"
    }
  }
}
moved {
  from = cloudflare_zero_trust_gateway_policy.http_doh
  to   = cloudflare_zero_trust_gateway_policy.http_doh[0]
}
