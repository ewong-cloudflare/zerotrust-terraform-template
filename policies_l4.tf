resource "cloudflare_zero_trust_gateway_policy" "l4_threats" {
  account_id  = var.account_id
  name        = local.policy_names.l4_threats
  description = local.policy_descriptions.l4_threats
  filters     = ["l4"]
  action      = "block"
  precedence  = 10000
  enabled     = true
  traffic     = format("any(net.fqdn.security_category[*] in {%s})", join(" ", sort([for n in var.config.security_categories : tostring(n)])))
  rule_settings = {
    block_reason = local.block_messages.l4_threats
    notification_settings = {
      enabled = true
      msg     = local.block_messages.l4_threats
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "net_blocklist" {
  account_id  = var.account_id
  name        = local.policy_names.net_blocklist
  description = local.policy_descriptions.net_blocklist
  filters     = ["l4"]
  action      = "block"
  precedence  = 10100
  enabled     = length(var.config.block_ips) > 0 || length(var.config.block_domains) > 0
  traffic     = format("net.dst.ip in $%s or any(net.sni.domains[*] in $%s)", cloudflare_zero_trust_list.this["block_ips"].id, cloudflare_zero_trust_list.this["block_domains"].id)
  rule_settings = {
    block_reason = local.block_messages.net_blocklist
    notification_settings = {
      enabled = true
      msg     = local.block_messages.net_blocklist
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "net_private_dns" {
  count         = local.use_private_dns ? 1 : 0
  account_id    = var.account_id
  name          = local.policy_names.net_private_dns
  description   = local.policy_descriptions.net_private_dns
  filters       = ["l4"]
  action        = "allow"
  precedence    = 11000
  enabled       = true
  traffic       = format("net.dst.ip in $%s and net.dst.port == 53 and net.protocol in {\"tcp\" \"udp\"}", cloudflare_zero_trust_list.this["private_dns"].id)
  rule_settings = {}
}

resource "cloudflare_zero_trust_gateway_policy" "net_block_external_dns" {
  count       = var.config.block_external_dns ? 1 : 0
  account_id  = var.account_id
  name        = local.policy_names.net_block_external_dns
  description = local.policy_descriptions.net_block_external_dns
  filters     = ["l4"]
  action      = "block"
  precedence  = 11500
  enabled     = true
  traffic     = "net.dst.port in {53 853}"
  rule_settings = {
    block_reason = local.block_messages.net_block_external_dns
    notification_settings = {
      enabled = true
      msg     = local.block_messages.net_block_external_dns
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "net_access_apps" {
  account_id    = var.account_id
  name          = local.policy_names.net_access_apps
  description   = local.policy_descriptions.net_access_apps
  filters       = ["l4"]
  action        = "allow"
  precedence    = 18000
  enabled       = true
  traffic       = "access.private_app or access.target"
  rule_settings = {}
}

resource "cloudflare_zero_trust_gateway_policy" "net_private_deny" {
  account_id  = var.account_id
  name        = local.policy_names.net_private_deny
  description = local.policy_descriptions.net_private_deny
  filters     = ["l4"]
  action      = "block"
  precedence  = 19000
  enabled     = true
  traffic     = format("net.dst.ip in $%s", cloudflare_zero_trust_list.this["private"].id)
  rule_settings = {
    block_reason = local.block_messages.net_private_deny
    notification_settings = {
      enabled = true
      msg     = local.block_messages.net_private_deny
    }
  }
}

resource "cloudflare_zero_trust_gateway_policy" "net_warp" {
  count         = var.config.allow_warp_endpoints ? 1 : 0
  account_id    = var.account_id
  name          = local.policy_names.net_warp
  description   = local.policy_descriptions.net_warp
  filters       = ["l4"]
  action        = "allow"
  precedence    = 9900
  enabled       = true
  traffic       = "net.sni.host in {\"connectivity.cloudflareclient.com\" \"time.cloudflare.com\" \"a.nel.cloudflare.com\"} or net.dst.ip in {162.159.197.4 2606:4700:102::4}"
  rule_settings = { notification_settings = { enabled = false } }
}

resource "cloudflare_zero_trust_gateway_policy" "net_rbi" {
  count         = var.config.allow_rbi_traffic ? 1 : 0
  account_id    = var.account_id
  name          = local.policy_names.net_rbi
  description   = local.policy_descriptions.net_rbi
  filters       = ["l4"]
  action        = "allow"
  precedence    = 20000
  enabled       = true
  traffic       = "net.onramp.type == \"agentless_biso\" or net.dst.ip in {162.159.201.0/24 2606:4700:f2::/48}"
  rule_settings = { notification_settings = { enabled = false } }
}

resource "cloudflare_zero_trust_gateway_policy" "net_system" {
  count       = length(var.config.system_service_ports) > 0 ? 1 : 0
  account_id  = var.account_id
  name        = local.policy_names.net_system
  description = local.policy_descriptions.net_system
  filters     = ["l4"]
  action      = "allow"
  precedence  = 21000
  enabled     = true
  traffic = join(" or ", [for k in sort(keys(var.config.system_service_ports)) : format("(net.protocol == %s and net.dst.port in {%s})",
    jsonencode(var.config.system_service_ports[k].protocol),
    join(" ", [for p in var.config.system_service_ports[k].ports : tostring(p)])
  )])
  rule_settings = { notification_settings = { enabled = false } }
}

resource "cloudflare_zero_trust_gateway_policy" "net_web" {
  account_id  = var.account_id
  name        = local.policy_names.net_web
  description = local.policy_descriptions.net_web
  filters     = ["l4"]
  action      = "allow"
  precedence  = 22000
  enabled     = true
  traffic = format("net.detected_protocol in {\"http\" \"http2\" \"tls\"} or (net.protocol == \"tcp\" and net.dst.port in {%s})",
    join(" ", [for p in var.config.web_tcp_ports : tostring(p)])
  )
  rule_settings = { notification_settings = { enabled = false } }
}

resource "cloudflare_zero_trust_gateway_policy" "net_default_deny" {
  count       = var.config.network_default_deny ? 1 : 0
  account_id  = var.account_id
  name        = local.policy_names.net_default_deny
  description = local.policy_descriptions.net_default_deny
  filters     = ["l4"]
  action      = var.config.network_default_action
  precedence  = 29000
  enabled     = true
  traffic     = "net.protocol in {\"tcp\" \"udp\"}"
  rule_settings = var.config.network_default_action == "block" ? {
    block_reason = local.block_messages.net_default_deny
    notification_settings = {
      enabled = true
      msg     = local.block_messages.net_default_deny
    }
    } : {
    block_reason          = null
    notification_settings = { enabled = false, msg = null }
  }
}

# Identity-scoped service allowances
resource "cloudflare_zero_trust_gateway_policy" "services" {
  for_each       = var.config.services
  account_id     = var.account_id
  name           = local.service_policy_names[each.key]
  description    = each.value.description
  filters        = ["l4"]
  action         = "allow"
  enabled        = true
  precedence     = 12000 + each.value.slot * 10
  traffic        = format("net.dst.ip in $%s and net.dst.port in {%s} and net.protocol == %s", cloudflare_zero_trust_list.this["service_${each.key}"].id, join(" ", [for p in each.value.ports : tostring(p)]), jsonencode(each.value.protocol))
  identity       = each.value.identity
  device_posture = each.value.device_posture
  rule_settings  = {}
}

moved {
  from = cloudflare_zero_trust_gateway_policy.net_private_dns
  to   = cloudflare_zero_trust_gateway_policy.net_private_dns[0]
}
moved {
  from = cloudflare_zero_trust_gateway_policy.net_rbi
  to   = cloudflare_zero_trust_gateway_policy.net_rbi[0]
}
moved {
  from = cloudflare_zero_trust_gateway_policy.net_block_external_dns
  to   = cloudflare_zero_trust_gateway_policy.net_block_external_dns[0]
}
moved {
  from = cloudflare_zero_trust_gateway_policy.net_default_deny
  to   = cloudflare_zero_trust_gateway_policy.net_default_deny[0]
}
