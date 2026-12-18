# Terraform and provider version
terraform {
  required_version = ">= 1.11.4, < 2.0.0"
  required_providers {
    cloudflare = { source = "cloudflare/cloudflare", version = "= 5.29.0" }
  }
}


# Account, enrollment and client configuration
resource "cloudflare_zero_trust_organization" "this" {
  account_id                = var.account_id
  name                      = var.team_name
  auth_domain               = "${var.team_name}.cloudflareaccess.com"
  auto_redirect_to_identity = false
  is_ui_read_only           = false
  login_design              = var.config.access_login_design == null ? null : { for k, v in var.config.access_login_design : k => v if k != "logo_path_light" }
}
resource "cloudflare_zero_trust_access_identity_provider" "cloudflare" {
  count      = var.config.enable_cloudflare_idp ? 1 : 0
  account_id = var.account_id
  name       = "Cloudflare account login"
  type       = "cloudflare"
  config     = { restrict_to_account_members = true }
  depends_on = [cloudflare_zero_trust_organization.this]
}
resource "cloudflare_zero_trust_access_identity_provider" "otp" {
  count      = var.config.enable_otp ? 1 : 0
  account_id = var.account_id
  name       = "Email one-time PIN"
  type       = "onetimepin"
  config     = {}
  depends_on = [cloudflare_zero_trust_organization.this]
}
resource "cloudflare_zero_trust_access_policy" "enrollment" {
  account_id       = var.account_id
  name             = "Explicit WARP enrollment users"
  decision         = "allow"
  session_duration = "12h"
  include = concat(
    [for email in sort(tolist(var.enrollment_emails)) : { email = { email = email } }],
    [for domain in sort(tolist(var.enrollment_email_domains)) : { email_domain = { domain = domain } }]
  )
}
resource "cloudflare_zero_trust_access_application" "enrollment" {
  account_id                = var.account_id
  name                      = "Warp Login App"
  type                      = "warp"
  session_duration          = "12h"
  auto_redirect_to_identity = false
  allowed_idps              = concat(cloudflare_zero_trust_access_identity_provider.cloudflare[*].id, cloudflare_zero_trust_access_identity_provider.otp[*].id, sort(tolist(var.config.additional_idp_ids)))
  policies                  = [{ id = cloudflare_zero_trust_access_policy.enrollment.id, precedence = 1 }]
  lifecycle {
    precondition {
      condition     = var.config.enable_cloudflare_idp || var.config.enable_otp || length(var.config.additional_idp_ids) > 0
      error_message = "At least one enrollment IdP is required."
    }
  }
}
resource "cloudflare_zero_trust_access_application" "app_launcher" {
  count                        = var.config.app_launcher == null ? 0 : 1
  account_id                   = var.account_id
  name                         = "App Launcher"
  type                         = "app_launcher"
  domain                       = "${var.team_name}.cloudflareaccess.com"
  session_duration             = "12h"
  allowed_idps                 = cloudflare_zero_trust_access_application.enrollment.allowed_idps
  auto_redirect_to_identity    = false
  policies                     = [{ id = cloudflare_zero_trust_access_policy.enrollment.id, precedence = 1 }]
  app_launcher_logo_url        = var.config.app_launcher.light_header ? coalesce(var.config.access_login_design.logo_path_light, var.config.access_login_design.logo_path) : var.config.access_login_design.logo_path
  header_bg_color              = coalesce(var.config.app_launcher.header_bg_color, var.config.access_login_design.background_color)
  bg_color                     = var.config.app_launcher.bg_color
  skip_app_launcher_login_page = var.config.app_launcher.skip_login_page
  footer_links                 = length(var.config.app_launcher.footer_links) > 0 ? var.config.app_launcher.footer_links : null
  landing_page_design = {
    title             = var.config.access_login_design.header_text
    message           = var.config.access_login_design.footer_text
    image_url         = coalesce(var.config.access_login_design.logo_path_light, var.config.access_login_design.logo_path)
    button_color      = coalesce(var.config.app_launcher.button_color, var.config.access_login_design.background_color)
    button_text_color = coalesce(var.config.app_launcher.button_text_color, var.config.access_login_design.text_color)
  }
  depends_on = [cloudflare_zero_trust_organization.this]
}
resource "cloudflare_zero_trust_gateway_certificate" "inspection" {
  count                = var.config.gateway_certificate_id == "" ? 1 : 0
  account_id           = var.account_id
  validity_period_days = 1825
  activate             = true
}
moved {
  from = cloudflare_zero_trust_gateway_certificate.inspection
  to   = cloudflare_zero_trust_gateway_certificate.inspection[0]
}
locals {
  gateway_certificate_id = var.config.gateway_certificate_id != "" ? var.config.gateway_certificate_id : cloudflare_zero_trust_gateway_certificate.inspection[0].id
}
resource "cloudflare_zero_trust_device_settings" "this" {
  account_id                            = var.account_id
  gateway_proxy_enabled                 = true
  gateway_udp_proxy_enabled             = true
  root_certificate_installation_enabled = true
  use_zt_virtual_ip                     = true
  disable_for_time                      = 0
}
resource "cloudflare_zero_trust_gateway_settings" "this" {
  account_id = var.account_id
  settings = {
    tls_decrypt        = { enabled = true }
    protocol_detection = { enabled = true }
    inspection         = { mode = "dynamic" }
    activity_log       = { enabled = true }
    host_selector      = { enabled = true }
    certificate        = { id = local.gateway_certificate_id }
    antivirus          = { enabled_download_phase = true, enabled_upload_phase = true, fail_closed = var.config.av_fail_closed, notification_settings = { enabled = var.config.av_notifications } }
    sandbox            = { enabled = var.config.enable_sandbox, fallback_action = var.config.sandbox_fallback_action }
    body_scanning      = var.config.dlp_inspection_mode == null ? null : { inspection_mode = var.config.dlp_inspection_mode }
    block_page = var.config.block_page == null ? null : merge(var.config.block_page, {
      enabled         = true
      mode            = "customized_block_page"
      include_context = false
      target_uri      = ""
    })
    browser_isolation = { url_browser_isolation_enabled = var.config.enable_rbi, non_identity_enabled = false }
  }
}
resource "cloudflare_zero_trust_gateway_logging" "this" {
  account_id            = var.account_id
  redact_pii            = true
  settings_by_rule_type = { for layer in ["dns", "http", "l4"] : layer => { log_all = true, log_blocks = true } }
}
resource "cloudflare_zero_trust_device_default_profile" "this" {
  account_id            = var.account_id
  service_mode_v2       = { mode = "warp" }
  tunnel_protocol       = "masque"
  allow_mode_switch     = false
  allow_updates         = !var.config.production
  allowed_to_leave      = !var.config.production
  switch_locked         = var.config.production
  auto_connect          = var.config.production ? 0 : 300
  captive_portal        = 180
  exclude_office_ips    = false
  disable_auto_fallback = true
  exclude               = var.config.split_exclusions
}
resource "cloudflare_zero_trust_device_default_profile_local_domain_fallback" "this" {
  account_id = var.account_id
  domains    = []
  depends_on = [cloudflare_zero_trust_device_default_profile.this]
}


# Policy naming
locals {
  policy_names = {
    dns_threats            = "All-DNS-SecurityCategories-Block"
    dns_blocklist          = "All-DNS-DomainBlocklist-Block"
    dns_allowlist          = "All-DNS-DomainAllowlist-Allow"
    dns_resolved_ip        = "All-DNS-ResolvedIpBlocklist-Block"
    dns_phishing           = "All-DNS-PhishingKeywords-Block"
    dns_aup                = "All-DNS-ContentCategories-Block"
    dns_geo                = "All-DNS-HighRiskCountries-Block"
    dns_tld                = "All-DNS-RiskyTlds-Block"
    dns_safesearch         = "All-DNS-SearchEngines-SafeSearch"
    dns_youtube            = "All-DNS-YouTube-RestrictedMode"
    l4_threats             = "All-NET-SecurityCategories-Block"
    net_blocklist          = "All-NET-IpBlocklist-Block"
    net_private_dns        = "All-NET-PrivateDns-Allow"
    net_block_external_dns = "All-NET-ExternalDns-Block"
    net_access_apps        = "All-NET-AccessApplications-Allow"
    net_private_deny       = "All-NET-PrivateNetwork-Block"
    net_warp               = "All-NET-WARP-Allow"
    net_rbi                = "All-NET-RBI-Allow"
    net_system             = "All-NET-SystemServices-Allow"
    net_web                = "All-NET-WebTraffic-Allow"
    net_default_deny       = var.config.network_default_action == "block" ? "All-NET-UnmatchedTraffic-Block" : "All-NET-UnmatchedTraffic-Allow"
    http_threats           = "All-HTTP-SecurityCategories-Block"
    http_tls_bypass        = "All-HTTP-TLSExceptions-DoNotInspect"
    http_blocklist         = "All-HTTP-DomainBlocklist-Block"
    http_doh               = "All-HTTP-DnsOverHttps-Block"
    http_connect           = "All-HTTP-ConnectRequests-Block"
    http_aup               = "All-HTTP-ContentCategories-Block"
    http_apps              = var.config.block_unapproved_apps ? "All-HTTP-UnapprovedApplication-Block" : "All-HTTP-Applications-Block"
    http_ai                = "All-HTTP-UnsanctionedAI-Block"
    http_mcp               = "All-HTTP-UnsanctionedMCP-Block"
    http_sandbox           = "All-HTTP-SandboxDomains-Quarantine"
    http_in_review         = "All-HTTP-InReviewApplication-Isolate"
    http_isolate           = "All-HTTP-Domain-Isolate"
    http_tenant_google     = "All-HTTP-GoogleTenantRestrictions-Allow"
    http_tenant_microsoft  = "All-HTTP-MicrosoftTenantRestrictions-Allow"
    dlp                    = "All-DLP-TestMarker-Block"
  }
  policy_descriptions = {
    dns_threats            = "Blocks DNS queries for domains in the configured security threat categories (malware, phishing, C2/botnet, DGA, DNS tunneling and similar)."
    dns_blocklist          = "Blocks DNS queries for domains in the curated domain blocklist; runs before the trusted-domain allow."
    dns_allowlist          = "Allows trusted corporate domains after threat, curated and resolved-IP blocks so later content, geo and phishing rules cannot block them."
    dns_resolved_ip        = "Blocks DNS answers that resolve to an IP address in the curated IP blocklist."
    dns_phishing           = "Blocks look-alike domains containing identity/SSO keywords, except trusted domains, to reduce targeted phishing."
    dns_aup                = "Blocks DNS queries for acceptable-use content categories, except trusted domains."
    dns_geo                = "Blocks domains that resolve to IP addresses hosted in high-risk or sanctioned countries, except trusted domains."
    dns_tld                = "Blocks frequently abused top-level domains, except trusted domains."
    dns_safesearch         = "Enforces SafeSearch on supported search engines."
    dns_youtube            = "Enforces YouTube Restricted Mode."
    l4_threats             = "Blocks network connections to hostnames in the configured security threat categories."
    net_blocklist          = "Blocks network connections to curated blocklisted IPs, or to blocklisted domains by SNI."
    net_private_dns        = "Allows DNS (TCP/UDP 53) to approved internal resolvers before external DNS is blocked."
    net_block_external_dns = "Blocks DNS and DNS-over-TLS (ports 53/853) to any other resolver so clients must use Gateway."
    net_access_apps        = "Hands traffic for Access private applications and infrastructure targets to Access for authorization."
    net_private_deny       = "Implicit deny for private and internal IP ranges unless explicitly allowed above."
    net_warp               = "Allows WARP connectivity-check, time and NEL endpoints so the catch-all never breaks the client. Ref: https://developers.cloudflare.com/cloudflare-one/connections/connect-devices/warp/deployment/firewall/#connectivity-checks"
    net_rbi                = "Allows Clientless RBI and Browser Isolation network dependencies. Ref: https://developers.cloudflare.com/cloudflare-one/policies/browser-isolation/network-dependencies/"
    net_system             = "Allows common OS/system services (for example NTP) to the internet ahead of the catch-all."
    net_web                = "Allows any detected HTTP, HTTP/2 or TLS traffic, plus common web TCP ports, to the internet."
    net_default_deny       = var.config.network_default_action == "block" ? "Catch-all: blocks any TCP/UDP traffic to the internet not allowed above." : "Catch-all in MONITOR mode (action allow): logs TCP/UDP traffic not allowed above. Tune from logs, then set network_default_action = block."
    http_threats           = "Blocks HTTP requests to URLs in the configured security threat categories."
    http_tls_bypass        = "First HTTP rule: skips TLS inspection for approved hosts and, when enabled, Cloudflare's Do Not Inspect apps (certificate pinning), unless unapproved or blocklisted."
    http_blocklist         = "Blocks HTTP requests to domains in the curated domain blocklist."
    http_doh               = "Blocks known DNS-over-HTTPS endpoints so browsers cannot bypass Gateway DNS filtering."
    http_connect           = "Blocks HTTP CONNECT requests to prevent tunnelling through explicit proxies."
    http_aup               = "Blocks acceptable-use content categories over HTTP, except trusted domains."
    http_apps              = "Blocks applications marked Unapproved in the App Library and any explicitly listed application IDs."
    http_ai                = "Blocks Artificial Intelligence apps and AI-categorised sites unless the app is marked Approved in the App Library."
    http_mcp               = "Blocks Model Context Protocol (MCP) traffic to servers that are not on the MCP exception list."
    http_sandbox           = "Holds downloads of the listed file types from sandbox domains for sandbox analysis before delivery."
    http_in_review         = "Isolates apps marked In Review in the App Library with read-only, no upload/download/print browser controls."
    http_isolate           = "Isolates newly registered and newly seen domains and the isolation domain list with copy, paste, upload, download and print disabled."
    http_tenant_google     = "Injects Google Workspace tenant restriction headers so only the sanctioned tenant can sign in."
    http_tenant_microsoft  = "Injects Microsoft tenant restriction headers so only the sanctioned tenant can sign in."
    dlp                    = "Blocks uploads matching the synthetic CF_DEMO_SECRET test marker; demo DLP validation only, payload logging disabled."
  }
  block_messages = { for key, name in local.policy_names : key => "This site is blocked due to policy: ${name}" }
  # Keep stable snake_case input keys; only convert their display labels.
  service_policy_names = {
    for key, service in var.config.services : key => format("%s-NET-%s-Allow",
      join("", [for part in split("_", service.users) : title(part)]),
      join("", [for part in split("_", key) : title(part)])
    )
  }
}


# Reusable destination lists
locals {
  use_private_dns = length(var.config.private_dns_ips) > 0
  use_isolation   = length(var.config.isolation_domains) > 0 || length(var.config.isolation_categories) > 0
  use_dlp_exempt  = var.config.enable_dlp && length(var.config.dlp_exempt_domains) > 0
  list_specs = merge({
    private           = { type = "IP", values = setunion(toset(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"]), var.config.additional_private_cidrs) }
    block_domains     = { type = "DOMAIN", values = var.config.block_domains }
    block_ips         = { type = "IP", values = var.config.block_ips }
    domain_exceptions = { type = "DOMAIN", values = var.config.domain_exceptions }
    tls_bypass        = { type = "DOMAIN", values = var.config.tls_bypass_hosts }
    }, { for k, v in {
      private_dns     = { enabled = local.use_private_dns, type = "IP", values = var.config.private_dns_ips }
      isolate_domains = { enabled = local.use_isolation, type = "DOMAIN", values = var.config.isolation_domains }
      sandbox_domains = { enabled = length(var.config.sandbox_domains) > 0, type = "DOMAIN", values = var.config.sandbox_domains }
      mcp_exceptions  = { enabled = var.config.block_unsanctioned_mcp, type = "DOMAIN", values = var.config.mcp_exceptions }
      dlp_exempt      = { enabled = local.use_dlp_exempt, type = "DOMAIN", values = var.config.dlp_exempt_domains }
    } : k => { type = v.type, values = v.values } if v.enabled },
  { for k, s in var.config.services : "service_${k}" => { type = "IP", values = s.destinations } })
}
resource "cloudflare_zero_trust_list" "this" {
  for_each    = local.list_specs
  account_id  = var.account_id
  name        = "${var.team_name}_${each.key}"
  type        = each.value.type
  description = "Terraform managed; edit deployment configuration, not dashboard."
  items       = length(each.value.values) > 0 ? [for value in sort(tolist(each.value.values)) : { value = value }] : null
  lifecycle {
    create_before_destroy = true
  }
}
moved {
  from = cloudflare_zero_trust_list.this["aup_exceptions"]
  to   = cloudflare_zero_trust_list.this["dns_exceptions"]
}
moved {
  from = cloudflare_zero_trust_list.this["dns_exceptions"]
  to   = cloudflare_zero_trust_list.this["domain_exceptions"]
}


# Outputs
output "team_domain" { value = cloudflare_zero_trust_organization.this.auth_domain }
output "gateway_certificate_id" { value = local.gateway_certificate_id }
output "gateway_ca_certificate" { value = one(cloudflare_zero_trust_gateway_certificate.inspection[*].certificate) }
output "list_ids" { value = { for k, v in cloudflare_zero_trust_list.this : k => v.id } }
output "dex_test_ids" { value = { for k, v in cloudflare_zero_trust_dex_test.this : k => v.id } }
output "posture_rule_ids" { value = { for k, v in cloudflare_zero_trust_device_posture_rule.this : k => v.id } }
output "posture_rule_group_ids" {
  value = merge(
    { for k, v in cloudflare_zero_trust_access_group.posture_platform : k => v.id },
    { for v in cloudflare_zero_trust_access_group.posture_baseline : "baseline" => v.id },
    { for v in cloudflare_zero_trust_access_group.posture_baseline_encryption : "baseline_encryption" => v.id },
    { for v in cloudflare_zero_trust_access_group.posture_baseline_encryption_gateway : "baseline_encryption_gateway" => v.id }
  )
}
