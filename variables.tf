variable "account_id" {
  type = string
  validation {
    condition     = can(regex("^[a-f0-9]{32}$", var.account_id))
    error_message = "Supply a 32-character account ID."
  }
}
variable "team_name" {
  type = string
  validation {
    condition     = can(regex("^[a-z0-9-]+$", var.team_name))
    error_message = "Use the team subdomain, not a URL."
  }
}
variable "enrollment_emails" {
  type    = set(string)
  default = []
  validation {
    condition     = length(var.enrollment_emails) + length(var.enrollment_email_domains) > 0 && alltrue([for e in var.enrollment_emails : can(regex("^[^*@ ]+@[^@ ]+\\.[^@ ]+$", e))])
    error_message = "Supply explicit enrollment email addresses (no wildcards) and/or enrollment_email_domains."
  }
}
variable "enrollment_email_domains" {
  type    = set(string)
  default = []
  validation {
    condition     = alltrue([for d in var.enrollment_email_domains : can(regex("^[a-z0-9-]+(\\.[a-z0-9-]+)+$", d))])
    error_message = "Enrollment email domains must be bare lowercase domains such as example.com (no @, wildcards or URLs)."
  }
}
variable "config" {
  type = object({
    production                 = optional(bool, false)
    enable_otp                 = optional(bool, true)
    enable_cloudflare_idp      = optional(bool, true)
    additional_idp_ids         = optional(set(string), [])
    enable_dlp                 = optional(bool, false)
    enable_rbi                 = optional(bool, false)
    enable_dex                 = optional(bool, true)
    enable_tenant_restrictions = optional(bool, false)
    google_tenant              = optional(string, "REPLACE_WITH_WORKSPACE_DOMAIN")
    microsoft_tenant           = optional(string, "REPLACE_WITH_TENANT_DOMAIN")
    microsoft_directory_id     = optional(string, "REPLACE_WITH_DIRECTORY_ID")
    security_categories        = optional(set(number), [80, 83, 117, 131, 153, 175, 176, 178, 187, 188])
    dns_security_categories    = optional(set(number))
    http_security_categories   = optional(set(number))
    block_doh_hosts            = optional(bool, true)
    block_external_dns         = optional(bool, true)
    network_default_deny       = optional(bool, true)
    network_default_action     = optional(string, "block")
    allow_warp_endpoints       = optional(bool, true)
    allow_rbi_traffic          = optional(bool, true)
    web_tcp_ports              = optional(set(number), [80, 443, 8080, 8443])
    system_service_ports = optional(map(object({
      protocol = string
      ports    = set(number)
    })), { ntp = { protocol = "udp", ports = [123] } })
    do_not_inspect_apps     = optional(bool, false)
    block_unapproved_apps   = optional(bool, false)
    block_unsanctioned_ai   = optional(bool, false)
    block_unsanctioned_mcp  = optional(bool, false)
    mcp_exceptions          = optional(set(string), [])
    isolate_in_review_apps  = optional(bool, false)
    isolation_categories    = optional(set(number), [])
    sandbox_domains         = optional(set(string), [])
    sandbox_file_types      = optional(list(string), ["doc", "docm", "docx", "exe", "pdf", "ppt", "pptx", "rar", "rtf", "xls", "xlsm", "xlsx", "zip"])
    enable_sandbox          = optional(bool, false)
    sandbox_fallback_action = optional(string, "allow")
    dlp_inspection_mode     = optional(string)
    av_notifications        = optional(bool, false)
    posture_rule_groups     = optional(bool, false)
    extra_dex_tests = optional(map(object({
      kind        = string
      host        = string
      description = string
    })), {})
    block_page = optional(object({
      name             = string
      header_text      = string
      footer_text      = string
      background_color = optional(string, "#1f3a5f")
      logo_path        = string
      mailto_address   = optional(string)
      mailto_subject   = optional(string)
      suppress_footer  = optional(bool, false)
    }))
    access_login_design = optional(object({
      header_text      = string
      footer_text      = string
      background_color = optional(string, "#1f3a5f")
      text_color       = optional(string, "#ffffff")
      logo_path        = optional(string)
      logo_path_light  = optional(string)
    }))
    app_launcher = optional(object({
      bg_color          = optional(string, "#f5f7fa")
      header_bg_color   = optional(string)
      light_header      = optional(bool, false)
      button_color      = optional(string)
      button_text_color = optional(string)
      footer_links      = optional(list(object({ name = string, url = string })), [])
      skip_login_page   = optional(bool, false)
    }))
    app_redirects = optional(map(object({
      label      = string
      app_ids    = set(number)
      target_uri = string
      slot       = number
    })), {})
    dlp_policies = optional(map(object({
      label                = string
      entry_ids            = list(string)
      slot                 = number
      allowed_match_count  = optional(number, 1)
      confidence_threshold = optional(string, "low")
      ocr_enabled          = optional(bool, true)
      ai_context_enabled   = optional(bool, true)
    })), {})
    aup_categories         = optional(set(number), [])
    http_aup_categories    = optional(set(number))
    blocked_app_ids        = optional(set(number), [])
    blocked_countries      = optional(set(string), [])
    blocked_tld_regexes    = optional(list(string), [])
    phishing_domain_regex  = optional(string, "")
    safe_search            = optional(bool, false)
    youtube_restricted     = optional(bool, false)
    av_fail_closed         = optional(bool, false)
    gateway_certificate_id = optional(string, "")
    posture_checks = optional(object({
      firewall_platforms           = optional(set(string), [])
      disk_encryption_platforms    = optional(set(string), [])
      os_version_minimums          = optional(map(string), {})
      antivirus_update_window_days = optional(number)
      require_warp                 = optional(bool, false)
      require_gateway              = optional(bool, false)
    }), {})
    additional_private_cidrs = optional(set(string), [])
    block_domains            = optional(set(string), [])
    block_ips                = optional(set(string), [])
    domain_exceptions        = optional(set(string), [])
    tls_bypass_hosts         = optional(set(string), [])
    isolation_domains        = optional(set(string), [])
    dlp_exempt_domains       = optional(set(string), [])
    encrypted_dns_hosts      = optional(set(string), ["dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com"])
    private_dns_ips          = optional(set(string), [])
    dlp_profile_ids          = optional(set(string), [])
    dlp_demo_marker          = optional(bool, true)
    split_exclusions = optional(list(object({ address = string, description = optional(string) })), [
      { address = "127.0.0.0/8", description = "Loopback" },
      { address = "169.254.0.0/16", description = "Link local" },
      { address = "224.0.0.0/4", description = "Multicast" },
      { address = "255.255.255.255/32", description = "Broadcast" },
      { address = "::1/128", description = "Loopback" },
      { address = "fe80::/10", description = "Link local" },
      { address = "ff00::/8", description = "Multicast" }
    ])
    services = optional(map(object({
      users          = optional(string, "selected_users")
      destinations   = set(string)
      ports          = set(number)
      protocol       = string
      identity       = string
      device_posture = optional(string, "")
      slot           = number
      description    = string
    })), {})
  })
  default = {}
  validation {
    condition     = alltrue([for key, service in var.config.services : can(regex("^[a-z][a-z0-9_]{0,31}$", key)) && can(regex("^[a-z][a-z0-9_]{0,23}$", service.users))])
    error_message = "Service keys must be snake_case (max 32 characters); users labels must be snake_case (max 24). Labels describe scope; identity enforces it."
  }
  validation {
    condition     = alltrue([for s in var.config.services : s.slot >= 1 && s.slot <= 499 && floor(s.slot) == s.slot && contains(["tcp", "udp"], s.protocol) && length(s.destinations) > 0 && length(s.ports) > 0 && trimspace(s.identity) != "" && s.identity != "true" && alltrue([for p in s.ports : p >= 1 && p <= 65535 && floor(p) == p])]) && length(distinct([for s in var.config.services : s.slot])) == length(var.config.services)
    error_message = "Services require unique integer slots 1-499, TCP/UDP, destinations, ports, and scoped identity."
  }
  validation {
    condition     = var.config.gateway_certificate_id == "" || can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.config.gateway_certificate_id))
    error_message = "gateway_certificate_id must be empty (create a new certificate) or an existing Gateway certificate UUID."
  }
  validation {
    condition = alltrue(concat(
      [for p in var.config.posture_checks.firewall_platforms : contains(["windows", "mac"], p)],
      [for p in var.config.posture_checks.disk_encryption_platforms : contains(["windows", "mac", "linux"], p)],
      [for p, v in var.config.posture_checks.os_version_minimums : contains(["windows", "mac", "linux", "ios", "android", "chromeos"], p) && can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+$", v))],
      [var.config.posture_checks.antivirus_update_window_days == null || try(var.config.posture_checks.antivirus_update_window_days >= 1 && floor(var.config.posture_checks.antivirus_update_window_days) == var.config.posture_checks.antivirus_update_window_days, false)]
    ))
    error_message = "Posture checks: firewall supports windows/mac; disk encryption windows/mac/linux; OS minimums need a supported platform and a full semver (e.g. 15.1.0); antivirus window must be a whole number of days >= 1."
  }
  validation {
    condition = alltrue(concat(
      [for r in values(var.config.app_redirects) : r.slot >= 1 && r.slot <= 40 && can(regex("^https://", r.target_uri)) && can(regex("^[A-Z][A-Za-z0-9]*$", r.label)) && length(r.app_ids) > 0],
      [for d in values(var.config.dlp_policies) : d.slot >= 1 && d.slot <= 9 && can(regex("^[A-Z][A-Za-z0-9]*$", d.label)) && length(d.entry_ids) > 0 && contains(["low", "medium", "high", "very_high"], d.confidence_threshold)],
      [length(distinct([for r in values(var.config.app_redirects) : r.slot])) == length(var.config.app_redirects)],
      [length(distinct([for d in values(var.config.dlp_policies) : d.slot])) == length(var.config.dlp_policies)],
      [contains(["allow", "block"], var.config.sandbox_fallback_action)],
      [contains(["allow", "block"], var.config.network_default_action)],
      [for s in values(var.config.system_service_ports) : contains(["tcp", "udp"], s.protocol) && length(s.ports) > 0 && alltrue([for p in s.ports : p >= 1 && p <= 65535])],
      [length(var.config.web_tcp_ports) > 0 && alltrue([for p in var.config.web_tcp_ports : p >= 1 && p <= 65535])],
      [var.config.dlp_inspection_mode == null || contains(["deep", "shallow"], coalesce(var.config.dlp_inspection_mode, "deep"))]
    ))
    error_message = "app_redirects need unique slots 1-40, PascalCase labels, app IDs and https target; dlp_policies need unique slots 1-9, PascalCase labels, entry IDs and a valid confidence; sandbox_fallback_action is allow/block; dlp_inspection_mode is deep/shallow."
  }
  validation {
    condition = alltrue(concat(
      [for t in values(var.config.extra_dex_tests) : contains(["http", "traceroute"], t.kind) && (t.kind == "traceroute" || can(regex("^https?://", t.host))) && length(t.description) <= 200]
    ))
    error_message = "extra_dex_tests: kind is http or traceroute; http hosts need an http(s):// URL."
  }
  validation {
    condition = alltrue(concat(
      var.config.block_page == null ? [] : [can(regex("^#[0-9a-fA-F]{6}$", var.config.block_page.background_color)), can(regex("^https://", var.config.block_page.logo_path))],
      var.config.access_login_design == null ? [] : [can(regex("^#[0-9a-fA-F]{6}$", var.config.access_login_design.background_color)), can(regex("^#[0-9a-fA-F]{6}$", var.config.access_login_design.text_color))],
      var.config.app_launcher == null ? [] : [var.config.access_login_design != null, can(regex("^#[0-9a-fA-F]{6}$", var.config.app_launcher.bg_color)), var.config.app_launcher.header_bg_color == null || can(regex("^#[0-9a-fA-F]{6}$", coalesce(var.config.app_launcher.header_bg_color, "#000000")))]
    ))
    error_message = "Block page, Access login and App Launcher colors must be #rrggbb; app_launcher requires access_login_design (it reuses that styling)."
  }
  validation {
    condition     = alltrue([for c in var.config.blocked_countries : can(regex("^[A-Z]{2}$", c))])
    error_message = "blocked_countries must be ISO 3166-1 alpha-2 codes such as RU."
  }
  validation {
    condition     = length(var.config.security_categories) > 0
    error_message = "Security category protection must not be empty."
  }
  validation {
    condition     = !var.config.enable_tenant_restrictions || (!startswith(var.config.google_tenant, "REPLACE_") && !startswith(var.config.microsoft_tenant, "REPLACE_") && can(regex("^[0-9a-fA-F-]{36}$", var.config.microsoft_directory_id)))
    error_message = "Replace all tenant placeholders before enabling tenant restrictions."
  }
  validation {
    condition     = !var.config.enable_dlp || var.config.dlp_demo_marker || length(var.config.dlp_profile_ids) > 0
    error_message = "DLP needs the synthetic demo detector or real profile IDs."
  }
}
