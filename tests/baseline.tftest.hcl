mock_provider "cloudflare" {}
variables {
  account_id               = "00000000000000000000000000000000"
  team_name                = "test-template"
  enrollment_emails        = ["operator@example.com"]
  enrollment_email_domains = []
  config                   = {}
}
run "baseline" {
  command = plan
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.net_private_deny.precedence < cloudflare_zero_trust_gateway_policy.net_web.precedence && cloudflare_zero_trust_gateway_policy.net_web.precedence < cloudflare_zero_trust_gateway_policy.net_default_deny[0].precedence
    error_message = "Private deny must precede public web allow, which must precede catch-all deny."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.net_default_deny[0].action == "block" && cloudflare_zero_trust_gateway_policy.net_default_deny[0].traffic == "net.protocol in {\"tcp\" \"udp\"}"
    error_message = "Catch-all deny is required."
  }
  assert {
    condition     = length(cloudflare_zero_trust_dex_test.this) == 3 && !cloudflare_zero_trust_gateway_policy.http_tenant_google.enabled
    error_message = "Require three DEX tests and disabled tenant placeholders."
  }
}
run "full_features" {
  command = plan
  variables {
    config = {
      production        = true
      enable_dlp        = true
      enable_rbi        = true
      isolation_domains = ["example.com"]
      services          = { demo = { destinations = ["10.1.1.1/32"], ports = [443], protocol = "tcp", identity = "identity.email == \"operator@example.com\"", slot = 1, description = "Scoped test", users = "engineering" } }
    }
  }
  assert {
    condition     = cloudflare_zero_trust_device_default_profile.this.switch_locked && !cloudflare_zero_trust_device_default_profile.this.allowed_to_leave && length(cloudflare_zero_trust_gateway_policy.dlp) == 1
    error_message = "Production client controls and DLP must exist."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.services["demo"].name == "Engineering-NET-Demo-Allow"
    error_message = "Service display name must use its user label."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.services["demo"].precedence < cloudflare_zero_trust_gateway_policy.net_private_deny.precedence
    error_message = "Service allowances must be above private deny."
  }
}
run "domain_enrollment" {
  command = plan
  variables {
    enrollment_emails        = []
    enrollment_email_domains = ["example.com"]
  }
  assert {
    condition     = length(cloudflare_zero_trust_access_policy.enrollment.include) == 1
    error_message = "Domain-only enrollment must produce one include rule."
  }
}
run "reject_empty_enrollment" {
  command = plan
  variables { enrollment_emails = [] }
  expect_failures = [var.enrollment_emails]
}
run "reject_wildcard_domain" {
  command = plan
  variables { enrollment_email_domains = ["*.example.com"] }
  expect_failures = [var.enrollment_email_domains]
}
run "existing_certificate" {
  command = plan
  variables { config = { gateway_certificate_id = "11111111-2222-3333-4444-555555555555" } }
  assert {
    condition     = length(cloudflare_zero_trust_gateway_certificate.inspection) == 0 && cloudflare_zero_trust_gateway_settings.this.settings.certificate.id == "11111111-2222-3333-4444-555555555555"
    error_message = "An existing certificate must be reused without creating a new one."
  }
}
run "optional_lists_absent_by_default" {
  command = plan
  assert {
    condition     = length(setintersection(toset(keys(cloudflare_zero_trust_list.this)), toset(["rbi", "private_dns", "isolation", "dlp_exempt", "dex", "isolate_domains", "sandbox_domains", "mcp_exceptions"]))) == 0 && length(cloudflare_zero_trust_gateway_policy.net_private_dns) == 0 && length(cloudflare_zero_trust_gateway_policy.http_isolate) == 0
    error_message = "Unused optional lists and their policies must not be created."
  }
  assert {
    condition     = length(cloudflare_zero_trust_device_posture_rule.this) == 0
    error_message = "Posture checks are opt-in."
  }
}
run "posture_checks" {
  command = plan
  variables {
    config = {
      enable_dlp         = true
      dlp_exempt_domains = ["example.com"]
      posture_checks = {
        firewall_platforms           = ["windows", "mac"]
        disk_encryption_platforms    = ["windows", "mac"]
        os_version_minimums          = { windows = "10.0.19044", mac = "15.1.0" }
        antivirus_update_window_days = 14
      }
    }
  }
  assert {
    condition     = length(cloudflare_zero_trust_device_posture_rule.this) == 7 && cloudflare_zero_trust_device_posture_rule.this["antivirus_windows"].input.update_window_days == 14 && cloudflare_zero_trust_device_posture_rule.this["disk_encryption_mac"].input.require_all
    error_message = "Expected 7 posture rules with the configured inputs."
  }
  assert {
    condition     = contains(keys(cloudflare_zero_trust_list.this), "dlp_exempt")
    error_message = "DLP exemption list must exist when exemptions are configured."
  }
}
run "posture_rule_groups" {
  command = plan
  variables {
    config = {
      posture_rule_groups = true
      posture_checks = {
        firewall_platforms           = ["windows", "mac"]
        disk_encryption_platforms    = ["windows", "mac"]
        os_version_minimums          = { windows = "10.0.22000", mac = "15.1.0" }
        antivirus_update_window_days = 14
        require_gateway              = true
      }
    }
  }
  override_resource {
    target          = cloudflare_zero_trust_device_posture_rule.this
    override_during = plan
    values          = { id = "00000000-0000-0000-0000-0000000000aa" }
  }
  override_resource {
    target          = cloudflare_zero_trust_access_group.posture_platform
    override_during = plan
    values          = { id = "00000000-0000-0000-0000-0000000000bb" }
  }
  assert {
    condition     = length(cloudflare_zero_trust_access_group.posture_platform) == 6 && length(cloudflare_zero_trust_access_group.posture_platform["baseline_encryption_gateway_windows"].require) == 4 && length(cloudflare_zero_trust_access_group.posture_platform["baseline_encryption_gateway_mac"].require) == 3 && cloudflare_zero_trust_access_group.posture_platform["baseline_encryption_gateway_mac"].name == "Baseline + Encryption + Gateway - macOS" && length(cloudflare_zero_trust_access_group.posture_platform["baseline_windows"].require) == 2 && length(cloudflare_zero_trust_access_group.posture_platform["baseline_mac"].require) == 1 && length(cloudflare_zero_trust_access_group.posture_platform["baseline_encryption_windows"].require) == 3 && length(cloudflare_zero_trust_access_group.posture_platform["baseline_encryption_mac"].require) == 2
    error_message = "Platform groups must require OS version + firewall (+ antivirus on Windows), plus disk encryption for the encryption tier."
  }
  assert {
    condition     = cloudflare_zero_trust_access_group.posture_baseline[0].name == "Baseline" && length(cloudflare_zero_trust_access_group.posture_baseline[0].include) == 2 && cloudflare_zero_trust_access_group.posture_baseline_encryption[0].name == "Baseline + Encryption" && cloudflare_zero_trust_access_group.posture_baseline_encryption_gateway[0].name == "Baseline + Encryption + Gateway" && length(cloudflare_zero_trust_access_group.posture_baseline_encryption_gateway[0].include) == 2 && cloudflare_zero_trust_access_group.posture_baseline_encryption_gateway[0].require == null
    error_message = "Tier groups must OR the platform groups; the Gateway tier must also require the Gateway check."
  }
  assert {
    condition     = alltrue([for g in values(cloudflare_zero_trust_access_group.posture_platform) : length(g.include) == 1 && g.include[0].device_posture != null && g.include[0].everyone == null])
    error_message = "Posture rule groups must contain only device posture rules (no Everyone or identity)."
  }
  assert {
    condition     = !contains(keys(cloudflare_zero_trust_device_posture_rule.this), "warp")
    error_message = "WARP posture check is opt-in."
  }
}
run "sop_optional_blocks" {
  command = plan
  override_resource {
    target          = cloudflare_zero_trust_list.this
    override_during = plan
    values          = { id = "00000000-0000-0000-0000-000000000001" }
  }
  variables {
    config = {
      aup_categories        = [15, 17, 32]
      http_aup_categories   = [2, 8, 15, 17, 32]
      blocked_app_ids       = [1199, 1340]
      blocked_countries     = ["RU", "KP"]
      blocked_tld_regexes   = ["[.](cn|ru)$", "[.](zip|mobi)$"]
      phishing_domain_regex = ".*okta.*|.*sso.*"
      block_ips             = ["203.0.113.1"]
    }
  }
  assert {
    condition     = length(cloudflare_zero_trust_gateway_policy.dns_optional) == 3 && length(cloudflare_zero_trust_gateway_policy.http_apps) == 1
    error_message = "All configured SOP block policies must be created."
  }
  assert {
    condition     = length(distinct([for p in values(cloudflare_zero_trust_gateway_policy.dns_optional) : p.precedence])) == 3 && alltrue([for p in values(cloudflare_zero_trust_gateway_policy.dns_optional) : p.precedence > cloudflare_zero_trust_gateway_policy.dns_threats.precedence && p.precedence < 10000])
    error_message = "SOP DNS blocks must be unique and below the threat block."
  }
  assert {
    condition     = strcontains(cloudflare_zero_trust_gateway_policy.dns_optional["dns_tld"].traffic, "any(dns.domains[*] matches \"[.](cn|ru)$\") or any(dns.domains[*] matches \"[.](zip|mobi)$\")") && strcontains(cloudflare_zero_trust_gateway_policy.dns_optional["dns_geo"].traffic, "{\"KP\" \"RU\"}")
    error_message = "TLD and geo expressions must be rendered correctly."
  }
  assert {
    condition     = strcontains(cloudflare_zero_trust_gateway_policy.http_aup.traffic, "{2 8 15 17 32}") && strcontains(cloudflare_zero_trust_gateway_policy.dns_aup.traffic, "{15 17 32}")
    error_message = "HTTP categories must override DNS categories."
  }
  assert {
    condition     = alltrue([for k, m in local.block_messages : length(m) <= 100])
    error_message = "Notification too long."
  }
}
run "dns_allowlist_after_blocks" {
  command = plan
  variables {
    config = { domain_exceptions = ["example.com"], dns_security_categories = [68, 134] }
  }
  override_resource {
    target          = cloudflare_zero_trust_list.this
    override_during = plan
    values          = { id = "00000000-0000-0000-0000-000000000001" }
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.dns_allowlist.name == "All-DNS-DomainAllowlist-Allow" && cloudflare_zero_trust_gateway_policy.dns_resolved_ip.name == "All-DNS-ResolvedIpBlocklist-Block" && cloudflare_zero_trust_gateway_policy.dns_allowlist.enabled && cloudflare_zero_trust_gateway_policy.dns_allowlist.action == "allow" && cloudflare_zero_trust_gateway_policy.dns_allowlist.precedence > cloudflare_zero_trust_gateway_policy.dns_threats.precedence && cloudflare_zero_trust_gateway_policy.dns_allowlist.precedence > cloudflare_zero_trust_gateway_policy.dns_blocklist.precedence && cloudflare_zero_trust_gateway_policy.dns_allowlist.precedence > cloudflare_zero_trust_gateway_policy.dns_resolved_ip.precedence
    error_message = "Domain allowlist must run after threat, curated and resolved-IP blocks."
  }
  assert {
    condition     = strcontains(cloudflare_zero_trust_gateway_policy.dns_threats.traffic, "{134 68}") && strcontains(cloudflare_zero_trust_gateway_policy.http_threats.traffic, "{117 131")
    error_message = "DNS security categories must override only the DNS threat rule."
  }
  assert {
    condition     = !contains(keys(cloudflare_zero_trust_list.this), "encrypted_dns") && strcontains(cloudflare_zero_trust_gateway_policy.http_doh[0].traffic, "\"dns.google\"")
    error_message = "Encrypted DNS list removed; HTTP DoH block must use inline hosts."
  }
}
run "dashboard_features" {
  command = plan
  variables {
    config = {
      enable_dlp             = true
      do_not_inspect_apps    = true
      block_unapproved_apps  = true
      block_unsanctioned_ai  = true
      block_unsanctioned_mcp = true
      isolate_in_review_apps = true
      isolation_categories   = [169, 177]
      sandbox_domains        = ["sandbox.example.com"]
      block_doh_hosts        = false
      block_external_dns     = false
      network_default_deny   = false
      app_redirects          = { chatgpt = { label = "ChatGPT", app_ids = [1199], target_uri = "https://gemini.google.com", slot = 1 } }
      dlp_policies           = { credit_card = { label = "CreditCard", entry_ids = ["00000000-0000-0000-0000-000000000009"], slot = 2 } }
      posture_checks         = { require_warp = true, require_gateway = true }
    }
  }
  override_resource {
    target          = cloudflare_zero_trust_list.this
    override_during = plan
    values          = { id = "00000000-0000-0000-0000-000000000001" }
  }
  override_resource {
    target          = cloudflare_zero_trust_dlp_custom_profile.policies
    override_during = plan
    values          = { id = "00000000-0000-0000-0000-000000000002" }
  }
  assert {
    condition     = length(cloudflare_zero_trust_gateway_policy.http_doh) == 0 && length(cloudflare_zero_trust_gateway_policy.net_block_external_dns) == 0 && length(cloudflare_zero_trust_gateway_policy.net_default_deny) == 0
    error_message = "Optional baseline rules must be removable."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.app_redirects["chatgpt"].name == "All-HTTP-ChatGPT-Redirect" && cloudflare_zero_trust_gateway_policy.app_redirects["chatgpt"].precedence == 22500
    error_message = "Redirect policy name/precedence mismatch."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.dlp_policies["credit_card"].name == "All-DLP-CreditCard-Block" && cloudflare_zero_trust_gateway_policy.dlp_policies["credit_card"].precedence == 32200 && cloudflare_zero_trust_dlp_custom_profile.policies["credit_card"].name == "CreditCard_Low"
    error_message = "DLP policy/profile naming mismatch."
  }
  assert {
    condition     = strcontains(cloudflare_zero_trust_gateway_policy.http_tls_bypass.traffic, "and not(any(app.statuses[*] == \"unapproved\")) and not(any(domains[*] in $")
    error_message = "Do Not Inspect apps must exclude both unapproved and blocklisted destinations."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.http_isolate[0].traffic == "any(content_categories[*] in {169 177}) or any(domains[*] in $00000000-0000-0000-0000-000000000001)" && length(cloudflare_zero_trust_gateway_policy.http_sandbox) == 1 && length(cloudflare_zero_trust_gateway_policy.http_in_review) == 1 && length(cloudflare_zero_trust_gateway_policy.http_ai) == 1 && length(cloudflare_zero_trust_gateway_policy.http_mcp) == 1
    error_message = "Dashboard-derived HTTP policies must render."
  }
  assert {
    condition     = contains(keys(cloudflare_zero_trust_device_posture_rule.this), "warp") && contains(keys(cloudflare_zero_trust_device_posture_rule.this), "gateway")
    error_message = "WARP and Gateway posture checks must be created."
  }
  assert {
    condition     = alltrue([for k, d in local.policy_descriptions : length(d) > 20 && length(d) <= 500])
    error_message = "Every policy needs a meaningful description."
  }
  assert {
    condition     = alltrue([for k, v in local.posture_checks : (v.description == null ? true : length(v.description) <= 100) && !strcontains(v.name, ">")]) && alltrue([for k, v in cloudflare_zero_trust_dlp_custom_profile.policies : length(v.description) <= 60])
    error_message = "Posture descriptions are limited to 100 characters; keep DLP profile descriptions short."
  }
}
run "branding_and_dex" {
  command = plan
  variables {
    config = {
      extra_dex_tests     = { meet = { kind = "http", host = "https://meet.google.com/", description = "Google Meet" }, meet_media = { kind = "traceroute", host = "lens.meet.l.google.com", description = "Meet media" } }
      block_page          = { name = "Example", header_text = "Blocked", footer_text = "Contact IT", logo_path = "https://example.com/logo.png" }
      access_login_design = { header_text = "Sign in", footer_text = "Authorized users only", logo_path = "https://example.com/logo.png", logo_path_light = "https://example.com/logo-light.png" }
      app_launcher        = { bg_color = "#fbf8f1", header_bg_color = "#fbf8f1", light_header = true, button_color = "#1f3a5f" }
    }
  }
  assert {
    condition     = cloudflare_zero_trust_access_application.app_launcher[0].header_bg_color == "#fbf8f1" && cloudflare_zero_trust_access_application.app_launcher[0].landing_page_design.button_color == "#1f3a5f" && cloudflare_zero_trust_access_application.app_launcher[0].landing_page_design.title == "Sign in" && cloudflare_zero_trust_access_application.app_launcher[0].app_launcher_logo_url == "https://example.com/logo-light.png" && cloudflare_zero_trust_access_application.app_launcher[0].landing_page_design.image_url == "https://example.com/logo-light.png"
    error_message = "App Launcher must reuse the Access login styling."
  }
  assert {
    condition     = length(cloudflare_zero_trust_dex_test.this) == 5 && cloudflare_zero_trust_dex_test.this["meet"].data.method == "GET" && cloudflare_zero_trust_dex_test.this["meet_media"].data.method == null
    error_message = "Extra DEX tests must be added with GET for HTTP and no method for traceroute."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_settings.this.settings.block_page.enabled && cloudflare_zero_trust_gateway_settings.this.settings.block_page.mode == "customized_block_page" && cloudflare_zero_trust_organization.this.login_design.header_text == "Sign in"
    error_message = "Block page and Access login design must be applied."
  }
  assert {
    condition     = alltrue([for p in [cloudflare_zero_trust_gateway_policy.http_threats, cloudflare_zero_trust_gateway_policy.http_blocklist, cloudflare_zero_trust_gateway_policy.http_connect, cloudflare_zero_trust_gateway_policy.http_aup] : p.precedence > cloudflare_zero_trust_gateway_policy.http_tls_bypass.precedence]) && cloudflare_zero_trust_gateway_policy.http_tls_bypass.precedence < 22500
    error_message = "Do Not Inspect must be the first HTTP rule."
  }
}
run "network_catch_all_monitor" {
  command = plan
  variables {
    config = {
      network_default_action = "allow"
      web_tcp_ports          = [80, 443, 8080]
      system_service_ports   = { ntp = { protocol = "udp", ports = [123] }, apns = { protocol = "tcp", ports = [5223] } }
    }
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.net_default_deny[0].action == "allow" && cloudflare_zero_trust_gateway_policy.net_default_deny[0].name == "All-NET-UnmatchedTraffic-Allow" && !cloudflare_zero_trust_gateway_policy.net_default_deny[0].rule_settings.notification_settings.enabled
    error_message = "Monitor mode must log (allow) without notifications."
  }
  assert {
    condition     = alltrue([for p in [cloudflare_zero_trust_gateway_policy.net_warp[0], cloudflare_zero_trust_gateway_policy.net_rbi[0], cloudflare_zero_trust_gateway_policy.net_system[0], cloudflare_zero_trust_gateway_policy.net_web] : p.action == "allow" && p.precedence < cloudflare_zero_trust_gateway_policy.net_default_deny[0].precedence])
    error_message = "All allow policies must sit above the catch-all."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.net_system[0].traffic == "(net.protocol == \"tcp\" and net.dst.port in {5223}) or (net.protocol == \"udp\" and net.dst.port in {123})" && strcontains(cloudflare_zero_trust_gateway_policy.net_web.traffic, "net.dst.port in {80 443 8080}")
    error_message = "System and web port expressions must render."
  }
}
run "reject_bad_posture_platform" {
  command = plan
  variables { config = { posture_checks = { firewall_platforms = ["linux"] } } }
  expect_failures = [var.config]
}
run "reject_placeholder_activation" {
  command = plan
  variables { config = { enable_tenant_restrictions = true } }
  expect_failures = [var.config]
}
run "reject_unscoped_service" {
  command = plan
  variables { config = { services = { bad = { destinations = ["10.1.1.1"], ports = [443], protocol = "tcp", identity = "", slot = 1, description = "invalid" } } } }
  expect_failures = [var.config]
}

run "names_and_block_notifications" {
  command = plan
  variables {
    config = { enable_dlp = true, enable_rbi = true }
  }
  assert {
    condition     = alltrue([for name in values(local.policy_names) : can(regex("^All-(DNS|NET|HTTP|DLP)-[A-Z][A-Za-z0-9]*-(Block|Allow|Redirect|Quarantine|DoNotInspect|Isolate|SafeSearch|RestrictedMode)$", name))])
    error_message = "Every baseline policy must follow the naming convention."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.dns_threats.name == "All-DNS-SecurityCategories-Block"
    error_message = "DNS security-category policy must use the requested name."
  }
  assert {
    condition     = alltrue([for message in values(local.block_messages) : length(message) <= 100])
    error_message = "Client notification exceeds the 100-character limit."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.dns_threats.rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.dns_threats.rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.dns_threats.name}"
    error_message = "Missing or incorrect notification for dns_threats."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.dns_threats.rule_settings.block_page_enabled
    error_message = "DNS block page must be enabled."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.dns_blocklist.rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.dns_blocklist.rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.dns_blocklist.name}"
    error_message = "Missing or incorrect notification for dns_blocklist."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.dns_blocklist.rule_settings.block_page_enabled
    error_message = "DNS block page must be enabled."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.dns_aup.rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.dns_aup.rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.dns_aup.name}"
    error_message = "Missing or incorrect notification for dns_aup."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.dns_aup.rule_settings.block_page_enabled
    error_message = "DNS block page must be enabled."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.l4_threats.rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.l4_threats.rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.l4_threats.name}"
    error_message = "Missing or incorrect notification for l4_threats."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.net_blocklist.rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.net_blocklist.rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.net_blocklist.name}"
    error_message = "Missing or incorrect notification for net_blocklist."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.net_block_external_dns[0].rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.net_block_external_dns[0].rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.net_block_external_dns[0].name}"
    error_message = "Missing or incorrect notification for net_block_external_dns."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.net_private_deny.rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.net_private_deny.rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.net_private_deny.name}"
    error_message = "Missing or incorrect notification for net_private_deny."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.net_default_deny[0].rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.net_default_deny[0].rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.net_default_deny[0].name}"
    error_message = "Missing or incorrect notification for net_default_deny."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.http_threats.rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.http_threats.rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.http_threats.name}"
    error_message = "Missing or incorrect notification for http_threats."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.http_threats.rule_settings.block_page == null
    error_message = "HTTP blocks must inherit account settings without a redirect override."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.http_blocklist.rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.http_blocklist.rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.http_blocklist.name}"
    error_message = "Missing or incorrect notification for http_blocklist."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.http_blocklist.rule_settings.block_page == null
    error_message = "HTTP blocks must inherit account settings without a redirect override."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.http_doh[0].rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.http_doh[0].rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.http_doh[0].name}"
    error_message = "Missing or incorrect notification for http_doh."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.http_doh[0].rule_settings.block_page == null
    error_message = "HTTP blocks must inherit account settings without a redirect override."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.http_connect.rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.http_connect.rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.http_connect.name}"
    error_message = "Missing or incorrect notification for http_connect."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.http_connect.rule_settings.block_page == null
    error_message = "HTTP blocks must inherit account settings without a redirect override."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.http_aup.rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.http_aup.rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.http_aup.name}"
    error_message = "Missing or incorrect notification for http_aup."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.http_aup.rule_settings.block_page == null
    error_message = "HTTP blocks must inherit account settings without a redirect override."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.dlp[0].rule_settings.notification_settings.enabled && cloudflare_zero_trust_gateway_policy.dlp[0].rule_settings.notification_settings.msg == "This site is blocked due to policy: ${cloudflare_zero_trust_gateway_policy.dlp[0].name}"
    error_message = "Missing or incorrect notification for dlp."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.dlp[0].rule_settings.block_page == null
    error_message = "HTTP blocks must inherit account settings without a redirect override."
  }
}

run "precedence_guardrails" {
  command = plan
  variables {
    config = { enable_rbi = true, isolation_domains = ["example.com"], private_dns_ips = ["10.0.0.53"], enable_dlp = true }
  }
  assert {
    condition = length(distinct([
      cloudflare_zero_trust_gateway_policy.dns_threats.precedence,
      cloudflare_zero_trust_gateway_policy.dns_blocklist.precedence,
      cloudflare_zero_trust_gateway_policy.dns_resolved_ip.precedence,
      cloudflare_zero_trust_gateway_policy.dns_allowlist.precedence,
      cloudflare_zero_trust_gateway_policy.dns_aup.precedence,
      cloudflare_zero_trust_gateway_policy.dns_safesearch.precedence,
      cloudflare_zero_trust_gateway_policy.dns_youtube.precedence,
      cloudflare_zero_trust_gateway_policy.l4_threats.precedence,
      cloudflare_zero_trust_gateway_policy.net_blocklist.precedence,
      cloudflare_zero_trust_gateway_policy.net_private_dns[0].precedence,
      cloudflare_zero_trust_gateway_policy.net_block_external_dns[0].precedence,
      cloudflare_zero_trust_gateway_policy.net_access_apps.precedence,
      cloudflare_zero_trust_gateway_policy.net_private_deny.precedence,
      cloudflare_zero_trust_gateway_policy.net_rbi[0].precedence,
      cloudflare_zero_trust_gateway_policy.net_warp[0].precedence,
      cloudflare_zero_trust_gateway_policy.net_system[0].precedence,
      cloudflare_zero_trust_gateway_policy.net_web.precedence,
      cloudflare_zero_trust_gateway_policy.net_default_deny[0].precedence,
      cloudflare_zero_trust_gateway_policy.http_threats.precedence,
      cloudflare_zero_trust_gateway_policy.http_tls_bypass.precedence,
      cloudflare_zero_trust_gateway_policy.http_blocklist.precedence,
      cloudflare_zero_trust_gateway_policy.http_doh[0].precedence,
      cloudflare_zero_trust_gateway_policy.http_connect.precedence,
      cloudflare_zero_trust_gateway_policy.http_aup.precedence,
      cloudflare_zero_trust_gateway_policy.http_isolate[0].precedence,
      cloudflare_zero_trust_gateway_policy.http_tenant_google.precedence,
      cloudflare_zero_trust_gateway_policy.http_tenant_microsoft.precedence
    ])) == 27
    error_message = "All 27 baseline precedence values must be unique."
  }
  assert {
    condition = alltrue([for value in [
      cloudflare_zero_trust_gateway_policy.dns_threats.precedence,
      cloudflare_zero_trust_gateway_policy.dns_blocklist.precedence,
      cloudflare_zero_trust_gateway_policy.dns_resolved_ip.precedence,
      cloudflare_zero_trust_gateway_policy.dns_allowlist.precedence,
      cloudflare_zero_trust_gateway_policy.dns_aup.precedence,
      cloudflare_zero_trust_gateway_policy.dns_safesearch.precedence,
      cloudflare_zero_trust_gateway_policy.dns_youtube.precedence,
      cloudflare_zero_trust_gateway_policy.l4_threats.precedence,
      cloudflare_zero_trust_gateway_policy.net_blocklist.precedence,
      cloudflare_zero_trust_gateway_policy.net_private_dns[0].precedence,
      cloudflare_zero_trust_gateway_policy.net_block_external_dns[0].precedence,
      cloudflare_zero_trust_gateway_policy.net_access_apps.precedence,
      cloudflare_zero_trust_gateway_policy.net_private_deny.precedence,
      cloudflare_zero_trust_gateway_policy.net_rbi[0].precedence,
      cloudflare_zero_trust_gateway_policy.net_warp[0].precedence,
      cloudflare_zero_trust_gateway_policy.net_system[0].precedence,
      cloudflare_zero_trust_gateway_policy.net_web.precedence,
      cloudflare_zero_trust_gateway_policy.net_default_deny[0].precedence,
      cloudflare_zero_trust_gateway_policy.http_threats.precedence,
      cloudflare_zero_trust_gateway_policy.http_tls_bypass.precedence,
      cloudflare_zero_trust_gateway_policy.http_blocklist.precedence,
      cloudflare_zero_trust_gateway_policy.http_doh[0].precedence,
      cloudflare_zero_trust_gateway_policy.http_connect.precedence,
      cloudflare_zero_trust_gateway_policy.http_aup.precedence,
      cloudflare_zero_trust_gateway_policy.http_isolate[0].precedence,
      cloudflare_zero_trust_gateway_policy.http_tenant_google.precedence,
      cloudflare_zero_trust_gateway_policy.http_tenant_microsoft.precedence
    ] : value < 12010 || value > 16990])
    error_message = "Baseline policies must not occupy the reserved service band."
  }
  assert {
    condition     = cloudflare_zero_trust_gateway_policy.net_block_external_dns[0].precedence < 12010 && 16990 < cloudflare_zero_trust_gateway_policy.net_private_deny.precedence && cloudflare_zero_trust_gateway_policy.http_threats.precedence < cloudflare_zero_trust_gateway_policy.http_tenant_google.precedence && cloudflare_zero_trust_gateway_policy.http_tenant_google.precedence > cloudflare_zero_trust_gateway_policy.dlp[0].precedence
    error_message = "Preserve security, service, private-deny and tenant ordering."
  }
}
