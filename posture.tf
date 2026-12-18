locals {
  posture_platform_names = { windows = "Windows", mac = "macOS", linux = "Linux", ios = "iOS", android = "Android", chromeos = "ChromeOS" }
  posture_checks = merge(
    { for p in var.config.posture_checks.firewall_platforms : "firewall_${p}" => {
      name        = "Firewall enabled - ${local.posture_platform_names[p]}", type = "firewall", platform = p
      description = "Passes when the ${local.posture_platform_names[p]} host firewall is enabled."
      input       = { enabled = true }
    } },
    { for p in var.config.posture_checks.disk_encryption_platforms : "disk_encryption_${p}" => {
      name        = "Disk encryption (all disks) - ${local.posture_platform_names[p]}", type = "disk_encryption", platform = p
      description = "Passes when every disk on the ${local.posture_platform_names[p]} device is encrypted."
      input       = { require_all = true }
    } },
    { for p, v in var.config.posture_checks.os_version_minimums : "os_version_${p}" => {
      name        = "OS version ${v} or later - ${local.posture_platform_names[p]}", type = "os_version", platform = p
      description = "${local.posture_platform_names[p]} ${v} or later (Cloudflare One Client minimum)."
      input       = { operator = ">=", version = v }
    } },
    var.config.posture_checks.require_warp ? { warp = {
      name        = "WARP", type = "warp", platform = null, input = null
      description = null
    } } : {},
    var.config.posture_checks.require_gateway ? { gateway = {
      name        = "Gateway", type = "gateway", platform = null, input = null
      description = null
    } } : {},
    { for d in compact([var.config.posture_checks.antivirus_update_window_days == null ? "" : tostring(var.config.posture_checks.antivirus_update_window_days)]) : "antivirus_windows" => {
      name        = "Antivirus active, updated within ${d} days - Windows", type = "antivirus", platform = "windows"
      description = "Windows Security Center reports active antivirus updated within ${d} days."
      input       = { update_window_days = tonumber(d) }
    } }
  )
}
resource "cloudflare_zero_trust_device_posture_rule" "this" {
  for_each    = local.posture_checks
  account_id  = var.account_id
  name        = each.value.name
  description = each.value.description
  type        = each.value.type
  match       = each.value.platform == null ? null : [{ platform = each.value.platform }]
  input       = each.value.input
}

locals {
  posture_group_platforms = sort(distinct(compact([for k, v in local.posture_checks : v.platform if v.type != "disk_encryption"])))
  posture_baseline_checks = {
    for p in local.posture_group_platforms : p => [for k in ["os_version_${p}", "firewall_${p}", "antivirus_${p}"] : cloudflare_zero_trust_device_posture_rule.this[k].id if contains(keys(local.posture_checks), k)]
  }
  posture_encryption_checks = {
    for p in local.posture_group_platforms : p => concat(local.posture_baseline_checks[p], [for k in ["disk_encryption_${p}"] : cloudflare_zero_trust_device_posture_rule.this[k].id if contains(keys(local.posture_checks), k)])
  }
  posture_platform_groups = var.config.posture_rule_groups ? merge(
    { for p in local.posture_group_platforms : "baseline_${p}" => {
      name    = "Baseline - ${local.posture_platform_names[p]}"
      require = local.posture_baseline_checks[p]
    } },
    { for p in local.posture_group_platforms : "baseline_encryption_${p}" => {
      name    = "Baseline + Encryption - ${local.posture_platform_names[p]}"
      require = local.posture_encryption_checks[p]
    } },
    var.config.posture_checks.require_gateway ? { for p in local.posture_group_platforms : "baseline_encryption_gateway_${p}" => {
      name    = "Baseline + Encryption + Gateway - ${local.posture_platform_names[p]}"
      require = concat(local.posture_encryption_checks[p], [cloudflare_zero_trust_device_posture_rule.this["gateway"].id])
    } } : {}
  ) : {}
}

resource "cloudflare_zero_trust_access_group" "posture_platform" {
  for_each   = local.posture_platform_groups
  account_id = var.account_id
  name       = each.value.name
  include    = [{ device_posture = { integration_uid = each.value.require[0] } }]
  require    = length(each.value.require) > 1 ? [for id in slice(each.value.require, 1, length(each.value.require)) : { device_posture = { integration_uid = id } }] : null
}

resource "cloudflare_zero_trust_access_group" "posture_baseline" {
  count      = var.config.posture_rule_groups ? 1 : 0
  account_id = var.account_id
  name       = "Baseline"
  include    = [for p in local.posture_group_platforms : { group = { id = cloudflare_zero_trust_access_group.posture_platform["baseline_${p}"].id } }]
}

resource "cloudflare_zero_trust_access_group" "posture_baseline_encryption" {
  count      = var.config.posture_rule_groups ? 1 : 0
  account_id = var.account_id
  name       = "Baseline + Encryption"
  include    = [for p in local.posture_group_platforms : { group = { id = cloudflare_zero_trust_access_group.posture_platform["baseline_encryption_${p}"].id } }]
}

resource "cloudflare_zero_trust_access_group" "posture_baseline_encryption_gateway" {
  count      = var.config.posture_rule_groups && var.config.posture_checks.require_gateway ? 1 : 0
  account_id = var.account_id
  name       = "Baseline + Encryption + Gateway"
  include    = [for p in local.posture_group_platforms : { group = { id = cloudflare_zero_trust_access_group.posture_platform["baseline_encryption_gateway_${p}"].id } }]
}
