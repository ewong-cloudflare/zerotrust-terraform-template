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
