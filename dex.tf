locals {
  dex_tests = {
    cloudflare_trace = { kind = "traceroute", host = "1.1.1.1", description = "Traceroute to Cloudflare DNS (1.1.1.1) for baseline path and latency." }
    google_trace     = { kind = "traceroute", host = "8.8.8.8", description = "Traceroute to Google DNS (8.8.8.8) for baseline path and latency." }
    google_http      = { kind = "http", host = "https://www.google.com", description = "HTTP GET to www.google.com for baseline web availability." }
  }
  all_dex_tests = merge(local.dex_tests, var.config.extra_dex_tests)
}
resource "cloudflare_zero_trust_dex_test" "this" {
  for_each    = var.config.enable_dex ? local.all_dex_tests : {}
  account_id  = var.account_id
  name        = "DEX_${each.key}"
  description = each.value.description
  enabled     = true
  interval    = "0h30m0s"
  data        = { kind = each.value.kind, host = each.value.host, method = each.value.kind == "http" ? "GET" : null }
  depends_on  = [cloudflare_zero_trust_device_default_profile.this]
}
