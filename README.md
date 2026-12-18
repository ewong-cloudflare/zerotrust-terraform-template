# Cloudflare One Terraform template

Six Terraform files, one example settings file, one README. Terraform loads all
.tf files in this directory together. These file boundaries are for readability,
not separate modules or deployments. No functionality was intentionally removed.
This is not an official reference architecture or production certification.

## Files

| File | Purpose |
|---|---|
| main.tf | Provider pin, organization, identity/enrollment, WARP, global settings, names, lists and outputs |
| variables.tf | Input definitions, defaults and guardrails |
| policies_dns.tf | DNS policies |
| policies_l4.tf | Network policies and scoped service allowances |
| policies_http.tf | HTTP, tenant restrictions, RBI and DLP |
| dex.tf | Three DEX tests |
| posture.tf | Opt-in Cloudflare One Client posture checks (firewall, disk encryption, OS version, antivirus) |
| terraform.tfvars.example | The deployment settings you copy and edit |
| README.md | Setup, policy design, limitations and acceptance checklist |

Four supporting files: .gitignore, .terraform.lock.hcl, tests/baseline.tftest.hcl
and .github/workflows/validate.yml. Keep them for secret/state protection,
repeatable provider installs, tests and CI. You normally only edit terraform.tfvars.

## Quick start: empty disposable account first

1. Confirm Gateway, DEX, DLP and RBI entitlements. The example enables optional
features but does not purchase licenses. Module defaults keep DLP/RBI off.
2. Confirm the account has no organization/IdPs/enrollment/policies owned elsewhere.
If account signup already created an organization or OTP provider, deliberately
import/adapt those resources before applying. This is a bootstrap, not an overlay.
3. Install Terraform 1.11.4 or compatible 1.x. Provider is pinned to 5.29.0.
4. Copy terraform.tfvars.example to terraform.tfvars; set your account ID,
unique team name, enrollment emails and desired options. Supply
CLOUDFLARE_API_TOKEN through your environment/secret manager, never Git. Scope
permissions to the target account and required Access organization/IdP,
applications/policies, Zero Trust/Gateway and DEX resources. Do not use a Global API Key.
5. Run from this directory:

```sh
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars; securely set CLOUDFLARE_API_TOKEN.
terraform init
terraform validate
terraform plan -out=review.tfplan
# Review the complete plan before applying:
terraform apply review.tfplan
terraform plan -detailed-exitcode  # require 0 after convergence
```

For another deployment, use a separate private working directory and separate
state/backend. Merely changing account_id or tfvars while reusing the same state
is unsafe. Configure encrypted remote state with access control and locking before
shared/production use. Never commit tokens, actual tfvars, state or saved plans.

## Demo / production options

One settings file replaces duplicated example folders. Demo uses production=false
and enable_otp=true. Production uses production=true and normally enable_otp=false:
this locks the client, prevents leaving the organization and disables client-managed
updates. Arrange MDM updates and recovery before enabling it. OTP is not
phishing-resistant MFA. Cloudflare login is restricted to account members and
explicit enrollment emails, not employee corporate SSO. Manually integrate an
enterprise IdP, then explicitly supply its ID. New IdPs are not automatically trusted.
enrollment_email_domains optionally allows a whole email domain. Combined with OTP,
anyone with a mailbox in that domain can enroll; prefer explicit emails or an
enterprise IdP for production.

If Zero Trust onboarding already created the organization and Cloudflare login
provider, import them before the first plan instead of creating duplicates:

```sh
terraform import cloudflare_zero_trust_organization.this '<account_id>'
terraform import 'cloudflare_zero_trust_access_identity_provider.cloudflare[0]' 'accounts/<account_id>/<idp_id>'
```

Onboarding may also create default Gateway rules (for example "Do Not Inspect" and
"Default deny for private traffic"). They are not managed here; review, remove or
re-number them so they do not collide with this template's precedence bands.

DLP initially detects only the synthetic marker CF_DEMO_SECRET_12345678. Add
approved enabled sensitive-data profile IDs and disable dlp_demo_marker when ready.
RBI initially isolates example.com. Tenant-header rules are disabled until their
placeholder values are replaced and validated. Microsoft headers are v1 examples,
not v2/Universal Tenant Restrictions or comprehensive consumer-account coverage.

By default a new Gateway CA is created and activated. Set
config.gateway_certificate_id to an existing, active certificate UUID to reuse it
instead (for example the Cloudflare-managed CA created during onboarding).
The Gateway CA must be active and trusted on each endpoint/browser/application
before inspection. Automatic installation does not cover every trust store;
MDM/manual steps may be needed. Pilot one device before broad enrollment.

## Existing deployments: read before changing layout

If you used the previous root directly (or continue calling it as the same module),
combining files does not change resource addresses. No moved blocks are needed for
file moves alone. HOWEVER, the previous examples/demo and examples/production
roots called this code as module.one. Switching an already-applied example to this
flat root changes addresses from module.one.* to root resources. Do not apply that
switch as-is. Keep the existing example root outside this template, or plan a
reviewed state/address migration first. Require no unintended creation/destruction.
Do not discard the existing state or apply a fresh state to a managed account.

## Validation and maintenance

```sh
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
terraform test
```

Structural precedence checks now live in Terraform tests: no Python checker is
required. Six mock test runs cover baseline behavior, full-feature configuration,
invalid tenant/service input, naming/notifications and precedence guardrails.
Mock tests and schema validation do not establish API or traffic correctness.
No live account apply, device tests or second-apply convergence was performed when
preparing this package. Complete the acceptance checklist below in a disposable account.

Use one Terraform writer per list. Track exception owner, reason and review/expiry
in change control. Keep stable service keys and slots. Stage provider upgrades and
policy reordering. CI is validation-only; no automatic apply. Pin CI actions to
reviewed full commit SHAs for stricter supply-chain requirements. Choose a license
and complete your organization's public-release review before publishing.


## Policy design

### Reusable inputs

Lists are generated from config using stable names and referenced using resource IDs, not copied IDs. Domain blocks/AUP/isolation use suffix-aware domain selectors. TLS exceptions intentionally match exact connection hostnames. Empty lists are placeholders, not universal allows. Feature-specific lists and their policies are created only when used: private_dns (private_dns_ips set), rbi (enable_rbi), isolation (enable_rbi and isolation_domains set) and dlp_exempt (enable_dlp and dlp_exempt_domains set).

Posture checks are opt-in via config.posture_checks and only collect device state; reference them from Access or Gateway policies (device_posture) to enforce them. Firewall supports Windows/macOS, disk encryption Windows/macOS/Linux (Linux /boot is usually unencrypted, so require-all fails), antivirus Windows only. OS minimums need full semver, for example Windows 10.0.19044 and macOS 15.1.0.

Security category IDs default to C2/botnet, cryptomining, malware, phishing, spyware, DNS tunneling, DGA, brand embedding, compromised domains and PUP. Review categorization and false positives. AUP is empty by default; choose categories according to customer policy. Safe Search/YouTube restrictions are optional. No threat-bypassing global allowlist exists: AUP exceptions exclude only that rule.

### SOP alignment (CF1 Gateway Best Practices)

Names follow <Source>-<DNS|NET|HTTP>-<Selector>-<Purpose>, using Allow/Block wording. DNS order: security categories (dns_security_categories overrides security_categories for DNS only), curated domain blocklist, All-DNS-ResolvedIpBlocklist-Block (block_ips), then All-DNS-DomainAllowlist-Allow (dns_exceptions; Allow, so later DNS rules are skipped for trusted domains but threat and curated blocks still apply). The DNS encrypted-DNS and ECH (type 64/65) rules were removed; known DoH hosts are still blocked in HTTP and port 53/853 in NET. blocked_app_ids is enforced in HTTP only (All-HTTP-Applications-Block). Optional SOP blocks, each created only when configured: phishing keywords (phishing_domain_regex), high-risk countries (blocked_countries) and risky TLDs (blocked_tld_regexes). The network blocklist also matches SNI against block_domains. Unlike the SOP, the trusted-domain Allow is not the first rule, and in HTTP trusted domains are only exclusions inside the content-category rule. http_aup_categories overrides aup_categories for HTTP. Review regex breadth (for example .*sso.* also matches "association") and Miscellaneous > Login Screens before blocking.

### Dashboard-derived controls (optional, off by default)

| Setting | Policy | Notes |
|---|---|---|
| do_not_inspect_apps | All-HTTP-TLSExceptions-DoNotInspect | Adds Cloudflare's Do Not Inspect app group, excluding Unapproved apps and block_domains |
| block_unapproved_apps / blocked_app_ids | All-HTTP-UnapprovedApplication-Block | App Library status is HTTP-only |
| block_unsanctioned_ai | All-HTTP-UnsanctionedAI-Block | AI app type 25 and category 184 unless Approved |
| block_unsanctioned_mcp, mcp_exceptions | All-HTTP-UnsanctionedMCP-Block | Uses the experimental.is_mcp selector |
| app_redirects | All-HTTP-<Label>-Redirect | Precedence 22490 + slot*10 |
| sandbox_domains, sandbox_file_types | All-HTTP-SandboxDomains-Quarantine | Needs enable_sandbox (Gateway file sandboxing). The API reorders file types; copy the order it returns to avoid drift |
| isolate_in_review_apps | All-HTTP-InReviewApplication-Isolate | Needs Browser Isolation |
| isolation_categories, isolation_domains | All-HTTP-Domain-Isolate | Needs Browser Isolation |
| dlp_policies | All-DLP-<Label>-Block + <Label>_<Confidence> profile | Predefined entry IDs are account-specific; look them up per account. Precedence 32000 + slot*100 |
| posture_checks.require_warp / require_gateway | WARP / Gateway posture checks | |
| posture_rule_groups | Access rule groups "Baseline", "Baseline + Encryption", "Baseline + Encryption + Gateway" | Baseline = OS version + firewall (+ antivirus on Windows). Groups contain device posture rules only (no Everyone or identity). Per-platform groups ("Baseline - Windows" etc.) include the OS version check and require the remaining checks for that OS; each tier group ORs the platform groups so Windows and macOS devices can both pass. Reference a tier with `{ group = { id = ... } }` in an Access policy (see output posture_rule_group_ids) |
| block_doh_hosts, block_external_dns, network_default_deny | DoH, external DNS and catch-all deny | Default true; set false to remove |
| enable_sandbox, sandbox_fallback_action, dlp_inspection_mode, av_notifications | Gateway settings | |
| block_page | Gateway block page (customized_block_page) | The API requires name, header_text, footer_text, logo_path (https URL) and background_color. HTTP blocks inherit it (block_page = null per rule); DNS blocks set block_page_enabled. NET blocks only show client notifications |
| access_login_design | Access login page | Header/footer text, colors, optional logo. logo_path is shown on the dark login page and App Launcher header; logo_path_light (dark-text variant) is used on the white App Launcher landing page |
| app_launcher | Access App Launcher at <team>.cloudflareaccess.com | Reuses access_login_design (logo, header color, landing title/message/button); override header_bg_color, button_color and button_text_color, and set light_header = true to use logo_path_light on a light header. Allowed users = enrollment policy. One per account |
| extra_dex_tests | Additional DEX HTTP GET / traceroute tests | Added to the three baseline tests |

App Library review status (Approved / Unapproved / In Review) has no Terraform resource in provider 5.29.0. Set it in the dashboard or with PUT /accounts/{account_id}/gateway/apps/review_status, and record the intended state in change control.

Every policy has a description in policy_descriptions (main.tf); keep it accurate when changing a rule. Posture check descriptions are limited to 100 characters, WARP/Gateway posture checks do not store one, and posture names must avoid ">" (the API stores it HTML-escaped).

### Network precedence

| Band | Function |
|---|---|
| 9900 | WARP connectivity-check, time and NEL endpoints (allow_warp_endpoints) |
| 10000–10100 | Threat categories and curated IP blocks |
| 11000 | Port 53 to approved internal resolver IPs |
| 11500 | Block other port 53/853 traffic |
| 12010–16990 | Scoped services, unique slots 1–499 |
| 18000 | Access private apps/targets handoff to Access authorization |
| 19000 | Private IPv4/IPv6 deny |
| 20000 | Clientless RBI on-ramp and RBI network dependencies (allow_rbi_traffic) |
| 21000 | Common system services, e.g. NTP (system_service_ports) |
| 22000 | Any detected HTTP/HTTP2/TLS, plus web_tcp_ports |
| 29000 | Final catch-all (TCP/UDP; ICMP is not matched). network_default_action = "allow" runs it in monitor mode (logged, named ...-Allow); switch to "block" after tuning |

A service requires destination IP/CIDR list, protocol, ports and explicit identity expression. Optional device_posture is ANDed with other conditions. No temporary universal private-service allow is included. Ports outside 80/443 require scoped service entries. UDP/443 is intentionally denied; test client TCP fallback.

Add all corporate publicly numbered private destinations to additional_private_cidrs. Otherwise they can match the public web allowance. Tunnels/routes and resolver policies are not provisioned. Lists do not create connectivity; private_dns_ips allows packets to resolvers, not automatic DNS forwarding.

Access handoff does not bypass Access authorization. A matching Gateway block still denies traffic.

### HTTP and DNS phases

DNS threat/curated/resolved-IP blocks, trusted-domain allow, AUP, applications, geo, phishing and search restrictions are provided. Configure managed browser controls for encrypted DNS/ECH as appropriate. Maintain the known DoH endpoint list (encrypted_dns_hosts, used by the HTTP DoH rule).

HTTP includes exact-host TLS bypass, threat/curated blocks, known DoH hosts, CONNECT blocking, AUP, isolation, tenant headers and upload DLP. HTTP request and body phases differ; DLP runs as a body control. Do Not Inspect is evaluated first irrespective of numeric order and bypasses later HTTP controls. Never exempt tenant-login or DLP-critical destinations from inspection.

AV fail_closed defaults false to avoid blindly blocking unsupported/encrypted files. Enabling it is an explicit security/compatibility decision requiring testing. DLP exceptions are inside the DLP expression, not an Allow policy bypass. Payload logging is disabled.

Stable service keys/slots avoid resource churn. Baseline precedence values leave gaps. Review the sorted before/after sequence. API reordering may collide even when the final configuration is unique: move one rule at a time using unused precedence and test in staging. Do not hide changes with ignore_changes.

Enrollment session duration does not enforce periodic Gateway reauthentication. Design service-specific session checks, remediation allowances, real IdP/MDM and posture signals before production.

### Naming and blocked-user experience

Gateway display names use (Users)-(DNS/NET/HTTP)-(PascalCaseDescription)-(Action).
Examples: All-DNS-SecurityCategories-Block, All-NET-PrivateNetwork-Block,
All-HTTP-TlsExceptions-DoNotInspect, Engineering-NET-PrivateHttps-Allow.
Display actions use Block, Allow, DoNotInspect, Isolate, SafeSearch and
RestrictedMode; underlying API actions are unchanged.
Baseline policies have no identity restriction, hence All; destination,
category and other conditions still define which requests match. SecurityCategories
refers to the configured category IDs, not an automatic selection of every category.
Service rules default to SelectedUsers. Set services.<key>.users to an accurate
short audience label. Snake_case service keys and users inputs remain unchanged
for compatibility and are converted to PascalCase for display. Labels describe
scope only; the identity expression enforces it.
Existing Terraform resource addresses and policy precedence remain unchanged.
Enrollment is an Access policy, not a DNS/L4/HTTP Gateway policy, and keeps its name.

Every block rule, including DLP, enables Cloudflare One Client notifications:
This site is blocked due to policy: <actual-policy-name>
The name and message use the same local value to prevent drift. No runtime
placeholder substitution is assumed. Tests enforce the 100-character message limit.
Only block actions have notifications; allow/isolate/off rules do not.
DNS blocks explicitly enable the account block page. HTTP blocks omit per-rule
redirects (block_page=null), inheriting the account setting. The global page
choice is unchanged. L4 blocks do not serve browser block pages; they notify
supported clients instead. OS notification permissions, supported client versions
and account entitlements still apply. Verify behavior in the live pilot.

## Limitations and deployment gates

1. **Not live-tested.** Provider schema/mock validation cannot validate API Wirefilter acceptance, entitlements, empty lists, expression normalization, CA activation or endpoint behavior. Apply to a disposable account and require a second no-change plan.
2. **ICMP/DEX manual gate.** The pinned device-settings schema exposes TCP/UDP toggles, not an ICMP proxy toggle. Confirm/enable ICMP proxy in the dashboard and validate both traceroutes. Confirm DEX test targeting/default device assignment and supported client versions. No broad TCP/UDP allowance is added to the DNS probe IPs: a traceroute destination is not permission to use that DNS resolver.
3. **TLS is not HTTPS.** Gateway can allow non-HTTP protocols encapsulated inside permitted TLS without further HTTP filtering. Port-bounded TLS allowance is not an absolute web-only guarantee. Narrow destinations or add endpoint controls where required; inspect-all-ports does not eliminate this limitation.
4. **Only routed traffic is inspected.** Loopback, link-local, multicast and broadcast exclusions are local exceptions. Removing broad RFC1918/CGNAT/ULA exclusions affects printers/home networks. Verify LAN, OS routing, captive portals, WARP control-plane and IPv6. Avoid broad exclusions to repair one application.
5. **Identity.** Cloudflare login means Cloudflare account authentication, not employee corporate SSO. Account membership restriction and explicit enrollment email allowlist apply. OTP uses the same allowlist and is disabled in the production configuration. Manually integrate enterprise IdPs and explicitly add their IDs. The template does not claim enterprise MFA/posture enforcement.
6. **Whole-object settings.** This is a bootstrap, not an overlay. Organization/Gateway/device updates can reset fields managed outside Terraform. Do not run multiple owners against one account. Signup-created resources need deliberate adoption rather than duplicate creation.
7. **DLP.** Default detector is synthetic, not sensitive-data compliance protection. Add real enabled profile IDs and measurable validation criteria before production. No payload-capture infrastructure is provisioned.
8. **Tenant controls are a scaffold.** Login-host lists/headers are examples, not exhaustive application/native-client/consumer-account coverage. Microsoft example is v1, not v2 or Universal Tenant Restrictions. Keep disabled until reviewed and tested. Broad TLS exceptions defeat enforcement.
9. **Logs.** Gateway activity logging with PII redaction is enabled. Logpush, retention, SIEM integration, alerts and data residency are not provisioned. Review privacy and licensing.
10. **Availability is not authorization.** DEX is not a browser login, authenticated SaaS transaction, DNS policy assertion or DLP test. Creation of three test objects is not evidence probes are executing.
11. **Endpoint deployment is separate.** MDM packaging, all OS/browser trust stores, recovery procedures and updater management remain operator responsibilities.

## Acceptance checklist

Record evidence and versions per deployment. Use harmless test domains and synthetic data.

- [ ] Empty-account inventory and required subscriptions confirmed; no duplicate organization/OTP resources.
- [ ] Plan reviewed, successful apply, second plan exits 0. Repeat after a list change.
- [ ] Allowed account member enrolls; unauthorized email fails; OTP enabled/disabled behavior verified. Manually added enterprise IdP tested.
- [ ] CA active and trusted by each supported OS/browser/app; no silent global TLS bypass.
- [ ] Standard public web works; UDP/443 fallback tested; non-standard web/non-web requires explicit exceptions.
- [ ] Unauthorized private IPv4/IPv6 access denied, including port 443. Scoped identity/service succeeds; configured posture failure denies. Include publicly numbered private destinations.
- [ ] Public TCP/UDP 53/853 denied, approved internal resolvers reachable. Known DoH endpoints blocked. Browser ECH/encrypted DNS controls checked.
- [ ] Harmless category test blocked in DNS/HTTP; AUP exception does not bypass threats. Curated domain/IP updates take effect.
- [ ] CONNECT blocked; TLS bypass affects only the approved exact host. Test direct-IP browsing and decide additional controls where category/inspection coverage is insufficient.
- [ ] AV harmless EICAR test through approved procedure; encrypted/unscannable-file behavior matches decision.
- [ ] Synthetic DLP marker upload to controlled endpoint blocked, ordinary text allowed. Real approved DLP detectors tested before production. Never use real personal data in demos.
- [ ] example.com isolates; clipboard/upload/download/print restrictions tested.
- [ ] Tenant placeholders disabled. After approved replacement, sanctioned tenant succeeds and unsanctioned tenant fails across required browser/native/RBI paths.
- [ ] ICMP proxy enabled; both traceroutes and Google GET produce DEX results. Device targeting and client versions confirmed.
- [ ] IdP/MDM/helpdesk remains reachable during failures; production lock, updater and recovery tested.
- [ ] Logs/privacy/retention reviewed; missing SIEM/Logpush work assigned.

Rollback: retain out-of-band account administration and a non-pilot workstation. Revert reviewed changes and re-plan. Do not use terraform destroy as production rollback. For disposable-demo teardown only, coordinate endpoint unenrollment and CA cleanup before resource destruction.

## Public references

This package contains independently authored configuration and generic operational practices, not private deployment source or data.

- https://developers.cloudflare.com/cloudflare-one/traffic-controls/order-of-enforcement/
- https://developers.cloudflare.com/cloudflare-one/traffic-controls/network-policies/
- https://developers.cloudflare.com/cloudflare-one/traffic-controls/network-policies/protocol-detection/
- https://registry.terraform.io/providers/cloudflare/cloudflare/5.29.0/docs
- https://github.com/cloudflare/terraform-provider-cloudflare/tree/v5.29.0/docs/resources
- https://developer.hashicorp.com/terraform/language/tests/mocking

Operational practices: separate lists from rules; explicit private-resource allow/deny ordering; separate deployment state; reusable enrollment policies; scoped inspection exceptions; explicit settings ownership; staging and second-plan drift verification. Do not copy another organization's destinations, exceptions or identities.
