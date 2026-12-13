$ErrorActionPreference = 'Stop'
$env:NODE_EXTRA_CA_CERTS = 'certs/ca.crt'

Write-Host '=== 1. Header check ==='
curl.exe -k -sS -I https://localhost:8443 | Select-String 'HTTP/|Strict-Transport-Security|Content-Security-Policy|X-Content-Type-Options|X-Frame-Options|Referrer-Policy|Cross-Origin-'

Write-Host '=== 2. App & API checks ==='
node tests/audit/phase2_app_checks.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '=== 3. Browser checks ==='
node tests/audit/phase2_browser_checks.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '=== 4. 5-role TOTP smoke check ==='
node tests/audit/smoke_roles.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host '=== 5. Infra, DB, mTLS, & rate-limit checks ==='
node tests/audit/phase2_infra_checks.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
