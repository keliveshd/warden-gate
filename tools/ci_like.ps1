$ErrorActionPreference = "Stop"
$root = "D:\01Projects\Workspace\2026-11-30\warden-gate\rust"
$work = Join-Path $env:TEMP "wg-ci"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $work | Out-Null

$env:BW_HOST = "http://127.0.0.1:1"
$env:BW_EMAIL = "ci@example.com"
$env:BW_PASSWORD = "ci"
$env:BW_CLIENTID = "user.00000000-0000-0000-0000-000000000000"
$env:BW_CLIENTSECRET = "ci"
$env:ORG_ID = "00000000-0000-0000-0000-000000000001"
$env:COLLECTION_ID = "00000000-0000-0000-0000-000000000002"
$env:UI_PASS = "ci-pass"
$env:APPROVE_SECRET = "ci-approve-secret"
$env:GATE_DB = Join-Path $work "requests.jsonl"
$env:PUSH_SUBS_FILE = Join-Path $work "push_subs.jsonl"
Remove-Item Env:VAPID_PRIVATE_KEY -ErrorAction SilentlyContinue
Remove-Item Env:GATE_TOKEN -ErrorAction SilentlyContinue
$env:PORT = "3200"
$env:GATE_INTERNAL_PORT = "3201"

$exe = Join-Path $root "target\debug\warden-gate.exe"
$p = Start-Process -FilePath $exe -WorkingDirectory $root -PassThru -RedirectStandardError (Join-Path $work "err.log") -RedirectStandardOutput (Join-Path $work "out.log") -WindowStyle Hidden
Start-Sleep -Seconds 4
"alive=$(-not $p.HasExited)"
try {
    $r = Invoke-WebRequest -Uri "http://127.0.0.1:3200/healthz" -UseBasicParsing -TimeoutSec 5
    "healthz $($r.StatusCode) $($r.Content.Substring(0,[Math]::Min(200,$r.Content.Length)))"
} catch { "healthz ERR: $($_.Exception.Message)" }
"--- err ---"
Get-Content (Join-Path $work "err.log") -ErrorAction SilentlyContinue | Select-Object -First 10
if (-not $p.HasExited) { $p.Kill() }
