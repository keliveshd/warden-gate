$ErrorActionPreference = "Stop"
$root = "D:\01Projects\Workspace\2026-11-30\warden-gate\rust"
$work = Join-Path $env:TEMP "wg-smoke"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $work | Out-Null

$now = [int][double]::Parse((Get-Date -UFormat %s))
$row = @{ id = "smoke1"; term = "1.1.1.3"; reason = "smoke"; item_id = "itm1"; item_name = "Example"; status = "pending"; created_at = $now; expires_at = $now + 3600; decided_at = 0; used_at = 0; agent = "claude-code" } | ConvertTo-Json -Compress
Set-Content -Path (Join-Path $work "requests.jsonl") -Value $row -Encoding utf8

$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
$vapid = & cargo run --quiet -- --gen-vapid 2>$null
$priv = ($vapid | Select-String 'VAPID_PRIVATE_KEY=(.+)').Matches[0].Groups[1].Value

$env:BW_HOST = "http://127.0.0.1:59999"
$env:BW_EMAIL = "smoke@example.com"
$env:BW_PASSWORD = "smoke-pass"
$env:ORG_ID = "org-1"
$env:COLLECTION_ID = "col-1"
$env:GATE_DB = Join-Path $work "requests.jsonl"
$env:PUSH_SUBS_FILE = Join-Path $work "push_subs.jsonl"
$env:GATE_TOKEN = "smoke-secret"
$env:VAPID_PRIVATE_KEY = $priv
$env:VAPID_SUBJECT = "mailto:smoke@example.com"
$env:PORT = "3320"
$env:GATE_INTERNAL_PORT = "3321"
$env:UI_USER = "owner"
$env:UI_PASS = "smokepass"
$env:APPROVE_SECRET = "smokesecret"
$env:PUBLIC_BASE = "http://127.0.0.1:3320"
$env:RUST_LOG = "info"

$exe = Join-Path $root "target\debug\warden-gate.exe"
Start-Process -FilePath $exe -WorkingDirectory $root -RedirectStandardError (Join-Path $work "err.log") -RedirectStandardOutput (Join-Path $work "out.log") -WindowStyle Hidden
Start-Sleep -Seconds 3

function Hit($method, $url, $headers, $body) {
    try {
        $p = @{ Uri = $url; Method = $method; UseBasicParsing = $true; TimeoutSec = 10 }
        if ($headers) { $p.Headers = $headers }
        if ($body) { $p.Body = $body; $p.ContentType = "application/json" }
        $r = Invoke-WebRequest @p
        "  $method $url -> $($r.StatusCode) $($r.Content.Substring(0, [Math]::Min(160, $r.Content.Length)))"
    } catch {
        $resp = $_.Exception.Response
        if ($resp) { "  $method $url -> $([int]$resp.StatusCode)" } else { "  $method $url -> ERR $($_.Exception.Message)" }
    }
}

"== healthz (public) =="
Hit GET "http://127.0.0.1:3320/healthz" $null $null
"== healthz (internal) =="
Hit GET "http://127.0.0.1:3321/healthz" $null $null
"== token =="
Hit GET "http://127.0.0.1:3321/token" $null $null
"== mcp without token =="
Hit POST "http://127.0.0.1:3320/mcp" $null '{"jsonrpc":"2.0","id":1,"method":"initialize"}'
"== mcp with token =="
Hit POST "http://127.0.0.1:3320/mcp" @{ Authorization = "Bearer smoke-secret" } '{"jsonrpc":"2.0","id":1,"method":"initialize"}'
"== push vapid =="
Hit GET "http://127.0.0.1:3321/push/vapid" $null $null
"== approve ask =="
Hit GET "http://127.0.0.1:3320/approve?id=smoke1&mode=ask" $null $null
"== sw.js =="
Hit GET "http://127.0.0.1:3320/sw.js" $null $null
"== ui without basic =="
Hit GET "http://127.0.0.1:3321/ui" $null $null
"== ui with basic =="
$basic = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("owner:smokepass"))
Hit GET "http://127.0.0.1:3321/ui" @{ Authorization = $basic } $null
"== push test =="
Hit POST "http://127.0.0.1:3321/push/test" @{ Authorization = $basic } '{}'

"== stderr =="
Get-Content (Join-Path $work "err.log") | Select-Object -First 12
Get-Process warden-gate -ErrorAction SilentlyContinue | Stop-Process -Force
