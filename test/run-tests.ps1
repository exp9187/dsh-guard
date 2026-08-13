# dsh-guard end-to-end test suite.
# Boots the real dsh web profile with the guarded webserver in an isolated
# $DSH_HOME and exercises: gating, login flow, tokens, allowlist/XFF, WebSocket
# upgrades, brute-force lockout, and the fail-loud safety lock.
$ErrorActionPreference = "Stop"

$root   = "E:\Code\dsh-guard"
$dshHome = "$root\test\home"
$profile = "$dshHome\profiles\guardtest"
$node   = "C:\Tools\nodejs\node.exe"
$bin    = "C:\Users\us\AppData\Local\npm-cache\_npx\1e7f6d9597241db0\node_modules\@deepseek-ai\dsh\lib\bin.js"
$npmModules = "C:\Users\us\AppData\Local\npm-cache\_npx\1e7f6d9597241db0\node_modules"
$cookieJar = "$root\test\cookies.txt"
$progress = "$root\test\progress.log"
$REMOTE = "198.51.100.7"   # simulated public client IP via X-Forwarded-For

Set-Content -Path $progress -Value "test run started $(Get-Date -Format o)"

$script:failures = 0
function Check([string]$name, $ok, [string]$detail = "") {
    $pass = [bool]$ok
    if ($pass) { Write-Host "[PASS] $name" -ForegroundColor Green }
    else { Write-Host "[FAIL] $name $detail" -ForegroundColor Red; $script:failures++ }
}

function Step([string]$text) {
    Add-Content -Path $progress -Value "[$(Get-Date -Format 'HH:mm:ss')] $text"
    Write-Host "--- $text" -ForegroundColor DarkGray
}

function CurlCode([string[]]$curlArgs) {
    # returns the HTTP status code; every call is time-bounded
    return (& curl.exe --max-time 20 -s -o NUL -w "%{http_code}" @curlArgs)
}

function Wait-Listening([int]$port, [int]$timeoutSec) {
    for ($i = 0; $i -lt ($timeoutSec * 2); $i++) {
        Start-Sleep -Milliseconds 500
        try {
            $r = & curl.exe --max-time 3 -s -o NUL -w "%{http_code}" "http://127.0.0.1:$port/auth/status" 2>$null
            if ($r -match "^(200|401)$") { return $true }
        } catch {}
    }
    return $false
}

function Kill-Tree([int]$pidToKill) {
    taskkill /PID $pidToKill /T /F 2>$null | Out-Null
}

# ── setup ────────────────────────────────────────────────────────────────────
Step "setup"
Copy-Item "$root\standalone\guard.js" "$profile\guard.js" -Force
Remove-Item $cookieJar -ErrorAction SilentlyContinue

$env:DSH_HOME = $dshHome
$env:DSH_GUARD_PASSWORD = "testpass123"
$env:DSH_GUARD_TOKENS = "secret-token-1"
$env:DSH_GUARD_ALLOWLIST = "203.0.113.0/24"
Remove-Item Env:DSH_GUARD_HOST, Env:DSH_GUARD_PORT, Env:DSH_GUARD_PASSWORD_HASH, Env:DSH_GUARD_SESSION_SECRET -ErrorAction SilentlyContinue

# ── server 1: full guard, loopback bind ──────────────────────────────────────
Step "server 1 boot"
$proc = Start-Process -FilePath $node -ArgumentList @($bin, "--profile", "guardtest", "--port", "3097") -PassThru -WindowStyle Hidden -RedirectStandardOutput "$root\test\boot1.out.log" -RedirectStandardError "$root\test\boot1.err.log"
$up = Wait-Listening 3097 90
Check "guarded server boots and answers /auth/status" $up
if (-not $up) { Step "server 1 failed to boot"; Add-Content $progress (Get-Content "$root\test\boot1.err.log" -Raw -ErrorAction SilentlyContinue); exit 1 }

# 0. loopback exemption (no auth needed from 127.0.0.1 itself)
Step "test 0: loopback exemption"
$code = CurlCode @("http://127.0.0.1:3097/")
Check "loopback client is exempt (allowLoopback)" ($code -eq "200")

# 1. unauthenticated remote client is redirected to the login page
Step "test 1: redirect to login"
$h = & curl.exe --max-time 20 -s -o NUL -w "%{http_code} %{redirect_url}" -H "X-Forwarded-For: $REMOTE" "http://127.0.0.1:3097/"
Check "remote unauthenticated GET / -> 302 to /auth/login" ($h -match "^302 .*auth/login")

# 2. login page is served
Step "test 2: login page"
$page = (& curl.exe --max-time 20 -s "http://127.0.0.1:3097/auth/login") -join "`n"
Check "GET /auth/login serves the login page" ($page -match "DSH Guard")

# 3. wrong password -> 401
Step "test 3: wrong password"
$code = CurlCode @("-X", "POST", "--data", "password=wrongpass", "-H", "X-Forwarded-For: $REMOTE", "http://127.0.0.1:3097/auth/login")
Check "login with wrong password -> 401" ($code -eq "401")

# 4. correct password -> 303 + session cookie
Step "test 4: correct password"
$resp = (& curl.exe --max-time 20 -s -i -c $cookieJar -X POST --data "password=testpass123" -H "X-Forwarded-For: $REMOTE" "http://127.0.0.1:3097/auth/login") -join "`n"
Check "login with correct password -> 303 + session cookie" (($resp -match "303 See Other") -and ($resp -match "dsh_guard_session="))

# 5. session cookie authorizes the SPA
Step "test 5: session cookie"
$code = CurlCode @("-b", $cookieJar, "-H", "X-Forwarded-For: $REMOTE", "http://127.0.0.1:3097/")
Check "GET / with session cookie -> 200 SPA" ($code -eq "200")

# 6. API without auth -> 401 JSON
Step "test 6: api 401"
$body = (& curl.exe --max-time 20 -s -w "`n%{http_code}" -H "X-Forwarded-For: $REMOTE" "http://127.0.0.1:3097/api/nonexistent") -join "`n"
Check "GET /api/* unauthenticated -> 401 JSON" (($body -match "unauthorized") -and ($body -match "401$"))

# 7. API with token passes the guard (backend answers instead)
Step "test 7: api token"
$code = CurlCode @("-H", "X-Forwarded-For: $REMOTE", "http://127.0.0.1:3097/api/nonexistent?token=secret-token-1")
Check "GET /api/* with valid token passes the guard" ($code -ne "401")

# 8. token authorizes the SPA
Step "test 8: spa token"
$code = CurlCode @("-H", "X-Forwarded-For: $REMOTE", "http://127.0.0.1:3097/?token=secret-token-1")
Check "GET / with valid token -> 200" ($code -eq "200")

# 9. allowlist CIDR via X-Forwarded-For bypasses auth
Step "test 9: allowlist XFF"
$code = CurlCode @("-H", "X-Forwarded-For: 203.0.113.9", "http://127.0.0.1:3097/")
Check "allowlist CIDR via X-Forwarded-For -> 200" ($code -eq "200")

# 10. wrong token stays gated
Step "test 10: invalid token"
$code = CurlCode @("-H", "X-Forwarded-For: $REMOTE", "http://127.0.0.1:3097/?token=wrong-token")
Check "invalid token stays gated -> 302" ($code -eq "302")

# 11. WebSocket upgrade without auth -> 401
Step "test 11: ws 401"
Push-Location $npmModules
try {
    $ws1 = & $node -e "const WebSocket=require('ws');const ws=new WebSocket('ws://127.0.0.1:3097/api/events.host',{headers:{'X-Forwarded-For':'$REMOTE'}});ws.on('open',()=>{console.log('OPEN');ws.close();process.exit(0)});ws.on('unexpected-response',(r,res)=>{console.log('RESP '+res.statusCode);process.exit(0)});ws.on('error',(e)=>{console.log('ERR '+e.message);process.exit(0)});setTimeout(()=>{console.log('TIMEOUT');process.exit(1)},8000)"
} finally { Pop-Location }
Check "WS upgrade without auth -> 401" ($ws1 -match "RESP 401") $ws1

# 12. WebSocket upgrade with token -> open
Step "test 12: ws token"
Push-Location $npmModules
try {
    $ws2 = & $node -e "const WebSocket=require('ws');const ws=new WebSocket('ws://127.0.0.1:3097/api/events.host?token=secret-token-1',{headers:{'X-Forwarded-For':'$REMOTE'}});ws.on('open',()=>{console.log('OPEN');ws.close();process.exit(0)});ws.on('unexpected-response',(r,res)=>{console.log('RESP '+res.statusCode);process.exit(0)});ws.on('error',(e)=>{console.log('ERR '+e.message);process.exit(0)});setTimeout(()=>{console.log('TIMEOUT');process.exit(1)},8000)"
} finally { Pop-Location }
Check "WS upgrade with valid token -> open" ($ws2 -match "OPEN") $ws2

# 13. brute-force lockout: repeated wrong passwords end in 429
Step "test 13: lockout"
$locked = $false
for ($i = 0; $i -lt 12; $i++) {
    $code = CurlCode @("-X", "POST", "--data", "password=wrongpass", "-H", "X-Forwarded-For: $REMOTE", "http://127.0.0.1:3097/auth/login")
    if ($code -eq "429") { $locked = $true; break }
}
Check "repeated login failures trigger lockout -> 429" $locked

# 14. even the correct password is rejected while locked
Step "test 14: locked rejects correct"
$code = CurlCode @("-X", "POST", "--data", "password=testpass123", "-H", "X-Forwarded-For: $REMOTE", "http://127.0.0.1:3097/auth/login")
Check "correct password rejected during lockout -> 429" ($code -eq "429")

# 15. logout clears the session
Step "test 15: logout"
$h = (& curl.exe --max-time 20 -s -i -b $cookieJar -c $cookieJar "http://127.0.0.1:3097/auth/logout") -join "`n"
Check "logout redirects to login and expires the cookie" (($h -match "302") -and ($h -match "Max-Age=0"))

Step "server 1 teardown"
Kill-Tree $proc.Id
Start-Sleep -Seconds 1

# ── server 2: safety lock — exposed bind with NO credentials must fail ──────
Step "server 2: safety lock"
Remove-Item Env:DSH_GUARD_PASSWORD, Env:DSH_GUARD_TOKENS, Env:DSH_GUARD_ALLOWLIST -ErrorAction SilentlyContinue
$env:DSH_GUARD_HOST = "0.0.0.0"
$proc2 = Start-Process -FilePath $node -ArgumentList @($bin, "--profile", "guardtest", "--port", "3098") -PassThru -WindowStyle Hidden -RedirectStandardOutput "$root\test\boot2.out.log" -RedirectStandardError "$root\test\boot2.err.log"
$proc2.WaitForExit(60000) | Out-Null
if (-not $proc2.HasExited) { Kill-Tree $proc2.Id; Start-Sleep -Seconds 1 }
$err = Get-Content "$root\test\boot2.err.log" -Raw -ErrorAction SilentlyContinue
Check "safety lock: 0.0.0.0 bind without credentials fails loudly" (($proc2.ExitCode -ne 0) -and ($err -match "safety lock"))
Check "lock message explains the fix" ($err -match "DSH_GUARD_PASSWORD|DSH_GUARD_TOKENS|DSH_GUARD_ALLOWLIST")

# ── server 3: exposed bind WITH credentials boots fine ───────────────────────
Step "server 3: exposed + creds"
$env:DSH_GUARD_TOKENS = "secret-token-1"
$proc3 = Start-Process -FilePath $node -ArgumentList @($bin, "--profile", "guardtest", "--port", "3099") -PassThru -WindowStyle Hidden -RedirectStandardOutput "$root\test\boot3.out.log" -RedirectStandardError "$root\test\boot3.err.log"
$up3 = Wait-Listening 3099 90
Check "exposed bind WITH credentials boots" $up3
if ($up3) {
    $code = CurlCode @("-H", "X-Forwarded-For: $REMOTE", "http://127.0.0.1:3099/")
    Check "exposed server still gates remote clients -> 302" ($code -eq "302")
    $code = CurlCode @("-H", "X-Forwarded-For: $REMOTE", "http://127.0.0.1:3099/?token=secret-token-1")
    Check "exposed server honors tokens -> 200" ($code -eq "200")
    Kill-Tree $proc3.Id
}

# ── composition check ────────────────────────────────────────────────────────
Step "dump-config check"
$dump = (& $node $bin "--profile" "guardtest" "--dump-config" 2>&1) -join "`n"
Check "--dump-config composes the guard-webserver row" ($dump -match "guard-webserver")
Check "--dump-config disables the stock webserver row" ($dump -match "webserver")

# ── summary ──────────────────────────────────────────────────────────────────
Write-Host ""
if ($script:failures -eq 0) { Write-Host "ALL TESTS PASSED \o/" -ForegroundColor Green }
else { Write-Host "$script:failures test(s) FAILED" -ForegroundColor Red; exit 1 }
