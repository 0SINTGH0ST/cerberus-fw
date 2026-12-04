<#
  Cerberus Firewall - Windows edition (PowerShell)
  Blocks threat-feed IPs and brute-force sources with Windows Firewall rules.

  Safe by default: every command only PREVIEWS until you add -Apply (or run: cerberus mode live).
  Never touches network adapters or your existing firewall rules: it only creates and removes rules in its
  own "Cerberus-*" groups. The hosts file is changed only after "dns on" (between marked lines, with a backup).

  Run once:  powershell -ExecutionPolicy Bypass -File .\cerberus.ps1 install -Apply   (as Administrator)
  Then just type:  cerberus
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Command = 'menu',
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest,
    [switch]$Apply,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$Version = '0.3-win'
$Dir = Join-Path $env:ProgramData 'Cerberus'
$StateFile = Join-Path $Dir 'state.json'
$ConfigFile = Join-Path $Dir 'config.json'
$GroupFeed = 'Cerberus-feed'
$GroupBans = 'Cerberus-bans'
$Escalation = @(3600, 86400, 604800, 0)   # 1h, 1d, 7d, then permanent (0 = never expires)

$DefaultFeeds = @(
    'https://www.spamhaus.org/drop/drop.txt',
    'https://feodotracker.abuse.ch/downloads/ipblocklist.txt',
    'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset',
    'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset',
    'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/blocklist_de.ipset',
    'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/ciarmy.ipset',
    'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/greensnow.ipset',
    'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/dshield.netset',
    'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/spamhaus_edrop.netset',
    'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt'
)

# ---------------------------------------------------------------- output helpers
function Say([string]$text, [string]$color = 'Green') { Write-Host $text -ForegroundColor $color }
function Fail([string]$text) { throw $text }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ---------------------------------------------------------------- config + state
function Read-JsonFile([string]$file) {
    # the file, or its .bak when the file is empty / half-written
    foreach ($f in $file, "$file.bak") {
        if (-not (Test-Path $f)) { continue }
        try { $t = [IO.File]::ReadAllText($f); if ($t -and $t.Trim()) { return ($t | ConvertFrom-Json) } } catch { }
    }
    $null
}

function Get-Config {
    $cfg = @{ live = $false; trustDays = 14; geoMax = 5000; scanPorts = 12; maxEntries = 10000; threshold = 5; window = 300; feeds = $DefaultFeeds; outbound = $true }
    $j = Read-JsonFile $ConfigFile
    if ($j) {
        foreach ($p in $j.PSObject.Properties) { $cfg[$p.Name] = $p.Value }
    }
    foreach ($u in $DefaultFeeds) { if (@($cfg.feeds) -notcontains $u) { $cfg.feeds = @($cfg.feeds) + $u } }   # new built-in feeds (C2) reach old configs
    $cfg
}

function Save-Config($cfg) {
    # crash-safe: write a temp file, keep the previous config as .bak, then swap
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $tmp = "$ConfigFile.$PID.tmp"                 # per process: the watch task and a command never share a temp file
    ConvertTo-Json -InputObject $cfg -Depth 5 | Set-Content -Path $tmp -Encoding UTF8
    for ($i = 1; $i -le 5; $i++) {
        try {
            if (Test-Path $ConfigFile) { Copy-Item -Path $ConfigFile -Destination "$ConfigFile.bak" -Force }
            Move-Item -Path $tmp -Destination $ConfigFile -Force
            break
        } catch { if ($i -eq 5) { Remove-Item $tmp -ErrorAction SilentlyContinue; throw }; Start-Sleep -Milliseconds 300 }
    }
}

function Get-State {
    $s = @{ bans = @(); history = @(); whitelist = @(); feedCount = 0; feedRanges = 0; prevIps = 0; prevRanges = 0; blockedIn = 0; blockedOut = 0; logOffset = 0; trusted = @(); countries = @() }
    if (Test-Path $StateFile) {
        $j = Get-Content $StateFile -Raw | ConvertFrom-Json
        foreach ($p in $j.PSObject.Properties) { $s[$p.Name] = $p.Value }
    }
    $s.bans = @($s.bans)
    $s.whitelist = @($s.whitelist)
    $s.history = @($s.history)
    $s.trusted = @($s.trusted)
    $s.countries = @($s.countries)
    $s
}

function Save-State($s) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    ConvertTo-Json -InputObject $s -Depth 6 | Set-Content -Path $StateFile -Encoding UTF8
}

$Cfg = Get-Config
$Live = ($Apply -or $Cfg.live) -and -not $DryRun

function Require-Live {
    if (-not $Live) { return $false }
    if (-not (Test-Admin)) { Fail 'Run PowerShell as Administrator (right-click > Run as administrator).' }
    $true
}

# ---------------------------------------------------------------- IPv4 helpers
function ConvertTo-Long([string]$ip) {
    $b = [System.Net.IPAddress]::Parse($ip).GetAddressBytes()
    [Array]::Reverse($b)
    [long][BitConverter]::ToUInt32($b, 0)
}

function Get-Span([string]$cidr) {
    $p = $cidr.Split('/')
    $len = if ($p.Count -gt 1) { [int]$p[1] } else { 32 }
    $all = [long]4294967295
    $mask = ($all -shl (32 - $len)) -band $all
    $start = (ConvertTo-Long $p[0]) -band $mask
    $end = $start + ([long]1 -shl (32 - $len)) - 1
    , @($start, $end)
}

$PrivateSpans = @('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
                  '192.168.0.0/16', '224.0.0.0/3') | ForEach-Object { , (Get-Span $_) }

function Test-PrivateSpan($span) {
    foreach ($pr in $PrivateSpans) { if ($span[0] -ge $pr[0] -and $span[1] -le $pr[1]) { return $true } }
    $false
}

# Returns the normalized "a.b.c.d" or "a.b.c.d/n", or $null when invalid.
function Format-Target([string]$token, [switch]$AllowPrivate) {
    $token = $token.Trim()
    if ($token -notmatch '^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$') { return $null }
    $parts = $token.Split('/')
    foreach ($o in $parts[0].Split('.')) { if ([int]$o -gt 255) { return $null } }
    if ($parts.Count -gt 1) {
        $n = [int]$parts[1]
        if ($n -gt 32 -or $n -lt 8) { return $null }       # refuse /0../7: that would block half the internet
        if ($n -eq 32) { $token = $parts[0] }
    }
    if (-not $AllowPrivate -and (Test-PrivateSpan (Get-Span $token))) { return $null }
    $token
}

function Test-InWhitelist([string]$target, $whitelist) {
    $t = Get-Span $target
    foreach ($w in $whitelist) {
        $s = Get-Span $w
        if ($t[0] -le $s[1] -and $s[0] -le $t[1]) { return $true }     # any overlap: keep the whitelisted IP reachable
    }
    $false
}

# ---------------------------------------------------------------- Windows Firewall
function Get-OwnAddresses {
    # Never block ourselves: addresses of this machine and of current remote RDP/SSH peers.
    $own = @()
    try { $own += (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop).IPAddress } catch { }
    try {
        $own += (Get-NetTCPConnection -State Established -ErrorAction Stop |
                 Where-Object { $_.LocalPort -in 3389, 22, 5985 } | ForEach-Object { $_.RemoteAddress })
    } catch { }
    $own | Where-Object { $_ -match '^(\d{1,3}\.){3}\d{1,3}$' } | Sort-Object -Unique
}

function Set-FirewallGroup([string]$group, [string[]]$targets, [string]$label) {
    if (-not $Live) {
        Say "[preview] would replace group '$group' with $($targets.Count) entries ($label)" 'Yellow'
        return
    }
    $old = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue)
    $stamp = Get-Date -Format 'HHmmss'
    $i = 0
    for ($off = 0; $off -lt $targets.Count; $off += 1000) {
        $chunk = $targets[$off..([math]::Min($off + 999, $targets.Count - 1))]
        $i++
        New-NetFirewallRule -DisplayName "$group in $i ($stamp)" -Group $group -Direction Inbound `
            -Action Block -RemoteAddress $chunk -Profile Any -Enabled True | Out-Null
        if ($Cfg.outbound) {
            New-NetFirewallRule -DisplayName "$group out $i ($stamp)" -Group $group -Direction Outbound `
                -Action Block -RemoteAddress $chunk -Profile Any -Enabled True | Out-Null
        }
    }
    if ($old.Count) { $old | Remove-NetFirewallRule }       # swap only after the new rules exist
    Say "firewall: $($targets.Count) entries loaded into '$group' ($i rule(s) per direction)"
}

function Clear-FirewallGroups {
    foreach ($g in $GroupFeed, $GroupBans, $GroupGeo, $GroupStrict, $GroupPorts, $GroupOut) {
        if ($Live) { Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
        else { Say "[preview] would remove all rules in group '$g'" 'Yellow' }
    }
}

# ---------------------------------------------------------------- feeds
function Get-FeedTargets($cfg, $whitelist) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    $ordered = New-Object 'System.Collections.Generic.List[string]'   # feed order = priority when the cap cuts the list
    $script:FeedNames = New-Object 'System.Collections.Generic.List[string]'
    foreach ($url in $cfg.feeds) {
        $u = [uri]$url
        $name = ($u.Host -replace '^www\.', '') + ' ' + $u.Segments[-1]
        try {
            $text = (Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 60 -UserAgent 'cerberus-win').Content
        } catch { Say "feed failed: $url ($($_.Exception.Message))" 'Yellow'; continue }
        foreach ($m in [regex]::Matches($text, '\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b')) {
            $t = Format-Target $m.Value
            if ($t -and -not (Test-InWhitelist $t $whitelist) -and $set.Add($t)) { $ordered.Add($t); $script:FeedNames.Add($name) }
        }
    }
    , $ordered.ToArray()
}

function Update-Feeds {
    $s = Get-State
    $own = @(Get-OwnAddresses)
    try { Update-SafeList } catch { }
    $wl = @($s.whitelist) + $own + @(Get-SafeAddresses)
    Say 'downloading feeds...'
    $targets = Get-FeedTargets $Cfg $wl
    # Windows Firewall gets slow with huge lists, so the feed part is capped. Bans always load first.
    $room = [math]::Max($Cfg.maxEntries - $s.bans.Count, 0)
    if ($targets.Count -gt $room) {
        Say "feeds gave $($targets.Count) entries; loading the first $room (cap: maxEntries = $($Cfg.maxEntries))" 'Yellow'
        $targets = $targets[0..($room - 1)]
        $script:FeedNames = $script:FeedNames.GetRange(0, $room)
    }
    $ips = @($targets | Where-Object { $_ -notmatch '/' }).Count
    $s.prevIps = $s.feedCount; $s.prevRanges = $s.feedRanges
    $s.feedCount = $ips; $s.feedRanges = $targets.Count - $ips
    Set-FirewallGroup $GroupFeed $targets 'threat feeds'
    if ($Live) {
        Save-State $s
        $targets | Set-Content -Path (Join-Path $Dir 'feed.txt') -Encoding ASCII
        & { for ($i = 0; $i -lt $targets.Count; $i++) { "$($targets[$i]),$($script:FeedNames[$i])" } } | Set-Content -Path (Join-Path $Dir 'feed-src.csv') -Encoding ASCII
    }
    if (@($s.countries).Count) { Update-Geo }
    if ((Get-StrictPorts).Count + (Get-StrictUdpPorts).Count) { Update-Strict }
}

# ---------------------------------------------------------------- bans
function Sync-Bans {
    $s = Get-State
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $s.bans = @($s.bans | Where-Object { $_.expires -eq 0 -or $_.expires -gt $now })
    Set-FirewallGroup $GroupBans @($s.bans | ForEach-Object { $_.target }) 'bans'
    if ($Live) { Save-State $s }
}

function Add-Ban([string]$target, [string]$duration, [string]$reason = 'manual') {
    $t = Format-Target $target
    if (-not $t) { Fail "'$target' is not a valid public IPv4 address or CIDR (/8 to /32)." }
    $s = Get-State
    $safe = if ($reason -in 'manual', 'blacklist') { @() } else { @(Get-SafeAddresses) }   # automatic bans never hit DNS / CDN / payment / hub addresses
    if (Test-InWhitelist $t (@($s.whitelist) + @(Get-OwnAddresses) + $safe)) { Say "skip (whitelisted / never-ban / this machine): $t" 'Yellow'; return }
    $secs = if ($duration -eq 'perm' -or -not $duration) { 0 } else { [int]$duration }
    if ($reason -notin 'manual' -and -not ($Cfg.ContainsKey('permanentBans') -and $Cfg.permanentBans -eq $false)) { $secs = 0 }   # automatic bans are permanent
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $s.bans = @($s.bans | Where-Object { $_.target -ne $t })
    $s.bans += @{ target = $t; expires = $(if ($secs -eq 0) { 0 } else { $now + $secs }); reason = $reason; level = 0 }
    Say "BAN $t $(if ($secs -eq 0) { 'PERMANENT' } else { "$secs s" }) [$reason]"
    if ($Live) { Save-State $s }
    Sync-Bans
    if ($reason -notin 'manual', 'import', 'blacklist', 'hub') { [void](Send-Telegram "[Cerberus] BAN $t ($reason) on $env:COMPUTERNAME"); Send-HubReport $t $reason; Test-BanBurst }
}

function Remove-Ban([string]$target) {
    $s = Get-State
    if ($target -eq 'all') { $n = $s.bans.Count; $s.bans = @() }
    else {
        $t = Format-Target $target
        if (-not $t) { Fail "'$target' is not a valid IPv4 address or CIDR." }
        $n = @($s.bans | Where-Object { $_.target -eq $t }).Count
        $s.bans = @($s.bans | Where-Object { $_.target -ne $t })
    }
    if ($Live) { Save-State $s }
    Say "unbanned $n"
    Sync-Bans
}

function Read-Targets([string]$source) {
    $text = if ($source -match '^https?://') { (Invoke-WebRequest -Uri $source -UseBasicParsing -TimeoutSec 60).Content }
            elseif (Test-Path $source) { Get-Content $source -Raw }
            else { Fail "cannot read '$source' (give a file path or http(s) URL)" }
    $out = @()
    foreach ($line in ($text -split "`r?`n")) {
        $tok = ($line -split '#')[0].Trim().Split(',')[0].Trim()
        if ($tok) { $t = Format-Target $tok; if ($t) { $out += $t } }
    }
    , $out
}

# ---------------------------------------------------------------- jail: failed Windows logons (event 4625)
function Get-FailedLogonIps([datetime]$since) {
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -ErrorAction SilentlyContinue
    foreach ($e in $events) {
        $xml = [xml]$e.ToXml()
        $ip = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'IpAddress' }).'#text'
        if ($ip -and $ip -match '^(\d{1,3}\.){3}\d{1,3}$') { [pscustomobject]@{ Ip = $ip; Time = $e.TimeCreated } }
    }
}

# ---------------------------------------------------------------- tripwire: decoy ports
# Cerberus listens on ports no legitimate user touches. Anyone who connects is banned. The decoy accepts the
# connection and closes it at once; it never speaks to the caller. Real service ports can never be decoys.
$GroupTrip = 'Cerberus-tripwire'
$TripProtected = 22, 53, 80, 135, 139, 443, 445, 3389, 5985, 5986
$TripLog = Join-Path $Dir 'tripwire.log'

function ConvertTo-BanSeconds([string]$v) {
    if ($v -eq 'perm') { return 'perm' }
    if ($v -match '^(\d+)([smhd]?)$') {
        $n = [int]$Matches[1]
        switch ($Matches[2]) { 'm' { return $n * 60 } 'h' { return $n * 3600 } 'd' { return $n * 86400 } default { return $n } }
    }
    Fail 'ban length: use perm, seconds, or a number with s/m/h/d (for example 1d)'
}

function Get-Tripwire {
    $t = @{ ports = @(); bantime = 86400 }
    if ($Cfg.ContainsKey('tripwire') -and $Cfg.tripwire) {
        if ($Cfg.tripwire.ports) { $t.ports = @($Cfg.tripwire.ports | ForEach-Object { [int]$_ }) }
        if ($null -ne $Cfg.tripwire.bantime) { $t.bantime = $Cfg.tripwire.bantime }
    }
    $t
}

function Save-Tripwire($t) {
    $list = if ($t.ports.Count) { $t.ports -join ', ' } else { '(none)' }
    if (-not $Live) { Say "[preview] would set decoy ports: $list and open them in Windows Firewall" 'Yellow'; return }
    if (-not (Test-Admin)) { Fail 'Run PowerShell as Administrator.' }
    $Cfg['tripwire'] = @{ ports = @($t.ports); bantime = $t.bantime }
    Save-Config $Cfg
    Get-NetFirewallRule -Group $GroupTrip -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if ($t.ports.Count) {
        New-NetFirewallRule -DisplayName 'Cerberus tripwire (decoy ports)' -Group $GroupTrip -Direction Inbound `
            -Action Allow -Protocol TCP -LocalPort ([string[]]($t.ports | ForEach-Object { "$_" })) -Profile Any -Enabled True | Out-Null
    }
    if (Get-ScheduledTask -TaskName 'Cerberus Watch' -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName 'Cerberus Watch' -ErrorAction SilentlyContinue
        Start-ScheduledTask -TaskName 'Cerberus Watch'
    }
    Say "decoy ports: $list   ban length: $($t.bantime)"
}

function Invoke-Tripwire([string[]]$a) {
    $t = Get-Tripwire
    $sub = if ($a) { $a[0] } else { 'list' }
    $vals = @($a | Select-Object -Skip 1)
    switch ($sub) {
        'list' {
            Say "decoy ports: $(if ($t.ports.Count) { $t.ports -join ', ' } else { '(none)' })   ban length: $($t.bantime) (seconds or perm)"
            Say 'Anyone who connects to a decoy port is banned. Add some with: tripwire add 23 2323 3306 5900'
        }
        'add' {
            if (-not $vals) { Fail 'usage: tripwire add PORT [PORT...]   for example: tripwire add 23 2323 3306 5900' }
            $busy = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalPort })
            foreach ($v in $vals) {
                $p = 0
                if (-not [int]::TryParse($v, [ref]$p) -or $p -lt 1 -or $p -gt 65535) { Fail "port '$v' is not valid" }
                if ($p -in $TripProtected) { Fail "port $p is protected (a real Windows service) and cannot be a decoy" }
                if (($p -in $busy) -and ($p -notin $t.ports)) { Fail "port $p is already used by a real service" }
                if ($p -notin $t.ports) { $t.ports = @($t.ports + $p) }
            }
            if ($t.ports.Count -gt 24) { Fail 'at most 24 tripwire ports' }
            Save-Tripwire $t
        }
        'remove' {
            if (-not $vals) { Fail 'usage: tripwire remove PORT [PORT...]' }
            $gone = @($vals | ForEach-Object { [int]$_ })
            $t.ports = @($t.ports | Where-Object { $_ -notin $gone })
            Save-Tripwire $t
        }
        'bantime' {
            if (-not $vals) { Fail 'usage: tripwire bantime 1d | 12h | 3600 | perm' }
            $t.bantime = ConvertTo-BanSeconds $vals[0]
            Save-Tripwire $t
        }
        'preset' {
            $busy = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalPort })
            $want = 21, 23, 1433, 1521, 2323, 3306, 5432, 5900, 6379, 8000, 8080, 8888, 9200, 11211, 27017, 5060
            $free = @($want | Where-Object { ($_ -notin $busy) -and ($_ -notin $TripProtected) })
            $t.ports = @(@($t.ports) + $free | Sort-Object -Unique)
            if ($t.ports.Count -gt 24) { Fail 'at most 24 tripwire ports' }
            if (Require-Live) { Save-Tripwire $t; Restart-WatchTask }
            Say "scanner bait ports: $($free -join ', ')   (skipped, in use: $((@($want | Where-Object { $_ -notin $free })) -join ', '))"
        }
        'hits' { if (Test-Path $TripLog) { Get-Content $TripLog -Tail 20 } else { Say '(no tripwire hits yet)' } }
        default { Fail 'tripwire list | add PORT.. | remove PORT.. | preset | bantime 1d|perm | hits' }
    }
}

function Register-TripwireHit([string]$ip, [int]$port, $bantime) {
    $target = if ($ip) { Format-Target $ip } else { $null }
    $note = if ($target) { 'banned' } else { 'not banned (LAN / local address)' }
    $line = "$((Get-Date).ToString('s'))  port $port  from $ip  $note"
    Say "tripwire: $line"
    try { Add-Content -Path $TripLog -Value $line } catch { }
    if (-not $target) { [void](Send-Telegram "[Cerberus] tripwire port $port touched from $ip (not banned: LAN/local) on $env:COMPUTERNAME") }
    if ($target) {
        try { Add-Ban $target "$bantime" "tripwire:$port" } catch { Say "tripwire: could not ban $target ($($_.Exception.Message))" 'Yellow' }
    }
}

function Watch-Logons {
    if (-not (Require-Live)) { Fail 'watch only makes sense in live mode: run it with -Apply (the scheduled task does).' }
    Say "watching failed logons (event 4625): $($Cfg.threshold) failures in $($Cfg.window)s = ban. Ctrl+C to stop."
    $trip = Get-Tripwire
    $listeners = @{}
    foreach ($port in $trip.ports) {
        try {
            $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Any, [int]$port)
            $l.Start()
            $listeners[[int]$port] = $l
            Say "tripwire: listening on port $port"
        } catch { Say "tripwire: port $port skipped ($($_.Exception.Message))" 'Yellow' }
    }
    $shieldCfg = Get-Shield
    $shieldW = Start-Shield $shieldCfg
    $script:DashN = 0
    $script:IntegN = 0
    $tick = 0
    while ($true) {
        Start-Sleep -Seconds 1
        try { Poll-Shield $shieldCfg } catch { }
        foreach ($port in @($listeners.Keys)) {
            $l = $listeners[$port]
            while ($l.Pending()) {
                $c = $l.AcceptTcpClient()
                $ip = ''
                try { $ip = ([System.Net.IPEndPoint]$c.Client.RemoteEndPoint).Address.ToString() } catch { }
                $c.Close()
                Register-TripwireHit $ip $port $trip.bantime
            }
        }
        $tick++
        if ($tick % 5 -eq 0) { try { Check-NewPorts } catch { } }                       # new listening ports: every 5 s
        if ($tick % 10 -eq 0) { try { Check-Flood } catch { }; try { Check-Outbound } catch { } }
        if ($tick -lt 30) { continue }
        $tick = 0
        try { $script:Cfg = Get-Config } catch { }      # pick up settings changed from the command line (strict, dns, flood ...)
        try { Update-TrustedFromLogons } catch { }
        try { Check-BaitHits } catch { }
        try { Check-WebLogs } catch { }
        try { Check-PortScan } catch { }
        try { Sync-Hub } catch { }
        $script:IntegN++
        if ($script:IntegN % 10 -eq 0) { try { Invoke-Integrity @() } catch { } }
        try { Update-StrictIfChanged } catch { }
        $script:DashN++
        if ((Test-Path $DashFile) -and ($script:DashN % 10 -eq 0)) { try { Write-Dashboard } catch { } }
        $s = Get-State
        $trusted = @(Get-TrustedIps $s)
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $hits = @(Get-FailedLogonIps (Get-Date).AddSeconds(-$Cfg.window))
        $changed = $false
        foreach ($g in ($hits | Group-Object Ip)) {
            if ($g.Count -lt $Cfg.threshold) { continue }
            $t = Format-Target $g.Name
            if (-not $t -or (Test-InWhitelist $t (@($s.whitelist) + @(Get-OwnAddresses)))) { continue }
            if ($trusted -contains $t) { Say "skip (recent successful login, trusted): $t" 'Yellow'; continue }
            if (@($s.bans | Where-Object { $_.target -eq $t }).Count) { continue }
            $h = @($s.history | Where-Object { $_.target -eq $t })
            $prior = if ($h.Count) { [int]$h[0].count } else { 0 }
            $s.history = @(@($s.history | Where-Object { $_.target -ne $t }) + @{ target = $t; count = $prior + 1 })
            $level = [math]::Min($prior, $Escalation.Count - 1)
            $secs = $Escalation[$level]
            if (-not ($Cfg.ContainsKey('permanentBans') -and $Cfg.permanentBans -eq $false)) { $secs = 0 }
            $s.bans += @{ target = $t; expires = $(if ($secs -eq 0) { 0 } else { $now + $secs }); reason = 'logon-bruteforce'; level = $level }
            Say "BAN $t [logon-bruteforce] $($g.Count) failed logons"
            [void](Send-Telegram "[Cerberus] BAN $t (logon brute force, $($g.Count) failed logons) on $env:COMPUTERNAME")
            Send-HubReport $t 'logon-bruteforce'
            $changed = $true
        }
        $expired = @($s.bans | Where-Object { $_.expires -ne 0 -and $_.expires -le $now })
        if ($changed -or $expired.Count) { Save-State $s; Sync-Bans }
    }
}

# ---------------------------------------------------------------- telegram alerts
$TgFile = Join-Path $Dir 'telegram.json'
$script:TgSent = New-Object System.Collections.ArrayList

function Get-Telegram { if (Test-Path $TgFile) { Get-Content $TgFile -Raw | ConvertFrom-Json } else { $null } }

function Save-Telegram($t) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    ConvertTo-Json -InputObject $t | Set-Content -Path $TgFile -Encoding UTF8
    & icacls.exe $TgFile /inheritance:r /grant:r 'SYSTEM:(F)' 'BUILTIN\Administrators:(F)' | Out-Null   # token readable by admins only
}

function Send-Telegram([string]$text, [switch]$Force) {
    $t = Get-Telegram
    if (-not $t -or -not $t.token) { return $false }
    if (-not $Force -and $t.enabled -eq $false) { return $false }
    $now = Get-Date
    $script:TgSent = New-Object System.Collections.ArrayList (,@($script:TgSent | Where-Object { ($now - $_).TotalSeconds -le 60 }))
    if (-not $Force -and $script:TgSent.Count -ge 10) { return $false }     # a scan must not flood your phone
    [void]$script:TgSent.Add($now)
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    try {
        Invoke-RestMethod -Uri "https://api.telegram.org/bot$($t.token)/sendMessage" -Method Post `
            -Body @{ chat_id = $t.chat; text = $text } -TimeoutSec 15 | Out-Null
        return $true
    } catch {
        Say ("telegram: send failed (" + ($_.Exception.Message -replace [regex]::Escape([string]$t.token), '***') + ")") 'Yellow'
        return $false
    }
}

function Invoke-Telegram([string[]]$a) {
    $sub = if ($a) { $a[0] } else { 'status' }
    $t = Get-Telegram
    switch ($sub) {
        'setup' {
            if (-not (Require-Live)) { Say '[preview] telegram setup saves your bot token in a file only Administrators can read. Run it in live mode or with -Apply.' 'Yellow'; return }
            $sec = Read-Host 'Bot token from @BotFather (hidden)' -AsSecureString
            $token = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
            if ($token -notmatch '^\d+:[\w-]{20,}$') { Fail 'that does not look like a bot token (it looks like 123456:ABC-...)' }
            Read-Host 'Now open your bot in Telegram, send it any message, then press Enter here' | Out-Null
            try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
            try { $u = Invoke-RestMethod -Uri "https://api.telegram.org/bot$token/getUpdates" -TimeoutSec 20 }
            catch { Fail ('could not reach Telegram: ' + $_.Exception.Message + '  (401 = wrong token, 409 = webhook/other reader, otherwise a network or TLS problem)') }
            $chat = $null
            foreach ($r in @($u.result)) { if ($r.message.chat.id) { $chat = "$($r.message.chat.id)" } }
            if (-not $chat) { Fail 'no message found: send your bot a message first, then run telegram setup again' }
            Save-Telegram @{ token = $token; chat = $chat; enabled = $true }
            if (Send-Telegram "[Cerberus] connected on $env:COMPUTERNAME" -Force) { Say 'saved. Test message sent.' } else { Say 'saved, but the test message failed' 'Yellow' }
        }
        'test' { if (Send-Telegram "[Cerberus] test from $env:COMPUTERNAME" -Force) { Say 'sent' } else { Say 'not sent: run telegram setup first' 'Yellow' } }
        'on' { if (-not $t) { Fail 'run telegram setup first' }; if (Require-Live) { Save-Telegram @{ token = $t.token; chat = $t.chat; enabled = $true } }; Say 'telegram alerts: ON' }
        'off' { if (-not $t) { Fail 'run telegram setup first' }; if (Require-Live) { Save-Telegram @{ token = $t.token; chat = $t.chat; enabled = $false } }; Say 'telegram alerts: OFF' }
        'forget' { if (Require-Live) { Remove-Item $TgFile -ErrorAction SilentlyContinue }; Say 'telegram token removed' }
        default { Say ("telegram: " + $(if ($t -and $t.token) { if ($t.enabled -eq $false) { 'configured, OFF' } else { 'configured, ON' } } else { 'not set up (run: telegram setup)' })) }
    }
}

# ---------------------------------------------------------------- trusted users (successful logons protect an IP from the logon jail)
function Get-TrustedIps($s) {
    $cut = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - ([int]$Cfg.trustDays * 86400)
    @($s.trusted | Where-Object { $_.ts -ge $cut } | ForEach-Object { $_.ip })
}

function Add-Trusted([string]$ip) {
    $s = Get-State
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $s.trusted = @(@($s.trusted | Where-Object { $_.ip -ne $ip }) + @{ ip = $ip; ts = $now })
    Save-State $s
}

function Get-SuccessfulLogonIps([datetime]$since) {
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $since } -ErrorAction SilentlyContinue
    foreach ($e in $events) {
        $d = @{}
        ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        if (($d['LogonType'] -in '3', '10') -and ($d['IpAddress'] -match '^(\d{1,3}\.){3}\d{1,3}$')) { $d['IpAddress'] }
    }
}

$script:LastTrustCheck = (Get-Date).AddSeconds(-60)
function Update-TrustedFromLogons {
    $since = $script:LastTrustCheck
    $script:LastTrustCheck = Get-Date
    foreach ($ip in (@(Get-SuccessfulLogonIps $since) | Sort-Object -Unique)) {
        $t = Format-Target $ip
        if ($t) { Add-Trusted $t }
    }
}

function Invoke-Trusted([string[]]$a) {
    $s = Get-State
    $sub = if ($a) { $a[0] } else { 'list' }
    switch ($sub) {
        'list' {
            $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            $ips = Get-TrustedIps $s
            if (-not $ips.Count) { Say "(none) - an IP that logs in successfully is protected from the logon jail for $($Cfg.trustDays) days" }
            foreach ($x in ($s.trusted | Where-Object { $_.ip -in $ips })) { Say ("{0,-18} last login {1}" -f $x.ip, [DateTimeOffset]::FromUnixTimeSeconds($x.ts).LocalDateTime) }
        }
        'add' { $t = Format-Target $a[1]; if (-not $t) { Fail 'give a valid public IPv4 address' }; if (Require-Live) { Add-Trusted $t }; Say "trusted: $t" }
        'remove' { $s.trusted = @($s.trusted | Where-Object { $_.ip -ne $a[1] }); if (Require-Live) { Save-State $s }; Say "removed $($a[1])" }
        'clear' { $s.trusted = @(); if (Require-Live) { Save-State $s }; Say 'trusted list cleared' }
        default { Fail 'trusted list | add IP | remove IP | clear' }
    }
}

# ---------------------------------------------------------------- country blocks
$GroupGeo = 'Cerberus-geo'
$GeoUrls = 'https://raw.githubusercontent.com/ipverse/rir-ip/master/country/{cc}/ipv4-aggregated.txt',
           'https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone'

function Get-GeoTargets([string[]]$codes, $whitelist) {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    $ordered = New-Object 'System.Collections.Generic.List[string]'
    $names = New-Object 'System.Collections.Generic.List[string]'
    foreach ($cc in $codes) {
        $n = 0
        foreach ($tpl in $GeoUrls) {
            try { $text = (Invoke-WebRequest -Uri ($tpl -replace '\{cc\}', $cc) -UseBasicParsing -TimeoutSec 60 -UserAgent 'cerberus-win').Content } catch { continue }
            foreach ($m in [regex]::Matches($text, '\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b')) {
                $t = Format-Target $m.Value
                if ($t -and -not (Test-InWhitelist $t $whitelist) -and $set.Add($t)) { $ordered.Add($t); $names.Add($cc.ToUpper()); $n++ }
            }
            if ($n) { break }
        }
        Say "geo: $($cc.ToUpper()) -> $n ranges$(if (-not $n) { '  (NO DATA: check the code or your connection)' })" $(if ($n) { 'Green' } else { 'Yellow' })
    }
    @{ targets = $ordered.ToArray(); names = $names.ToArray() }
}

function Update-Geo {
    $s = Get-State
    $codes = @($s.countries)
    if (-not $codes.Count) {
        Set-FirewallGroup $GroupGeo @() 'country blocks'
        if ($Live) { Remove-Item (Join-Path $Dir 'geo.txt'), (Join-Path $Dir 'geo-src.csv') -ErrorAction SilentlyContinue }
        return
    }
    $g = Get-GeoTargets $codes (@($s.whitelist) + @(Get-OwnAddresses))
    if ($g.targets.Count -gt [int]$Cfg.geoMax) {
        Fail "these countries need $($g.targets.Count) ranges; the limit is $($Cfg.geoMax) because Windows Firewall gets slow with long lists. Block fewer countries, or raise it carefully: settings set geoMax N"
    }
    Set-FirewallGroup $GroupGeo $g.targets 'country blocks'
    if ($Live) {
        $g.targets | Set-Content -Path (Join-Path $Dir 'geo.txt') -Encoding ASCII
        & { for ($i = 0; $i -lt $g.targets.Count; $i++) { "$($g.targets[$i]),$($g.names[$i])" } } | Set-Content -Path (Join-Path $Dir 'geo-src.csv') -Encoding ASCII
    }
    Say "geo: $($codes.Count) countries blocked, $($g.targets.Count) ranges loaded"
}

function Invoke-Geo([string[]]$a) {
    $s = Get-State
    $sub = if ($a) { $a[0] } else { 'list' }
    $codes = @($a | Select-Object -Skip 1 | ForEach-Object { $_.ToLower() })
    foreach ($c in $codes) { if ($c -notmatch '^[a-z]{2}$') { Fail "invalid country code '$c' (use 2 letters, for example cn ru)" } }
    switch ($sub) {
        'list' { Say ("blocked countries: " + $(if (@($s.countries).Count) { (@($s.countries) | ForEach-Object { $_.ToUpper() }) -join ', ' } else { '(none)' })) }
        'add' {
            if (-not $codes) { Fail 'usage: geo add cn ru' }
            Say 'note: your whitelist and this PC are exempt, but make sure you are not blocking your own country or the people who use this PC.' 'Yellow'
            $s.countries = @(@($s.countries) + $codes | Sort-Object -Unique)
            if ($Live) { Save-State $s }
            Update-Geo
        }
        'remove' {
            if (-not $codes) { Fail 'usage: geo remove cn' }
            $s.countries = @(@($s.countries) | Where-Object { $_ -notin $codes })
            if ($Live) { Save-State $s }
            Update-Geo
        }
        'update' { Update-Geo }
        default { Fail 'geo list | add cc.. | remove cc.. | update' }
    }
}

# ---------------------------------------------------------------- why is this blocked?
function Find-InList([string]$file, $span, [string]$first) {
    if (-not (Test-Path $file)) { return $null }
    foreach ($line in (Get-Content $file)) {
        $parts = $line.Split(',')
        $tok = $parts[0]
        if (-not $tok.StartsWith("$first.")) { continue }       # a covering range shares the first octet (prefixes are /8 or longer)
        $sp = Get-Span $tok
        if ($sp[0] -le $span[0] -and $sp[1] -ge $span[1]) { return @{ entry = $tok; source = $(if ($parts.Count -gt 1) { $parts[1] } else { '' }) } }
    }
    $null
}

function Show-Why([string]$query) {
    if (-not $query) { Fail 'usage: why IP' }
    $t = Format-Target $query -AllowPrivate
    if (-not $t) { Fail "'$query' is not a valid IPv4 address or CIDR" }
    $span = Get-Span $t
    $first = $t.Split('.')[0]
    $s = Get-State
    $blocked = $false
    Say "Why: $t"
    if (Test-PrivateSpan $span) { Say '  private / LAN / loopback address: Cerberus never blocks these.'; return }
    if (Test-InWhitelist $t @($s.whitelist)) { Say '  ALLOWED: it overlaps your whitelist.' }
    if (Test-InWhitelist $t @(Get-OwnAddresses)) { Say '  ALLOWED: it is this PC or a live RDP/SSH peer.' }
    if ((Get-TrustedIps $s) -contains $t) { Say "  trusted: it logged in successfully recently, so the logon jail will not ban it." }
    foreach ($b in $s.bans) {
        $sp = Get-Span $b.target
        if ($sp[0] -le $span[0] -and $sp[1] -ge $span[1]) {
            $blocked = $true
            $exp = if ($b.expires -eq 0) { 'permanent' } else { 'until ' + [DateTimeOffset]::FromUnixTimeSeconds($b.expires).LocalDateTime }
            Say "  BLOCKED by your ban list: $($b.target) [$($b.reason)] $exp"
        }
    }
    $f = Find-InList (Join-Path $Dir 'feed-src.csv') $span $first
    if ($f) { $blocked = $true; Say "  BLOCKED by threat feed '$($f.source)': listed as $($f.entry)" }
    $g = Find-InList (Join-Path $Dir 'geo-src.csv') $span $first
    if ($g) { $blocked = $true; Say "  BLOCKED by country block $($g.source): inside $($g.entry)" }
    if (-not $blocked) { Say '  not blocked by anything Cerberus has loaded.' }
    elseif (Test-InWhitelist $t @($s.whitelist)) { Say '  (the whitelist keeps listed single IPs out of new rules, but already-loaded ranges may still cover it: run update)' 'Yellow' }
}

# ---------------------------------------------------------------- bait files (alert when someone opens them)
$BaitLog = Join-Path $Dir 'bait.log'
$BaitIgnoreProcs = 'MsMpEng.exe', 'MpCmdRun.exe', 'SearchProtocolHost.exe', 'SearchIndexer.exe', 'SearchFilterHost.exe'
$BaitNames = 'passwords-backup.txt', 'bank-login-details.txt', 'vpn-admin-credentials.txt'
$script:BaitSeen = @{}
$script:LastBaitCheck = Get-Date

function Get-BaitFiles { if ($Cfg.ContainsKey('bait') -and $Cfg.bait) { @($Cfg.bait) } else { @() } }

function Invoke-Bait([string[]]$a) {
    $sub = if ($a) { $a[0] } else { 'list' }
    switch ($sub) {
        'list' {
            $files = Get-BaitFiles
            if (-not $files.Count) { Say '(no bait files yet)   add some with: bait add [folder]' }
            foreach ($f in $files) { Say "  $f" }
            Say 'Alerts go to the console log, bait.log and Telegram when someone opens one. Bait files are only watched while the Cerberus Watch task runs.'
        }
        'add' {
            $folder = if ($a.Count -gt 1) { $a[1] } else { Join-Path $env:USERPROFILE 'Documents' }
            if (-not $Live) { Say "[preview] would create $($BaitNames.Count) decoy files in $folder, turn on file auditing for them, and watch for opens." 'Yellow'; return }
            if (-not (Test-Admin)) { Fail 'Run PowerShell as Administrator.' }
            if (-not (Test-Path $folder -PathType Container)) { Fail "folder not found: $folder" }
            & auditpol.exe /set /subcategory:"File System" /success:enable | Out-Null
            $made = @()
            foreach ($n in $BaitNames) {
                $path = Join-Path $folder $n
                if (Test-Path $path) { Say "skip (a file with that name already exists): $path" 'Yellow'; continue }
                $fake = 1..6 | ForEach-Object { "site$_.example.com  admin  " + [guid]::NewGuid().ToString('N').Substring(0, 12) }
                Set-Content -Path $path -Value $fake -Encoding ASCII
                $acl = Get-Acl -Path $path -Audit
                $acl.AddAuditRule((New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone', 'ReadData', 'None', 'None', 'Success')))
                Set-Acl -Path $path -AclObject $acl
                $made += $path
                Say "bait: $path"
            }
            $Cfg['bait'] = @((Get-BaitFiles) + $made | Sort-Object -Unique)
            Save-Config $Cfg
            if ($made.Count) { Say 'done. Microsoft Defender scans and Windows Search are ignored; anything else that reads these files raises an alert.' }
        }
        'remove' {
            $files = Get-BaitFiles
            if (-not $Live) { Say "[preview] would delete $($files.Count) bait file(s) that Cerberus created" 'Yellow'; return }
            foreach ($f in $files) { Remove-Item -Path $f -ErrorAction SilentlyContinue; Say "removed $f" }
            $Cfg['bait'] = @()
            Save-Config $Cfg
        }
        'hits' { if (Test-Path $BaitLog) { Get-Content $BaitLog -Tail 20 } else { Say '(no bait files opened yet)' } }
        default { Fail 'bait list | add [folder] | remove | hits' }
    }
}

function Check-BaitHits {
    $files = Get-BaitFiles
    $since = $script:LastBaitCheck
    $script:LastBaitCheck = Get-Date
    if (-not $files.Count) { return }
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4663; StartTime = $since } -ErrorAction SilentlyContinue
    foreach ($e in $events) {
        $d = @{}
        ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        if ($d['ObjectName'] -notin $files) { continue }
        $proc = Split-Path -Leaf ([string]$d['ProcessName'])
        if ($proc -in $BaitIgnoreProcs) { continue }
        $key = "$($d['ObjectName'])|$proc"
        $nowT = Get-Date
        if ($script:BaitSeen.ContainsKey($key) -and ($nowT - $script:BaitSeen[$key]).TotalSeconds -lt 60) { continue }
        $script:BaitSeen[$key] = $nowT
        $line = "$($nowT.ToString('s'))  BAIT FILE OPENED: $($d['ObjectName'])  by $($d['SubjectDomainName'])\$($d['SubjectUserName'])  using $proc"
        Say $line 'Red'
        try { Add-Content -Path $BaitLog -Value $line } catch { }
        [void](Send-Telegram "[Cerberus] $line on $env:COMPUTERNAME")
    }
}

# ---------------------------------------------------------------- ransomware shield
$ShieldLog = Join-Path $Dir 'shield.log'
$GroupLock = 'Cerberus-lockdown'
$ShieldIgnoreExt = '.tmp', '.crdownload', '.part', '.partial', '.log', '.etl'
$script:ShieldHits = New-Object System.Collections.ArrayList
$script:ShieldCool = Get-Date

function ConvertTo-Hash($o) {
    $h = @{}
    if ($o -is [hashtable]) { foreach ($k in $o.Keys) { $h[$k] = $o[$k] } }
    elseif ($o) { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    $h
}

function Get-Shield {
    $d = @{ on = $false; paths = @(); limit = 40; renameLimit = 15; seconds = 10; action = 'alert'; lockMinutes = 10 }
    if ($Cfg.ContainsKey('shield') -and $Cfg.shield) { $h = ConvertTo-Hash $Cfg.shield; foreach ($k in $h.Keys) { $d[$k] = $h[$k] } }
    $d.paths = @($d.paths)
    $d
}

function Save-Shield($sh) { $Cfg['shield'] = $sh; Save-Config $Cfg }

function Get-DefaultShieldPaths {
    foreach ($n in 'Documents', 'Desktop', 'Pictures') {
        $p = Join-Path $env:USERPROFILE $n
        if (Test-Path $p -PathType Container) { $p }
    }
}

function Restart-WatchTask {
    if (-not $Live) { return }
    if (Get-ScheduledTask -TaskName 'Cerberus Watch' -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName 'Cerberus Watch' -ErrorAction SilentlyContinue
        Start-ScheduledTask -TaskName 'Cerberus Watch' -ErrorAction SilentlyContinue
        Say 'watch task restarted so the change takes effect'
    }
}

function Start-Shield($sh) {
    $list = @()
    if (-not $sh.on) { return $list }
    $i = 0
    foreach ($p in @($sh.paths)) {
        if (-not (Test-Path $p -PathType Container)) { Say "shield: skipped (not found) $p" 'Yellow'; continue }
        try {
            $w = New-Object System.IO.FileSystemWatcher $p
            $w.IncludeSubdirectories = $true
            $w.InternalBufferSize = 65536
            $w.NotifyFilter = [System.IO.NotifyFilters]'FileName, LastWrite, Size'
            $i++
            foreach ($ev in 'Changed', 'Created', 'Renamed', 'Deleted') {
                Register-ObjectEvent -InputObject $w -EventName $ev -SourceIdentifier "CerbShield$i$ev" | Out-Null
            }
            $w.EnableRaisingEvents = $true
            $list += $w
            Say "shield: watching $p"
        } catch { Say "shield: could not watch $p ($($_.Exception.Message))" 'Yellow' }
    }
    $list
}

function Enable-Lockdown([int]$minutes) {
    if (-not $Live) { Say "[preview] lockdown would block all outbound Internet traffic for $minutes min" 'Yellow'; return }
    Get-NetFirewallRule -Group $GroupLock -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName 'Cerberus lockdown (outbound to Internet)' -Group $GroupLock -Direction Outbound -Action Block -RemoteAddress Internet -Profile Any | Out-Null
    $run = "-NoProfile -ExecutionPolicy Bypass -File `"$(Get-ScriptPath)`" shield release -Apply"
    Register-ScheduledTask -TaskName 'Cerberus Lockdown Release' -Force `
        -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest) `
        -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $run) `
        -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($minutes)) | Out-Null
    Say "LOCKDOWN: outbound Internet blocked for $minutes min (RDP over the Internet is cut too). Release now: cerberus shield release" 'Red'
}

function Disable-Lockdown {
    if ($Live) {
        Get-NetFirewallRule -Group $GroupLock -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        Unregister-ScheduledTask -TaskName 'Cerberus Lockdown Release' -Confirm:$false -ErrorAction SilentlyContinue
    }
    Say 'lockdown released'
}

function Poll-Shield($sh) {
    if (-not $sh -or -not $sh.on) { return }
    $now = Get-Date
    foreach ($e in @(Get-Event -SourceIdentifier 'CerbShield*' -ErrorAction SilentlyContinue)) {
        $a = $e.SourceEventArgs
        $path = [string]$a.FullPath
        $ext = [IO.Path]::GetExtension($path).ToLower()
        $ren = $false
        if ($a -is [System.IO.RenamedEventArgs]) { $ren = ([IO.Path]::GetExtension([string]$a.OldFullPath).ToLower() -ne $ext) }
        $isCreate = ($e.SourceIdentifier -like '*Created')
        Remove-Event -EventIdentifier $e.EventIdentifier -ErrorAction SilentlyContinue
        if ($isCreate -or ($ShieldIgnoreExt -contains $ext)) { continue }
        [void]$script:ShieldHits.Add([pscustomobject]@{ t = $now; path = $path; ren = $ren })
    }
    $cut = $now.AddSeconds(-[int]$sh.seconds)
    $keep = @($script:ShieldHits | Where-Object { $_.t -ge $cut })
    $script:ShieldHits = New-Object System.Collections.ArrayList
    foreach ($k in $keep) { [void]$script:ShieldHits.Add($k) }
    $files = @($keep | Select-Object -ExpandProperty path -Unique).Count
    $renamed = @($keep | Where-Object { $_.ren } | Select-Object -ExpandProperty path -Unique).Count
    if (($files -ge [int]$sh.limit -or $renamed -ge [int]$sh.renameLimit) -and $now -ge $script:ShieldCool) {
        $script:ShieldCool = $now.AddSeconds(120)
        $example = [string]$keep[0].path
        $line = "$($now.ToString('s'))  RANSOMWARE SHIELD: $files files changed, $renamed renamed to a new extension in $($sh.seconds)s (example: $example)"
        Say $line 'Red'
        try { Add-Content -Path $ShieldLog -Value $line } catch { }
        [void](Send-Telegram "[Cerberus] $line on $env:COMPUTERNAME")
        if ($sh.action -eq 'lockdown') { Enable-Lockdown ([int]$sh.lockMinutes) }
    }
}

function Invoke-Shield([string[]]$a) {
    $sh = Get-Shield
    $sub = if ($a) { $a[0] } else { 'status' }
    switch ($sub) {
        'status' {
            Say ("ransomware shield: " + $(if ($sh.on) { 'ON' } else { 'OFF' }) + "   action: $($sh.action)")
            Say "trips at $($sh.limit) changed files, or $($sh.renameLimit) files renamed to a new extension, within $($sh.seconds)s"
            foreach ($p in @($sh.paths)) { Say "  watching $p" }
            if (Test-Path $ShieldLog) { Say 'last alerts:'; Get-Content $ShieldLog -Tail 3 }
        }
        'on' {
            if (-not (Require-Live)) { Say '[preview] shield on would watch your Documents, Desktop and Pictures for mass file changes. Run in live mode or with -Apply.' 'Yellow'; return }
            if (-not @($sh.paths).Count) { $sh.paths = @(Get-DefaultShieldPaths) }
            $sh.on = $true; Save-Shield $sh
            Say "shield ON, action: $($sh.action). It needs the Cerberus Watch task (cerberus install -Apply)."
            Restart-WatchTask
        }
        'off' { if (Require-Live) { $sh.on = $false; Save-Shield $sh; Restart-WatchTask }; Say 'shield OFF' }
        'add' {
            if (-not $a[1] -or -not (Test-Path $a[1] -PathType Container)) { Fail 'usage: shield add FOLDER (the folder must exist)' }
            $sh.paths = @(@($sh.paths) + (Resolve-Path $a[1]).Path | Sort-Object -Unique)
            if (Require-Live) { Save-Shield $sh; Restart-WatchTask }
            Say "watching $($a[1])"
        }
        'remove' { $sh.paths = @(@($sh.paths) | Where-Object { $_ -ne $a[1] }); if (Require-Live) { Save-Shield $sh; Restart-WatchTask }; Say "removed $($a[1])" }
        'action' {
            if ($a[1] -notin 'alert', 'lockdown') { Fail 'usage: shield action alert|lockdown   (lockdown blocks outbound Internet for lockMinutes, then releases itself)' }
            $sh.action = $a[1]; if (Require-Live) { Save-Shield $sh; Restart-WatchTask }; Say "action: $($a[1])"
        }
        'limit' {
            if ($a[1] -notmatch '^\d+$') { Fail 'usage: shield limit N   (files changed within the time window)' }
            $sh.limit = [int]$a[1]; if (Require-Live) { Save-Shield $sh; Restart-WatchTask }; Say "limit: $($a[1])"
        }
        'release' { Disable-Lockdown }
        'hits' { if (Test-Path $ShieldLog) { Get-Content $ShieldLog -Tail 20 } else { Say '(shield has not tripped yet)' } }
        default { Fail 'shield status | on | off | add FOLDER | remove FOLDER | action alert|lockdown | limit N | release | hits' }
    }
}

# ---------------------------------------------------------------- panic button and dead-man guard
function Invoke-Panic {
    if (-not (Require-Live)) { Say '[preview] panic would remove every Cerberus firewall rule and pause the Cerberus tasks. Add -Apply.' 'Yellow'; return }
    Clear-FirewallGroups
    foreach ($g in $GroupLock, $GroupTrip) { Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
    foreach ($t in 'Cerberus Watch', 'Cerberus Update') {
        Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
        Disable-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue | Out-Null
    }
    foreach ($t in 'Cerberus Guard', 'Cerberus Lockdown Release', 'Cerberus Re-enable') { Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue }
    $Cfg['panic'] = $true; Save-Config $Cfg
    try { Remove-HostsBlock } catch { Say "hosts file: $($_.Exception.Message)" 'Red' }
    Say 'PANIC: all Cerberus firewall rules removed, tasks paused. Your lists and bans are kept. Bring it back with: cerberus enable' 'Yellow'
}

function Set-Guard([int]$minutes) {
    if ($minutes -le 0) { $minutes = 5 }
    if (-not (Require-Live)) { Say "[preview] guard would schedule an automatic panic in $minutes min unless you run: cerberus confirm" 'Yellow'; return }
    $run = "-NoProfile -ExecutionPolicy Bypass -File `"$(Get-ScriptPath)`" panic -Apply"
    Register-ScheduledTask -TaskName 'Cerberus Guard' -Force `
        -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest) `
        -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $run) `
        -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($minutes)) | Out-Null
    Say "SAFETY NET ARMED. Make your risky change now. If you are still connected, run: cerberus confirm" 'Yellow'
    Say "If you lock yourself out, in $minutes min Cerberus removes all its rules by itself." 'Yellow'
}

function Confirm-Guard {
    if ($Live) { Unregister-ScheduledTask -TaskName 'Cerberus Guard' -Confirm:$false -ErrorAction SilentlyContinue }
    Say 'guard cancelled: the changes stay'
}

# ---------------------------------------------------------------- local dashboard (static HTML, refreshed by the watch task)
$DashFile = Join-Path $Dir 'dashboard.html'
$DashCss = @'
body{background:#0b0f0c;color:#cfe8d5;font-family:Segoe UI,Arial,sans-serif;margin:0;padding:24px}
h1{color:#3ddc6b;margin:0 0 4px 0;font-size:26px}
.sub{color:#6b8f75;margin-bottom:18px;font-size:13px}
.cards{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:20px}
.card{background:#111a14;border:1px solid #1f3a28;border-radius:8px;padding:14px 18px;min-width:150px}
.card b{display:block;font-size:26px;color:#3ddc6b}
.card span{font-size:12px;color:#6b8f75}
.panel{background:#111a14;border:1px solid #1f3a28;border-radius:8px;padding:14px 18px;margin-bottom:16px}
.panel h2{margin:0 0 10px 0;font-size:15px;color:#9be7b0}
.row{display:flex;align-items:center;gap:10px;margin:4px 0;font-size:13px}
.lbl{width:230px;overflow:hidden;white-space:nowrap}
.bar{flex:1;background:#0b0f0c;height:10px;border-radius:5px}
.bar i{display:block;height:10px;background:#3ddc6b;border-radius:5px}
.num{width:70px;text-align:right;color:#6b8f75}
table{border-collapse:collapse;width:100%;font-size:13px}
td,th{text-align:left;padding:4px 8px;border-bottom:1px solid #1a2b20}
th{color:#6b8f75;font-weight:normal}
pre{margin:0;font-size:12px;color:#cfe8d5;white-space:pre-wrap}
'@

function Esc([string]$x) { [System.Net.WebUtility]::HtmlEncode($x) }

function Get-CsvCounts([string]$file) {
    $h = @{}
    if (Test-Path $file) {
        foreach ($l in (Get-Content $file)) {
            $p = $l.Split(',')
            if ($p.Count -gt 1) { if ($h.ContainsKey($p[1])) { $h[$p[1]]++ } else { $h[$p[1]] = 1 } }
        }
    }
    $h
}

function New-BarRows($h) {
    $max = 1
    foreach ($v in $h.Values) { if ($v -gt $max) { $max = $v } }
    $sb = New-Object System.Text.StringBuilder
    foreach ($k in ($h.Keys | Sort-Object { -[int]$h[$_] })) {
        $w = [int](100 * $h[$k] / $max)
        [void]$sb.Append("<div class='row'><span class='lbl'>$(Esc $k)</span><span class='bar'><i style='width:$w%'></i></span><span class='num'>$($h[$k])</span></div>")
    }
    if (-not $h.Count) { [void]$sb.Append('<div class="row">(nothing loaded yet)</div>') }
    $sb.ToString()
}

function Get-LogTail([string]$file) {
    if (Test-Path $file) { Esc ((Get-Content $file -Tail 8) -join "`n") } else { '(none)' }
}

function Write-Dashboard {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $s = Get-State
    try { $s = Update-BlockedCounts } catch { }
    $perm = @($s.bans | Where-Object { $_.expires -eq 0 }).Count
    $cards = @(
        @('Active bans', $s.bans.Count), @('Permanent', $perm), @('Feed IPs', $s.feedCount), @('Feed ranges', $s.feedRanges),
        @('Blocked inbound', [long]($s.blockedIn + 0)), @('Blocked outbound', [long]($s.blockedOut + 0)), @('Countries blocked', @($s.countries).Count)
    )
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("<!doctype html><html><head><meta charset='utf-8'><meta http-equiv='refresh' content='30'><title>Cerberus Dashboard</title><style>$DashCss</style></head><body>")
    [void]$sb.Append("<h1>CERBERUS FIREWALL</h1><div class='sub'>$(Esc $env:COMPUTERNAME) - updated $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') - refreshes every 30s</div><div class='cards'>")
    foreach ($c in $cards) { [void]$sb.Append("<div class='card'><b>$(Esc ([string]$c[1]))</b><span>$(Esc ([string]$c[0]))</span></div>") }
    [void]$sb.Append("</div><div class='panel'><h2>Top threat feeds (entries loaded)</h2>$(New-BarRows (Get-CsvCounts (Join-Path $Dir 'feed-src.csv')))</div>")
    [void]$sb.Append("<div class='panel'><h2>Country blocks (ranges)</h2>$(New-BarRows (Get-CsvCounts (Join-Path $Dir 'geo-src.csv')))</div>")
    [void]$sb.Append("<div class='panel'><h2>Active bans</h2><table><tr><th>Target</th><th>Reason</th><th>Until</th></tr>")
    foreach ($b in ($s.bans | Select-Object -First 50)) {
        $until = if ($b.expires -eq 0) { 'permanent' } else { [DateTimeOffset]::FromUnixTimeSeconds($b.expires).LocalDateTime.ToString('yyyy-MM-dd HH:mm') }
        [void]$sb.Append("<tr><td>$(Esc $b.target)</td><td>$(Esc $b.reason)</td><td>$until</td></tr>")
    }
    [void]$sb.Append("</table></div>")
    [void]$sb.Append("<div class='panel'><h2>Tripwire hits</h2><pre>$(Get-LogTail $TripLog)</pre></div>")
    [void]$sb.Append("<div class='panel'><h2>Bait files opened</h2><pre>$(Get-LogTail $BaitLog)</pre></div>")
    [void]$sb.Append("<div class='panel'><h2>Ransomware shield alerts</h2><pre>$(Get-LogTail $ShieldLog)</pre></div></body></html>")
    $sb.ToString() | Set-Content -Path $DashFile -Encoding UTF8
}

# ---------------------------------------------------------------- web bot jail (IIS / nginx / Apache logs on this PC)
$WebLog = Join-Path $Dir 'webbots.log'
$BadAgents = 'sqlmap|nikto|masscan|zgrab|nmap|nuclei|gobuster|dirbuster|wpscan|acunetix|havij|netsparker|libwww-perl|ffuf|hydra|jaeles|commix|metasploit|censys|python-urllib|fuzz.faster|l9explore|l9tcpid'
$ExploitPaths = 'boaform|HNAP1|actuator/|vendor/phpunit|jndi|solr/admin|/\.aws|/\.ssh|wp-admin/setup-config|\.env|wp-config|phpmyadmin|\.git/|etc/passwd|\.\./|/\.DS_Store|/server-status|/manager/html|/owa/auth|/remote/login|/\.vscode'
$script:WebPos = @{}
$script:WebEvents = @{}

function Get-WebLogPatterns {
    if ($Cfg.ContainsKey('webLogs') -and $Cfg.webLogs) { @($Cfg.webLogs) }
    else { @('C:\inetpub\logs\LogFiles\*\*.log', 'C:\nginx\logs\access.log', 'C:\Apache24\logs\access.log', 'C:\xampp\apache\logs\access.log') }
}

function Read-NewLines([string]$file) {
    $len = (Get-Item $file).Length
    if (-not $script:WebPos.ContainsKey($file)) { $script:WebPos[$file] = $len; return @() }   # start at the end: never replay old traffic
    $pos = [long]$script:WebPos[$file]
    if ($len -lt $pos) { $pos = 0 }
    if ($len -eq $pos) { return @() }
    $fs = [System.IO.File]::Open($file, 'Open', 'Read', 'ReadWrite')
    try {
        [void]$fs.Seek($pos, 'Begin')
        $sr = New-Object System.IO.StreamReader($fs)
        $text = $sr.ReadToEnd()
    } finally { $fs.Close() }
    $script:WebPos[$file] = $len
    $text -split "`r?`n" | Where-Object { $_ }
}

function Parse-WebLine([string]$line, $fields) {
    # IIS W3C: fields come from the #Fields header. nginx/Apache combined: parsed with a regex.
    if ($fields) {
        $p = $line -split ' '
        $m = @{}
        for ($i = 0; $i -lt [math]::Min($p.Count, $fields.Count); $i++) { $m[$fields[$i]] = $p[$i] }
        $ip = $m['c-ip']; if (-not $ip) { $ip = $m['cs-ip'] }
        return @{ ip = $ip; req = ([string]$m['cs-uri-stem'] + '?' + [string]$m['cs-uri-query']); ua = [string]$m['cs(User-Agent)']; status = [string]$m['sc-status'] }
    }
    $r = [regex]::Match($line, '^(\d{1,3}(?:\.\d{1,3}){3}) .*?"(?:\S+) (\S*)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?')
    if ($r.Success) { return @{ ip = $r.Groups[1].Value; req = $r.Groups[2].Value; ua = $r.Groups[4].Value; status = $r.Groups[3].Value } }
    $null
}

function Ban-Escalated([string]$t, [string]$reason) {
    $s = Get-State
    if ((Get-TrustedIps $s) -contains $t) { return }
    if (Test-InWhitelist $t (@($s.whitelist) + @(Get-OwnAddresses))) { return }
    if (@($s.bans | Where-Object { $_.target -eq $t }).Count) { return }
    $h = @($s.history | Where-Object { $_.target -eq $t })
    $prior = if ($h.Count) { [int]$h[0].count } else { 0 }
    $s.history = @(@($s.history | Where-Object { $_.target -ne $t }) + @{ target = $t; count = $prior + 1 })
    Save-State $s
    $secs = $Escalation[[math]::Min($prior, $Escalation.Count - 1)]
    Add-Ban $t $(if ($secs -eq 0) { 'perm' } else { [string]$secs }) $reason
}

function Check-WebLogs {
    $now = Get-Date
    $files = @()
    foreach ($pat in (Get-WebLogPatterns)) { $files += @(Get-ChildItem -Path $pat -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt $now.AddDays(-2) }) }
    foreach ($f in $files) {
        $fields = $null
        $lines = @(Read-NewLines $f.FullName)
        if (-not $lines.Count) { continue }
        if ($f.FullName -match '\\W3SVC|\\LogFiles\\') {
            $hdr = Get-Content $f.FullName -TotalCount 6 | Where-Object { $_ -like '#Fields:*' } | Select-Object -First 1
            if ($hdr) { $fields = ($hdr -replace '^#Fields:\s*', '') -split ' ' }
        }
        foreach ($line in $lines) {
            if ($line.StartsWith('#')) { continue }
            $e = Parse-WebLine $line $fields
            if (-not $e -or $e.ip -notmatch '^(\d{1,3}\.){3}\d{1,3}$') { continue }
            $t = Format-Target $e.ip
            if (-not $t) { continue }
            if (-not $script:WebEvents.ContainsKey($t)) { $script:WebEvents[$t] = New-Object System.Collections.ArrayList }
            $kind = 'req'
            if ($e.ua -match $BadAgents) { $kind = 'badua' }
            elseif ($e.req -match $ExploitPaths) { $kind = 'exploit' }
            elseif ($e.status -eq '404') { $kind = '404' }
            [void]$script:WebEvents[$t].Add([pscustomobject]@{ t = $now; k = $kind; c = ($e.status -eq '404') })
        }
    }
    foreach ($t in @($script:WebEvents.Keys)) {
        $list = @($script:WebEvents[$t] | Where-Object { $_.t -ge $now.AddSeconds(-600) })
        if (-not $list.Count) { $script:WebEvents.Remove($t); continue }
        $script:WebEvents[$t] = New-Object System.Collections.ArrayList (,$list)
        $recent = @($list | Where-Object { $_.t -ge $now.AddSeconds(-60) })
        $reason = $null
        if (@($list | Where-Object { $_.k -eq 'badua' }).Count -ge 1) { $reason = 'web-bad-bot' }
        elseif (@($list | Where-Object { $_.k -eq 'exploit' }).Count -ge 2) { $reason = 'web-exploit-probe' }
        elseif (@($recent | Where-Object { $_.c }).Count -ge 15) { $reason = 'web-scan-404' }
        elseif ($recent.Count -ge 400) { $reason = 'web-flood' }
        if ($reason) {
            $line = "$($now.ToString('s'))  $t  $reason"
            try { Add-Content -Path $WebLog -Value $line } catch { }
            Ban-Escalated $t $reason
            $script:WebEvents.Remove($t)
        }
    }
}

# ---------------------------------------------------------------- port scan detector (reads the Windows firewall drop log)
$script:ScanPos = $null
$script:ScanHits = @{}
$script:ScanIdx = $null
$script:ScanIdxAt = [datetime]::MinValue
$ScanLog = Join-Path $Dir 'portscans.log'

function Check-PortScan {
    if (-not (Test-Path $FwLog)) { return }
    try { $fs = [IO.File]::Open($FwLog, 'Open', 'Read', 'ReadWrite') } catch { return }
    $now = Get-Date
    $strictPorts = @(Get-StrictPorts | ForEach-Object { [string]$_ })
    $strictIps = New-Object System.Collections.ArrayList
    try {
        $len = $fs.Length
        if ($null -eq $script:ScanPos -or $len -lt $script:ScanPos) { $script:ScanPos = $len; return }   # start at the end; reset on rotation
        if ($len -eq $script:ScanPos) { return }
        [void]$fs.Seek([long]$script:ScanPos, 'Begin')
        $sr = New-Object IO.StreamReader($fs)
        while ($null -ne ($line = $sr.ReadLine())) {
            $f = $line.Split(' ')
            if ($f.Count -lt 17 -or $f[2] -ne 'DROP' -or $f[16] -ne 'RECEIVE' -or $f[3] -ne 'TCP') { continue }
            $src = $f[4]
            if ($strictPorts -contains $f[7]) { [void]$strictIps.Add($src) }
            if (-not $script:ScanHits.ContainsKey($src)) {
                if ($script:ScanHits.Count -gt 5000) { $script:ScanHits.Clear() }
                $script:ScanHits[$src] = New-Object System.Collections.ArrayList
            }
            [void]$script:ScanHits[$src].Add([pscustomobject]@{ t = $now; port = $f[7] })
        }
        $script:ScanPos = $fs.Position
    } finally { $fs.Dispose() }
    foreach ($ip in @($strictIps | Sort-Object -Unique)) {
        $t = Format-Target $ip
        if (-not $t) { continue }
        try { Add-Content -Path $ScanLog -Value "$($now.ToString('s'))  $t  touched a strict port" } catch { }
        Ban-Escalated $t 'strict-port'
    }
    $need = if ($Cfg.ContainsKey('scanPorts')) { [int]$Cfg.scanPorts } else { 12 }
    foreach ($src in @($script:ScanHits.Keys)) {
        $recent = @($script:ScanHits[$src] | Where-Object { $_.t -ge $now.AddSeconds(-120) })
        if (-not $recent.Count) { $script:ScanHits.Remove($src); continue }
        $ports = @($recent | Select-Object -ExpandProperty port -Unique).Count
        if ($ports -lt $need) { continue }
        $t = Format-Target $src          # null for LAN / private addresses: never banned
        $script:ScanHits.Remove($src)
        if (-not $t) { continue }
        if (($now - $script:ScanIdxAt).TotalMinutes -gt 20 -or $null -eq $script:ScanIdx) { $script:ScanIdx = Get-BlockIndex; $script:ScanIdxAt = $now }
        if (Test-InIndex $script:ScanIdx $t) { continue }          # already blocked by a feed, country or ban
        try { Add-Content -Path $ScanLog -Value "$($now.ToString('s'))  $t  probed $ports closed ports" } catch { }
        Ban-Escalated $t 'port-scan'
    }
}

# ---------------------------------------------------------------- strict ports (only whitelisted / LAN / trusted addresses may connect)
$GroupStrict = 'Cerberus-strict'
$script:StrictSig = $null

function ConvertFrom-Long([long]$n) { '{0}.{1}.{2}.{3}' -f (($n -shr 24) -band 255), (($n -shr 16) -band 255), (($n -shr 8) -band 255), ($n -band 255) }

function Get-StrictPorts { if ($Cfg.ContainsKey('strictPorts') -and $Cfg.strictPorts) { @($Cfg.strictPorts | ForEach-Object { [int]$_ }) } else { @() } }
function Get-StrictUdpPorts { if ($Cfg.ContainsKey('strictUdpPorts') -and $Cfg.strictUdpPorts) { @($Cfg.strictUdpPorts | ForEach-Object { [int]$_ }) } else { @() } }
function Test-StrictLanTrusted { $Cfg.ContainsKey('strictLan') -and $Cfg.strictLan -eq 'trusted' }
function Get-StrictLanAllow { if ($Cfg.ContainsKey('strictLanAllow') -and $Cfg.strictLanAllow) { @($Cfg.strictLanAllow | ForEach-Object { [string]$_ }) } else { @() } }

function Get-StrictRanges {
    $s = Get-State
    $spans = New-Object System.Collections.ArrayList
    # LAN: every private range (default), or in 'strict lan trusted' mode only loopback + the LAN devices you listed
    $lan = $PrivateSpans
    if (Test-StrictLanTrusted) { $lan = @((Get-Span '127.0.0.0/8'), (Get-Span '100.64.0.0/10')) }   # two [start,end] pairs: loopback + Tailscale/CGNAT
    foreach ($p in $lan) { [void]$spans.Add([pscustomobject]@{ S = [long]$p[0]; E = [long]$p[1] }) }
    $extra = if (Test-StrictLanTrusted) { @(Get-StrictLanAllow) } else { @() }
    foreach ($w in (@($s.whitelist) + @(Get-OwnAddresses) + @(Get-TrustedIps $s) + $extra)) {
        $t = Format-Target ([string]$w) -AllowPrivate
        if ($t) { $sp = Get-Span $t; [void]$spans.Add([pscustomobject]@{ S = [long]$sp[0]; E = [long]$sp[1] }) }
    }
    $out = New-Object System.Collections.Generic.List[string]
    $cur = [long]0
    $top = [long]4294967295
    foreach ($x in ($spans | Sort-Object S)) {
        if ($x.S -gt $cur) {
            $a = ConvertFrom-Long $cur; $b = ConvertFrom-Long ($x.S - 1)
            $out.Add($(if ($a -eq $b) { $a } else { "$a-$b" }))
        }
        if ($x.E + 1 -gt $cur) { $cur = $x.E + 1 }
    }
    if ($cur -le $top) {
        $a = ConvertFrom-Long $cur
        $out.Add($(if ($cur -eq $top) { $a } else { "$a-255.255.255.255" }))
    }
    , $out.ToArray()
}

function ConvertTo-BigV6([string]$a) {
    $b = ([System.Net.IPAddress]::Parse($a)).GetAddressBytes()
    [array]::Reverse($b)
    [System.Numerics.BigInteger]::new([byte[]]($b + [byte]0))          # little-endian + a 0 byte = unsigned
}
function ConvertFrom-BigV6([System.Numerics.BigInteger]$n) {
    $b = $n.ToByteArray()
    $full = New-Object byte[] 16
    for ($i = 0; $i -lt [math]::Min(16, $b.Length); $i++) { $full[$i] = $b[$i] }
    [array]::Reverse($full)
    ([System.Net.IPAddress]::new([byte[]]$full)).ToString()
}
function Get-V6StrictRanges {
    # 2000::/3 minus this PC's own /64 networks (devices on your LAN) and current IPv6 RDP/SSH peers
    $lo = ConvertTo-BigV6 '2000::'
    $hi = ConvertTo-BigV6 '3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
    $size = [System.Numerics.BigInteger]::Pow(2, 64)
    $ex = New-Object System.Collections.ArrayList
    try {
        # your own global addresses, minus Teredo (2001:0::/32) and 6to4 (2002::/16): those /64s are shared with strangers
        foreach ($a in @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction Stop | Where-Object { $_.IPAddress -match '^[23][0-9a-f]{0,3}:' -and $_.IPAddress -notmatch '^2001:0{0,4}:|^2002:' })) {
            $n = ConvertTo-BigV6 ($a.IPAddress -replace '%.*$', '')
            $st = $n - ($n % $size)
            [void]$ex.Add([pscustomobject]@{ S = $st; E = $st + $size - 1 })
        }
    } catch { }
    try {
        foreach ($ip in @(Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object { $_.LocalPort -in 3389, 22, 5985 -and $_.RemoteAddress -match '^[23][0-9a-f]{0,3}:' } | ForEach-Object { $_.RemoteAddress } | Sort-Object -Unique)) {
            $n = ConvertTo-BigV6 $ip
            [void]$ex.Add([pscustomobject]@{ S = $n; E = $n })
        }
    } catch { }
    $out = New-Object System.Collections.Generic.List[string]
    $cur = $lo
    foreach ($x in @($ex | Sort-Object S)) {
        if ($x.E -lt $cur -or $x.S -gt $hi) { continue }
        if ($x.S -gt $cur) { $out.Add("$(ConvertFrom-BigV6 $cur)-$(ConvertFrom-BigV6 ($x.S - 1))") }
        if ($x.E + 1 -gt $cur) { $cur = $x.E + 1 }
    }
    if ($cur -le $hi) { $out.Add("$(ConvertFrom-BigV6 $cur)-$(ConvertFrom-BigV6 $hi)") }
    , $out.ToArray()
}

function Update-Strict {
    if (-not $Live) { Say '[preview] would rebuild the strict-port block rule' 'Yellow'; return }
    $ports = @(Get-StrictPorts)
    $uports = @(Get-StrictUdpPorts)
    $old = @(Get-NetFirewallRule -Group $GroupStrict -ErrorAction SilentlyContinue)
    if ($ports.Count -or $uports.Count) {
        [string[]]$ranges = Get-StrictRanges        # (no @(...): the function returns ONE array)
        [string[]]$v6 = Get-V6StrictRanges
        $stamp = Get-Date -Format 'HHmmss'
        $i = 0
        foreach ($pr in @(@{ proto = 'TCP'; list = $ports }, @{ proto = 'UDP'; list = $uports })) {
            if (-not @($pr.list).Count) { continue }
            for ($off = 0; $off -lt $ranges.Count; $off += 1000) {
                [string[]]$chunk = $ranges[$off..([math]::Min($off + 999, $ranges.Count - 1))]
                $i++
                New-NetFirewallRule -DisplayName "$GroupStrict $i ($stamp)" -Group $GroupStrict -Direction Inbound -Protocol $pr.proto `
                    -LocalPort $pr.list -Action Block -RemoteAddress $chunk -Profile Any -Enabled True | Out-Null
            }
            # IPv6: every Internet address (2000::/3) except your own network's /64 and open IPv6 RDP/SSH sessions;
            # LAN link-local (fe80::) and ULA (fd00::) addresses are never blocked
            if ($v6.Count) {
                New-NetFirewallRule -DisplayName "$GroupStrict v6 $($pr.proto) ($stamp)" -Group $GroupStrict -Direction Inbound -Protocol $pr.proto `
                    -LocalPort $pr.list -Action Block -RemoteAddress $v6 -Profile Any -Enabled True | Out-Null
            }
        }
        $script:StrictSig = ($ranges -join ',') + "|$($ports -join ',')|$($uports -join ',')|$($v6 -join ',')"
        Say "strict ports TCP $(if ($ports.Count) { $ports -join ', ' } else { '-' }) UDP $(if ($uports.Count) { $uports -join ', ' } else { '-' }): open only to your whitelist, $(if (Test-StrictLanTrusted) { 'trusted LAN devices' } else { 'LAN' }) and trusted logons ($($ranges.Count) blocked IPv4 ranges + all Internet IPv6)"
    }
    if ($old.Count) { $old | Remove-NetFirewallRule }
}

function Update-StrictIfChanged {
    if (-not ((Get-StrictPorts).Count + (Get-StrictUdpPorts).Count)) { return }
    [string[]]$ranges = Get-StrictRanges
    [string[]]$v6 = Get-V6StrictRanges
    $sig = ($ranges -join ',') + "|$((Get-StrictPorts) -join ',')|$((Get-StrictUdpPorts) -join ',')|$($v6 -join ',')"
    if ($sig -ne $script:StrictSig) { Update-Strict }
}

function Invoke-Strict([string[]]$a) {
    $sub = if ($a) { $a[0] } else { 'list' }
    $vals = @($a | Select-Object -Skip 1)
    $ports = @(Get-StrictPorts)
    switch ($sub) {
        'list' {
            $up = @(Get-StrictUdpPorts)
            Say "strict ports: TCP $(if ($ports.Count) { $ports -join ', ' } else { '(none)' })   UDP $(if ($up.Count) { $up -join ', ' } else { '(none)' })   LAN: $(if (Test-StrictLanTrusted) { 'trusted devices only: ' + (@(Get-StrictLanAllow) -join ', ') } else { 'whole LAN' })"
            Say 'Only whitelisted, LAN and recently-logged-in (trusted) addresses can reach them; Internet IPv6 is blocked. Everyone else is blocked and banned. Add with: strict add 3389'
        }
        'udp' {
            $act = if ($vals) { $vals[0] } else { 'list' }
            $nums = foreach ($v in @($vals | Select-Object -Skip 1)) { $n = 0; if (-not [int]::TryParse($v, [ref]$n) -or $n -lt 1 -or $n -gt 65535) { Fail "port '$v' is not valid" }; $n }
            $up = @(Get-StrictUdpPorts)
            if ($act -in 'add', 'remove') {
                if (-not @($nums).Count) { Fail "usage: strict udp $act PORT [PORT...]" }
                if (-not (Require-Live)) { Say "[preview] would $act strict UDP ports $($nums -join ', '). Add -Apply." 'Yellow'; return }
                $Cfg['strictUdpPorts'] = if ($act -eq 'add') { @($up + $nums | Sort-Object -Unique) } else { @($up | Where-Object { $_ -notin $nums }) }
                Save-Config $Cfg; Update-Strict
            }
            Say "strict UDP ports: $(if (@(Get-StrictUdpPorts).Count) { @(Get-StrictUdpPorts) -join ', ' } else { '(none)' })"
        }
        'lan' {
            $act = if ($vals) { $vals[0] } else { 'list' }
            $allow = @(Get-StrictLanAllow)
            switch ($act) {
                'on' {
                    if (-not (Require-Live)) { Say '[preview] strict lan on: strict ports open only to the LAN devices you trust (not your whole LAN). Add -Apply.' 'Yellow'; return }
                    $me = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 3389, 22, 5985 } | ForEach-Object { $_.RemoteAddress } | Where-Object { $_ -match '^(\d{1,3}\.){3}\d{1,3}$' } | Sort-Object -Unique)
                    foreach ($ip in $me) { if ($allow -notcontains $ip) { $allow += $ip; Say "trusted your open RDP/SSH session: $ip" } }
                    $Cfg['strictLanAllow'] = @($allow); $Cfg['strictLan'] = 'trusted'; Save-Config $Cfg
                    Set-Guard 5
                    Update-Strict; Restart-WatchTask
                    Say "strict ports now open only to: your whitelist, this PC, trusted logons, Tailscale (100.64.0.0/10) and LAN devices $(if ($allow.Count) { $allow -join ', ' } else { '(none listed)' }). If everything still works: cerberus confirm"
                    Say 'If you reach this PC through a VPN (e.g. the router WireGuard server), trust that subnet too: strict lan trust 10.6.0.0/24 -Apply' 'Yellow'
                }
                'off' { if (Require-Live) { $Cfg['strictLan'] = 'all'; Save-Config $Cfg; Update-Strict; Restart-WatchTask }; Say 'strict ports: whole LAN allowed again' }
                { $_ -in 'trust', 'untrust' } {
                    $t = if ($vals.Count -gt 1) { Format-Target $vals[1] -AllowPrivate } else { $null }
                    if (-not $t) { Fail "usage: strict lan $act IP|CIDR   (e.g. 192.168.50.133)" }
                    $allow = if ($act -eq 'trust') { @($allow + $t | Sort-Object -Unique) } else { @($allow | Where-Object { $_ -ne $t }) }
                    if (Require-Live) { $Cfg['strictLanAllow'] = @($allow); Save-Config $Cfg; Update-Strict; Restart-WatchTask }
                    Say "trusted LAN devices: $(if ($allow.Count) { $allow -join ', ' } else { '(none)' })"
                }
                default { Say "strict lan: $(if (Test-StrictLanTrusted) { 'ON (trusted devices only)' } else { 'OFF (whole LAN allowed)' })   trusted: $(if ($allow.Count) { $allow -join ', ' } else { '(none)' })   usage: strict lan on|off|trust IP|untrust IP" }
            }
        }
        'add' {
            if (-not $vals) { Fail 'usage: strict add PORT [PORT...]   for example: strict add 3389 445 5985' }
            foreach ($v in $vals) { $p = 0; if (-not [int]::TryParse($v, [ref]$p) -or $p -lt 1 -or $p -gt 65535) { Fail "port '$v' is not valid" } }
            if (-not (Require-Live)) { Say '[preview] strict add whitelists your current RDP/SSH sessions, then blocks everyone else on those ports. Add -Apply.' 'Yellow'; return }
            $s = Get-State
            $peers = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 3389, 22, 5985 } | ForEach-Object { $_.RemoteAddress } | Sort-Object -Unique)
            foreach ($ip in $peers) { $t = Format-Target $ip -AllowPrivate; if ($t) { $s.whitelist = @($s.whitelist + $t | Sort-Object -Unique); Say "whitelisted your open session: $t" } }
            Save-State $s
            $Cfg['strictPorts'] = @($ports + @($vals | ForEach-Object { [int]$_ }) | Sort-Object -Unique)
            Save-Config $Cfg
            Update-Strict
            Say 'tip: whitelist your other admin IPs now (whitelist add IP). If you lock yourself out, cerberus guard 5 first gives you an automatic undo.' 'Yellow'
        }
        'remove' {
            if (-not $vals) { Fail 'usage: strict remove PORT [PORT...]' }
            $gone = @($vals | ForEach-Object { [int]$_ })
            if (Require-Live) { $Cfg['strictPorts'] = @($ports | Where-Object { $_ -notin $gone }); Save-Config $Cfg; Update-Strict }
            Say "strict ports removed: $($vals -join ', ')"
        }
        default { Fail 'strict list | add PORT.. | remove PORT.. | udp add|remove PORT.. | lan on|off|trust IP|untrust IP' }
    }
}

# ---------------------------------------------------------------- port guard: alert / block NEW listening ports
# Records the ports this PC normally exposes (the baseline). When a program starts listening on a port that is
# not in the baseline or the allow list, Cerberus alerts (console + Telegram) and, with blocking on, adds an
# inbound Block rule in the 'Cerberus-ports' group. Block rules beat allow rules, so this also stops a program
# that added its own allow rule. Nothing is ever killed. Loopback-only listeners (127.0.0.1 / ::1) are ignored.
# Dynamic ports (49152+) are tracked per program, because Windows hands those out at random.
$GroupPorts = 'Cerberus-ports'
$PortsLog = Join-Path $Dir 'ports.log'
$script:PortsAlerted = @{}

function Get-PortGuard {
    $p = @{ on = $false; block = $false; strict = $false; strictUdp = $false; baseline = @(); allow = @(); public = @(80, 443) }
    if ($Cfg.ContainsKey('portGuard') -and $Cfg.portGuard) {
        foreach ($k in 'on', 'block', 'strict', 'strictUdp') { if ($null -ne $Cfg.portGuard.$k) { $p[$k] = [bool]$Cfg.portGuard.$k } }
        if ($null -ne $Cfg.portGuard.public) { $p.public = @($Cfg.portGuard.public | ForEach-Object { [int]$_ }) }
        foreach ($k in 'baseline', 'allow') { if ($Cfg.portGuard.$k) { $p[$k] = @($Cfg.portGuard.$k | ForEach-Object { [string]$_ }) } }
    }
    $p
}
function Save-PortGuard($p) { $Cfg['portGuard'] = $p; Save-Config $Cfg }

function Get-PortKey([string]$proto, [string]$path, [int]$port) {
    '{0}|{1}|{2}' -f $proto, $path.ToLowerInvariant(), $(if ($port -ge 49152) { 'dyn' } else { "$port" })
}

$script:ProcCache = @{}
$script:ProcCacheAt = Get-Date
function Get-ProcInfo([int]$procId) {
    # program name + path for a PID, cached (cleared every 10 min so reused PIDs are looked up again)
    if (((Get-Date) - $script:ProcCacheAt).TotalMinutes -ge 10) { $script:ProcCache = @{}; $script:ProcCacheAt = Get-Date }
    if ($script:ProcCache.ContainsKey($procId)) { return $script:ProcCache[$procId] }
    $name = '?'; $path = 'unknown'
    if ($procId -eq 4) { $name = 'System'; $path = 'System' }
    else {
        try { $gp = Get-Process -Id $procId -ErrorAction Stop; $name = $gp.ProcessName + '.exe'; if ($gp.Path) { $path = $gp.Path } } catch { }
        if ($path -eq 'unknown') {
            try { $c = Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction Stop; if ($c) { $name = $c.Name; if ($c.ExecutablePath) { $path = $c.ExecutablePath } } } catch { }
        }
    }
    $info = [pscustomobject]@{ Name = $name; Path = $path }
    $script:ProcCache[$procId] = $info
    $info
}

function Get-ExposedListeners {
    $raw = @()
    $raw += Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Proto = 'TCP'; Addr = $_.LocalAddress; Port = [int]$_.LocalPort; ProcId = [int]$_.OwningProcess } }
    $raw += Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Proto = 'UDP'; Addr = $_.LocalAddress; Port = [int]$_.LocalPort; ProcId = [int]$_.OwningProcess } }
    $trip = @((Get-Tripwire).ports)
    foreach ($l in $raw) {
        if ($l.Addr -match '^127\.' -or $l.Addr -eq '::1') { continue }
        if ($l.Proto -eq 'TCP' -and $trip -contains $l.Port) { continue }   # Cerberus's own tripwire listeners
        $pi = Get-ProcInfo $l.ProcId
        [pscustomobject]@{ Proto = $l.Proto; Addr = $l.Addr; Port = $l.Port; ProcId = $l.ProcId; Name = $pi.Name; Path = $pi.Path; Key = (Get-PortKey $l.Proto $pi.Path $l.Port) }
    }
}

function Get-UnexpectedListeners($pg) {
    $known = @{}
    foreach ($k in @($pg.baseline) + @($pg.allow)) { $known[$k] = $true }
    @(Get-ExposedListeners | Where-Object { -not $known.ContainsKey($_.Key) } | Sort-Object Key -Unique)
}

function Block-Listener($l) {
    $portTxt = if ($l.Port -ge 49152) { 'dyn' } else { $l.Port }
    $name = "$GroupPorts $($l.Proto) $portTxt $($l.Name)"
    if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) { return $false }
    $r = @{ DisplayName = $name; Group = $GroupPorts; Direction = 'Inbound'; Action = 'Block'; Profile = 'Any'; Enabled = 'True'
             Description = "Cerberus port guard $(Get-Date -Format s): $($l.Path)" }
    if ($l.Port -lt 49152) { $r.Protocol = $l.Proto; $r.LocalPort = $l.Port }
    if ($l.Path -notin 'System', 'unknown') { $r.Program = $l.Path }
    if (-not $r.ContainsKey('LocalPort') -and -not $r.ContainsKey('Program')) { return $false }
    New-NetFirewallRule @r | Out-Null
    $true
}

function Lock-StrictPort([int]$port, [switch]$Udp) {
    # put one port under the strict rule: only whitelist / LAN / trusted logons may connect
    $script:Cfg = Get-Config                      # the watch task's copy may be old: never save stale settings over newer ones
    $key = if ($Udp) { 'strictUdpPorts' } else { 'strictPorts' }
    $ports = @(if ($Udp) { Get-StrictUdpPorts } else { Get-StrictPorts })     # @() outside the if: one port must stay an array
    if ($ports -contains $port) { return 'already strict' }
    $script:Cfg[$key] = @($ports + $port | Sort-Object -Unique)
    Save-Config $script:Cfg
    Update-Strict
    "locked to whitelist/LAN (strict $(if ($Udp) { 'UDP ' })port)"
}

function Get-PortGuardMode($pg) { if ($pg.block) { 'ALERT + BLOCK' } elseif ($pg.strict) { "ALERT + STRICT (new $(if ($pg.strictUdp) { 'TCP+UDP' } else { 'TCP' }) ports: whitelist/LAN only)" } else { 'alert only' } }

function Check-NewPorts {
    $pg = Get-PortGuard
    if (-not $pg.on -or -not @($pg.baseline).Count) { return }
    foreach ($l in (Get-UnexpectedListeners $pg)) {
        if ($script:PortsAlerted.ContainsKey($l.Key)) { continue }
        $script:PortsAlerted[$l.Key] = Get-Date
        $msg = "NEW open port: $($l.Proto) $($l.Addr):$($l.Port)  $($l.Name) (PID $($l.ProcId))  $($l.Path)"
        $blocked = $false
        if ($pg.block -and $Live) { try { $blocked = Block-Listener $l } catch { $msg += "  (block failed: $($_.Exception.Message))" } }
        elseif ($pg.strict -and $Live -and $l.Port -lt 49152 -and @($pg.public) -notcontains $l.Port -and ($l.Proto -eq 'TCP' -or ($pg.strictUdp -and $l.Port -notin 53, 67, 68, 123, 137, 138, 500, 1900, 3702, 4500, 5353, 5355))) {
            try { $msg += "  -> $(Lock-StrictPort $l.Port -Udp:($l.Proto -eq 'UDP'))" } catch { $msg += "  (strict failed: $($_.Exception.Message))" }
        }
        if ($blocked) { $msg += '  -> inbound BLOCKED' }
        Add-Content -Path $PortsLog -Value ("{0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg)
        Say $msg 'Yellow'
        [void](Send-Telegram "[Cerberus] $msg on $env:COMPUTERNAME")
    }
}

function Invoke-Ports([string[]]$a) {
    $sub = if ($a) { $a[0] } else { 'status' }
    $pg = Get-PortGuard
    switch ($sub) {
        'status' {
            Say "port guard: $(if ($pg.on) { 'ON' } else { 'OFF' }), mode: $(Get-PortGuardMode $pg), baseline: $(@($pg.baseline).Count) listeners, allowed: $(@($pg.allow).Count), public (never auto-strict): $(@($pg.public) -join ', ')"
            if (-not @($pg.baseline).Count) { Say 'no baseline yet: run  ports baseline -Apply  while your PC is in its normal state' 'Yellow'; return }
            $new = @(Get-UnexpectedListeners $pg)
            if ($new.Count) { Say 'unexpected listeners right now:' 'Yellow'; $new | Format-Table Proto, Addr, Port, Name, Path -AutoSize | Out-String | Write-Host }
            else { Say 'no unexpected listeners' }
            $rules = @(Get-NetFirewallRule -Group $GroupPorts -ErrorAction SilentlyContinue)
            if ($rules.Count) { Say "blocked by port guard: $($rules.Count) rule(s)"; $rules | ForEach-Object { '  ' + $_.DisplayName } }
        }
        'list' { Get-ExposedListeners | Sort-Object Port | Format-Table Proto, Addr, Port, Name, Path -AutoSize }
        'baseline' {
            $cur = @(Get-ExposedListeners)
            $cur | Sort-Object Port | Format-Table Proto, Addr, Port, Name, Path -AutoSize | Out-String | Write-Host
            if (-not (Require-Live)) { Say "[preview] would save these $($cur.Count) listeners as your trusted baseline. Add -Apply." 'Yellow'; return }
            $pg.baseline = @($cur | ForEach-Object { $_.Key } | Sort-Object -Unique)
            Save-PortGuard $pg
            Say "baseline saved: $(@($pg.baseline).Count) listeners. Turn alerts on with: ports on -Apply"
        }
        'on' {
            if (-not @($pg.baseline).Count) { Fail 'take a baseline first: ports baseline -Apply' }
            if (Require-Live) { $pg.on = $true; Save-PortGuard $pg; Restart-WatchTask }
            Say 'port guard: ON (alert only until you run: ports block -Apply)'
        }
        'off' { if (Require-Live) { $pg.on = $false; Save-PortGuard $pg; Restart-WatchTask }; Say 'port guard: OFF (existing block rules kept; ports unblock all -Apply removes them)' }
        'block' { if (Require-Live) { $pg.block = $true; $pg.strict = $false; Save-PortGuard $pg; Restart-WatchTask }; Say 'port guard mode: ALERT + BLOCK (new ports blocked for everyone)' }
        'strict' { if (Require-Live) { $pg.block = $false; $pg.strict = $true; Save-PortGuard $pg; Restart-WatchTask }; Say 'port guard mode: ALERT + STRICT (new TCP ports open only to your whitelist, LAN and trusted logons)' }
        'alert' { if (Require-Live) { $pg.block = $false; $pg.strict = $false; Save-PortGuard $pg; Restart-WatchTask }; Say 'port guard mode: alert only' }
        'strictudp' {
            if ($a.Count -lt 2 -or $a[1] -notin 'on', 'off') { Fail 'usage: ports strictudp on|off   (strict mode also locks new fixed UDP ports)' }
            if (Require-Live) { $pg.strictUdp = ($a[1] -eq 'on'); Save-PortGuard $pg; Restart-WatchTask }
            Say "new UDP ports: $(if ($a[1] -eq 'on') { 'locked to whitelist/LAN in strict mode (ports 49152+ and public ports only alert)' } else { 'only reported' })"
        }
        'audit' { Show-PortAudit $pg }
        'public' {
            if ($a.Count -lt 3 -or $a[1] -notin 'add', 'remove') { Fail 'usage: ports public add|remove PORT [PORT...]   (public ports only alert, they are never auto-strict)' }
            $nums = foreach ($v in @($a | Select-Object -Skip 2)) { $n = 0; if (-not [int]::TryParse($v, [ref]$n) -or $n -lt 1 -or $n -gt 65535) { Fail "port '$v' is not valid" }; $n }
            $pg.public = if ($a[1] -eq 'add') { @(@($pg.public) + $nums | Sort-Object -Unique) } else { @($pg.public | Where-Object { $_ -notin $nums }) }
            if (Require-Live) { Save-PortGuard $pg; Restart-WatchTask }
            Say "public ports: $(if (@($pg.public).Count) { @($pg.public) -join ', ' } else { 'none' })"
        }
        'allow' {
            if ($a.Count -lt 2) { Fail 'usage: ports allow PORT [PROGRAM-PATH|System] [TCP|UDP]   (see: ports status)' }
            $port = 0; if (-not [int]::TryParse($a[1], [ref]$port) -or $port -lt 1 -or $port -gt 65535) { Fail "port '$($a[1])' is not valid" }
            $proto = if ($a.Count -ge 4) { $a[3].ToUpper() } else { 'TCP' }
            $prog = if ($a.Count -ge 3) { $a[2] } else {
                $m = @(Get-ExposedListeners | Where-Object { $_.Port -eq $port -and $_.Proto -eq $proto })
                if (-not $m.Count) { Fail "nothing is listening on $proto $port right now: give the program path too" }
                $m[0].Path
            }
            $key = Get-PortKey $proto $prog $port
            if (Require-Live) {
                $pg.allow = @(@($pg.allow) + $key | Sort-Object -Unique); Save-PortGuard $pg
                Get-NetFirewallRule -Group $GroupPorts -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match " $port " } | Remove-NetFirewallRule
            }
            Say "allowed: $proto $port $prog"
        }
        'unblock' {
            $rules = @(Get-NetFirewallRule -Group $GroupPorts -ErrorAction SilentlyContinue)
            if ($a.Count -ge 2 -and $a[1] -ne 'all') { $rules = @($rules | Where-Object { $_.DisplayName -match " $($a[1]) " }) }
            if (-not (Require-Live)) { Say "[preview] would remove $($rules.Count) port guard rule(s). Add -Apply." 'Yellow'; return }
            $rules | Remove-NetFirewallRule
            Say "removed $($rules.Count) port guard rule(s)"
        }
        'hits' { if (Test-Path $PortsLog) { Get-Content $PortsLog -Tail 20 } else { Say '(no new ports seen yet)' } }
        default { Fail 'ports status | list | audit | baseline | on | off | alert | strict | strictudp on|off | block | public add|remove PORT | allow PORT [PROGRAM] [TCP|UDP] | unblock PORT|all | hits' }
    }
}

# ---------------------------------------------------------------- program trust check (signature + folder), port audit
$script:RiskCache = @{}

function Get-PathRisk([string]$path) {
    # -> @{ risk = @(...); publisher = '...'; high = $true only when the program is not validly signed }
    if ($script:RiskCache.ContainsKey($path)) { return $script:RiskCache[$path] }
    $risk = @(); $pub = ''; $high = $false
    if ($path -in 'System', 'unknown', '') { $r = @{ risk = @(); publisher = $(if ($path -eq 'System') { 'Windows kernel' } else { '' }); high = $false }; $script:RiskCache[$path] = $r; return $r }
    $lp = $path.ToLowerInvariant()
    if ($lp -match '\\program files\\windowsapps\\') {     # Microsoft Store app: the package is signed, not each file
        $r = @{ risk = @(); publisher = 'Microsoft Store app'; high = $false }; $script:RiskCache[$path] = $r; return $r
    }
    if ($lp -match '\\appdata\\local\\temp\\|\\windows\\temp\\|\\downloads\\|\\users\\public\\|\\\$recycle\.bin\\') { $risk += 'runs from a temp/downloads folder' }
    elseif ($lp -match '\\appdata\\|\\programdata\\') { $risk += 'runs from AppData/ProgramData' }
    try {
        $sig = Get-AuthenticodeSignature -FilePath $path -ErrorAction Stop
        if ($sig.SignerCertificate) { $pub = $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) }
        if ([string]$sig.Status -ne 'Valid') { $risk += "NOT SIGNED ($($sig.Status))"; $high = $true }
    } catch { $risk += 'signature could not be read'; $high = $true }
    $r = @{ risk = $risk; publisher = $pub; high = $high }
    if ($script:RiskCache.Count -gt 2000) { $script:RiskCache = @{} }
    $script:RiskCache[$path] = $r
    $r
}

function Show-PortAudit($pg) {
    # every listening port: which program, signed by whom, odd location, in the baseline or not
    $known = @{}
    foreach ($k in @($pg.baseline) + @($pg.allow)) { $known[$k] = $true }
    $rows = foreach ($l in (Get-ExposedListeners | Sort-Object Key -Unique | Sort-Object Proto, Port)) {
        $r = Get-PathRisk $l.Path
        $flag = @($r.risk)
        if (-not $known.ContainsKey($l.Key)) { $flag += 'not in baseline' }
        [pscustomobject]@{ Proto = $l.Proto; Port = $l.Port; Program = $l.Name; Signer = $(if ($r.publisher) { $r.publisher } else { '-' }); Check = $(if ($flag.Count) { $flag -join '; ' } else { 'ok' }); Path = $l.Path }
    }
    $rows | Format-Table Proto, Port, Program, Signer, Check -AutoSize | Out-String -Width 220 | Write-Host
    $bad = @($rows | Where-Object { $_.Check -match 'NOT SIGNED|temp/downloads|could not be read' })
    if ($bad.Count) { Say "$($bad.Count) listener(s) need a look:" 'Yellow'; $bad | ForEach-Object { Say "  $($_.Proto) $($_.Port)  $($_.Path)  -> $($_.Check)" 'Yellow' } }
    else { Say 'audit: every listening program is signed and runs from a normal location' }
}

# ---------------------------------------------------------------- outbound guard: NEW programs talking to the Internet
# Learns which programs normally connect out. A program that connects to an Internet address for the first time
# raises an alert (console, outbound.log, Telegram) with its signer and location. In block mode, a new program that
# is unsigned also gets an outbound Block rule (group Cerberus-outguard) until
# you approve it. Only UNSIGNED programs are ever blocked; signed ones (also in Temp/Downloads) are only reported.
# Updates do not count as new: version numbers in the path are ignored. Nothing is ever killed.
$GroupOut = 'Cerberus-outguard'
$OutLog = Join-Path $Dir 'outbound.log'
$script:OutAlerted = @{}

function Get-OutKey([string]$path) {
    # program identity that survives updates: version folders (app-1.0.9, 131.0.6778.86, _26.1123.1_) become *
    $k = $path.ToLowerInvariant()
    $k = [regex]::Replace($k, '\\(app-)?\d+(\.\d+){1,3}\\', '\*\')
    [regex]::Replace($k, '_\d+(\.\d+){1,3}_', '_*_')
}
function Get-OutRuleName([string]$path) {
    $sha = [System.Security.Cryptography.SHA1]::Create()
    $h = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($path.ToLowerInvariant())))) -replace '-', ''
    "$GroupOut $(Split-Path $path -Leaf) $($h.Substring(0, 8))"
}

function Get-OutGuard {
    $o = @{ on = $false; block = $false; known = @(); allow = @(); blocked = @(); learnUntil = [long]0 }
    if ($Cfg.ContainsKey('outGuard') -and $Cfg.outGuard) {
        foreach ($k in 'on', 'block') { if ($null -ne $Cfg.outGuard.$k) { $o[$k] = [bool]$Cfg.outGuard.$k } }
        if ($Cfg.outGuard.blocked) { $o.blocked = @($Cfg.outGuard.blocked | ForEach-Object { [string]$_ }) }
        foreach ($k in 'known', 'allow') { if ($Cfg.outGuard.$k) { $o[$k] = @($Cfg.outGuard.$k | ForEach-Object { ([string]$_).ToLowerInvariant() }) } }
        if ($Cfg.outGuard.learnUntil) { $o.learnUntil = [long]$Cfg.outGuard.learnUntil }
    }
    $o
}
function Save-OutGuard($o) { $Cfg['outGuard'] = $o; Save-Config $Cfg }

function Add-OutKnown([string[]]$paths) {
    # the watch task adds programs: always on top of the newest config, so CLI changes are never lost
    $script:Cfg = Get-Config
    $o = Get-OutGuard
    $o.known = @(@($o.known) + @($paths | ForEach-Object { Get-OutKey $_ }) | Sort-Object -Unique)
    Save-OutGuard $o
}

function Test-PublicRemote([string]$ip) {
    if ($ip -like '::ffff:*') { $ip = $ip.Substring(7) }
    if ($ip -match '^(\d{1,3}\.){3}\d{1,3}$') { return [bool](Format-Target $ip) }          # null for private / loopback / link-local
    $l = $ip.ToLowerInvariant()
    -not ($l -eq '::' -or $l -eq '::1' -or $l -like 'fe80:*' -or $l -like 'fc*' -or $l -like 'fd*' -or $l -like 'ff*')
}

function Get-OutboundPrograms {
    # path -> @{ info; remote } for every program with an outgoing connection to a public address right now
    $listen = @{}
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $listen["$($_.LocalAddress)|$($_.LocalPort)"] = $true }
    $out = @{}
    foreach ($c in @(Get-NetTCPConnection -State Established, SynSent -ErrorAction SilentlyContinue)) {
        $lp = $c.LocalPort
        if ($listen.ContainsKey("$($c.LocalAddress)|$lp") -or $listen.ContainsKey("0.0.0.0|$lp") -or $listen.ContainsKey("::|$lp")) { continue }   # inbound
        $ip = [string]$c.RemoteAddress
        if (-not (Test-PublicRemote $ip)) { continue }
        $pi = Get-ProcInfo ([int]$c.OwningProcess)
        if ($pi.Path -in 'System', 'unknown') { continue }
        $key = Get-OutKey $pi.Path
        if (-not $out.ContainsKey($key)) { $out[$key] = @{ info = $pi; remote = "${ip}:$($c.RemotePort)" } }
    }
    $out
}

function Block-OutProgram([string]$path, [switch]$NoSave) {
    $name = Get-OutRuleName $path                 # one rule per full path (two setup.exe files are two rules)
    if (-not (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $name -Group $GroupOut -Direction Outbound -Program $path -Action Block -Profile Any -Enabled True `
            -Description "Cerberus outbound guard $(Get-Date -Format s): new unsigned program $path" | Out-Null
    }
    if (-not $NoSave) {                           # remembered, so panic / disable / enable bring the block back
        $script:Cfg = Get-Config; $o = Get-OutGuard
        $o.blocked = @(@($o.blocked) + $path | Sort-Object -Unique); Save-OutGuard $o
    }
}
function Restore-OutBlocks {
    if (-not $Live) { return }
    foreach ($b in @((Get-OutGuard).blocked)) { if ($b) { try { Block-OutProgram $b -NoSave } catch { } } }
}

function Check-Outbound {
    $og = Get-OutGuard
    if (-not $og.on) { return }
    $known = @{}
    foreach ($k in @($og.known) + @($og.allow)) { $known[(Get-OutKey $k)] = $true }
    $new = @{}
    $now = Get-OutboundPrograms
    foreach ($k in @($now.Keys)) {
        $pth = $now[$k].info.Path
        $isKnown = $known.ContainsKey($k)
        # an update path (versions ignored) only counts as the known program when this file is signed too
        if ($isKnown -and $k -ne $pth.ToLowerInvariant() -and (Get-PathRisk $pth).high -and -not $known.ContainsKey($pth.ToLowerInvariant())) { $isKnown = $false }
        if (-not $isKnown) { $new[$k] = $now[$k] }
    }
    if (-not $new.Count) { return }
    if ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -lt $og.learnUntil) { Add-OutKnown @($new.Values | ForEach-Object { $_.info.Path }); return }   # learning
    foreach ($k in @($new.Keys)) {
        if ($script:OutAlerted.ContainsKey($k)) { continue }
        $script:OutAlerted[$k] = Get-Date
        $x = $new[$k]; $r = Get-PathRisk $x.info.Path
        $msg = "NEW program talking to the Internet: $($x.info.Name) -> $($x.remote)  $($x.info.Path)"
        $msg += $(if ($r.publisher) { "  [signed: $($r.publisher)]" } else { '  [no signature]' })
        if (@($r.risk).Count) { $msg += "  RISK: $(@($r.risk) -join ', ')" }
        if ($og.block -and $Live -and $r.high) {
            try { Block-OutProgram $x.info.Path; $msg += '  -> outbound BLOCKED (approve with: outguard allow "PATH")' } catch { $msg += "  (block failed: $($_.Exception.Message))" }
        }
        try { Add-Content -Path $OutLog -Value ("{0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg) } catch { }
        Say $msg $(if ($r.high) { 'Red' } else { 'Yellow' })
        [void](Send-Telegram "[Cerberus] $msg on $env:COMPUTERNAME")
    }
    Add-OutKnown @($new.Values | ForEach-Object { $_.info.Path })   # alert once per program; blocked ones stay blocked until 'outguard allow'
}

function Invoke-Outguard([string[]]$a) {
    $sub = if ($a) { $a[0] } else { 'status' }
    $og = Get-OutGuard
    switch ($sub) {
        'status' {
            $learn = $og.learnUntil - [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            Say "outbound guard: $(if ($og.on) { 'ON' } else { 'OFF' }), mode: $(if ($og.block) { 'ALERT + BLOCK risky new programs' } else { 'alert only' }), known programs: $(@($og.known).Count), approved: $(@($og.allow).Count)$(if ($learn -gt 0) { ", learning for $([math]::Ceiling($learn / 60)) more min" })"
            $rules = @(Get-NetFirewallRule -Group $GroupOut -ErrorAction SilentlyContinue)
            if ($rules.Count) { Say "blocked by outbound guard: $($rules.Count)"; $rules | ForEach-Object { '  ' + $_.DisplayName } }
            if (-not $og.on) { Say 'turn it on with: outguard on -Apply   (learns your normal programs for 60 minutes first)' 'Yellow' }
        }
        'list' {
            $now = Get-OutboundPrograms
            $rows = foreach ($k in @($now.Keys)) {
                $x = $now[$k]; $r = Get-PathRisk $x.info.Path
                [pscustomobject]@{ Program = $x.info.Name; Known = $(if (@(@($og.known) + @($og.allow) | ForEach-Object { Get-OutKey $_ }) -contains $k) { 'yes' } else { 'NEW' }); Signer = $(if ($r.publisher) { $r.publisher } else { '-' }); Risk = $(if (@($r.risk).Count) { @($r.risk) -join '; ' } else { 'ok' }); Remote = $x.remote }
            }
            $rows | Sort-Object Known, Program | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
        }
        { $_ -in 'on', 'learn' } {
            $mins = 60; if ($a.Count -gt 1) { $m2 = 0; if ([int]::TryParse($a[1], [ref]$m2) -and $m2 -gt 0) { $mins = $m2 } }
            if (-not (Require-Live)) { Say "[preview] outguard $sub would learn your normal programs for $mins min, then alert on new ones. Add -Apply." 'Yellow'; return }
            $og.on = $true
            $og.known = @(@($og.known) + @((Get-OutboundPrograms).Keys) | Sort-Object -Unique)      # keys are already Get-OutKey form
            $og.learnUntil = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 60 * $mins
            Save-OutGuard $og; Restart-WatchTask
            Say "outbound guard: ON. Learning your normal programs for $mins min (open the apps you use), then every NEW program that talks to the Internet is reported."
        }
        'off' { if (Require-Live) { $og.on = $false; Save-OutGuard $og; Restart-WatchTask }; Say 'outbound guard: OFF (existing block rules kept; outguard unblock all -Apply removes them)' }
        'block' { if (Require-Live) { $og.block = $true; Save-OutGuard $og; Restart-WatchTask }; Say 'outbound guard mode: ALERT + BLOCK (new unsigned or temp-folder programs are cut off until you approve them)' }
        'alert' { if (Require-Live) { $og.block = $false; Save-OutGuard $og; Restart-WatchTask }; Say 'outbound guard mode: alert only' }
        { $_ -in 'allow', 'unblock' } {
            if ($a.Count -lt 2) { Fail "usage: outguard $sub `"C:\path\program.exe`"   (or: outguard unblock all)" }
            $rules = @(Get-NetFirewallRule -Group $GroupOut -ErrorAction SilentlyContinue)
            if ($a[1] -ne 'all') { $rn = Get-OutRuleName $a[1]; $rules = @($rules | Where-Object { $_.DisplayName -eq $rn }) }
            if (-not (Require-Live)) { Say "[preview] would $sub $($a[1]) ($($rules.Count) rule(s)). Add -Apply." 'Yellow'; return }
            $rules | Remove-NetFirewallRule
            $og.blocked = if ($a[1] -eq 'all') { @() } else { @(@($og.blocked) | Where-Object { $_ -ne $a[1] }) }
            if ($sub -eq 'allow' -and $a[1] -ne 'all') { $og.allow = @(@($og.allow) + (Get-OutKey $a[1]) | Sort-Object -Unique) }
            Save-OutGuard $og; Restart-WatchTask
            Say "$sub $($a[1]): removed $($rules.Count) block rule(s)"
        }
        'hits' { if (Test-Path $OutLog) { Get-Content $OutLog -Tail 20 } else { Say '(no new programs seen yet)' } }
        default { Fail 'outguard status | list | on [MINUTES] | learn [MINUTES] | off | alert | block | allow "PATH" | unblock "PATH"|all | hits' }
    }
}

# ---------------------------------------------------------------- DNS blocker (hosts file)
# Blocks ad, tracker, malware and phishing domains for the whole PC by writing them into the Windows hosts file,
# between two marker lines. Everything outside the markers is yours and is never changed. The original hosts file
# is backed up once (dns\hosts.original). 'dns off', panic, disable and uninstall take the block out again.
$HostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$DnsDir = Join-Path $Dir 'dns'
$DnsCache = Join-Path $DnsDir 'blocklist.txt'
$DnsAllowFile = Join-Path $DnsDir 'allow.txt'
$DnsBlockFile = Join-Path $DnsDir 'block.txt'
$HostsBegin = '# >>> Cerberus DNS blocker: managed by "cerberus dns", do not edit between these lines >>>'
$HostsEnd = '# <<< Cerberus DNS blocker <<<'
$DefaultDnsLists = @(
    'https://urlhaus.abuse.ch/downloads/hostfile/',
    'https://raw.githubusercontent.com/blocklistproject/Lists/master/ransomware.txt',
    'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
    'https://raw.githubusercontent.com/blocklistproject/Lists/master/phishing.txt'
)
# Never blocked (with all their subdomains): Windows Update, Defender and sign-in need them, Defender flags hosts
# files that block them, and the feed sources must stay reachable for updates.
$DnsNeverBlock = 'microsoft.com', 'windowsupdate.com', 'windows.com', 'windows.net', 'live.com', 'microsoftonline.com',
                 'office.com', 'office.net', 'msftconnecttest.com', 'msftncsi.com', 'msauth.net', 'digicert.com',
                 'github.com', 'githubusercontent.com', 'abuse.ch', 'spamhaus.org', 'ipverse.net', 'cloudflare.com'

function Get-DnsCfg {
    $d = @{ on = $false; max = 80000; lists = $DefaultDnsLists }
    if ($Cfg.ContainsKey('dns') -and $Cfg.dns) {
        if ($null -ne $Cfg.dns.on) { $d.on = [bool]$Cfg.dns.on }
        if ($Cfg.dns.max) { $d.max = [int]$Cfg.dns.max }
        if ($Cfg.dns.lists) { $d.lists = @($Cfg.dns.lists | ForEach-Object { [string]$_ }) }
    }
    $d
}
function Save-DnsCfg($d) { $Cfg['dns'] = $d; Save-Config $Cfg }

function Read-DomainFile([string]$file) {
    # returns the domains one by one: always call it as @(Read-DomainFile ...)
    if (-not (Test-Path $file)) { return }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($l in [IO.File]::ReadAllLines($file)) { $t = $l.Trim().ToLowerInvariant(); if ($t -and -not $t.StartsWith('#')) { $out.Add($t) } }
    $out.ToArray()
}

function Test-ValidDomain([string]$d) { $d -match '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' -and $d -notmatch '^[\d.]+$' }

function Test-UnderSet([string]$d, $set) {
    # true when $d or any parent domain of it is in $set (ads.example.com is under example.com)
    $x = $d
    while ($true) {
        if ($set.Contains($x)) { return $true }
        $i = $x.IndexOf('.')
        if ($i -lt 0) { return $false }
        $x = $x.Substring($i + 1)
    }
}

function Get-DnsNeverSet {
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($n in @($DnsNeverBlock) + @(Read-DomainFile $DnsAllowFile)) { [void]$set.Add($n) }
    , $set
}

function Test-HostsBlock { (Test-Path $HostsFile) -and [bool](Select-String -Path $HostsFile -SimpleMatch $HostsBegin -Quiet) }

function Get-HostsOwnLines {
    # the hosts file without the Cerberus block: your own entries
    if (-not (Test-Path $HostsFile)) { return , @() }
    $keep = New-Object System.Collections.Generic.List[string]
    $inside = $false
    foreach ($ln in [IO.File]::ReadAllLines($HostsFile)) {
        $t = $ln.Trim()
        if ($t -eq $HostsBegin) { $inside = $true; continue }
        if ($t -eq $HostsEnd) { $inside = $false; continue }
        # inside the block only Cerberus lines are dropped: if the end marker went missing, your own lines after it survive
        if ($inside -and ($t -match '^0\.0\.0\.0(\s+\S+)+$' -or $t -eq '')) { continue }
        $inside = $false
        $keep.Add($ln)
    }
    , $keep.ToArray()
}

function Write-HostsBlock([string[]]$domains) {
    if (-not $Live) { Say "[preview] would write $(@($domains).Count) blocked domains into $HostsFile" 'Yellow'; return }
    New-Item -ItemType Directory -Force -Path $DnsDir | Out-Null
    $backup = Join-Path $DnsDir 'hosts.original'
    if ((Test-Path $HostsFile) -and -not (Test-Path $backup)) { Copy-Item -Path $HostsFile -Destination $backup }
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($ln in (Get-HostsOwnLines)) { $lines.Add($ln) }
    while ($lines.Count -and -not $lines[$lines.Count - 1].Trim()) { $lines.RemoveAt($lines.Count - 1) }
    if (@($domains).Count) {
        $lines.Add('')
        $lines.Add($HostsBegin)
        foreach ($d in $domains) { $lines.Add("0.0.0.0 $d") }   # one per line: Windows treats extra names on a line as aliases of the first
        $lines.Add($HostsEnd)
    }
    $text = ($lines -join "`r`n") + "`r`n"
    if ((Test-Path $HostsFile) -and ([IO.File]::ReadAllText($HostsFile) -eq $text)) { return }   # unchanged: no write, no cache flush
    # crash-safe: write a temp file next to hosts, then swap it in (the previous hosts is kept as hosts.cerberus-prev)
    $etc = Split-Path $HostsFile
    $tmp = Join-Path $etc 'hosts.cerberus-new'
    $prev = Join-Path $etc 'hosts.cerberus-prev'
    [IO.File]::WriteAllText($tmp, $text, (New-Object System.Text.UTF8Encoding($false)))
    for ($i = 1; $i -le 5; $i++) {
        try {
            if (Test-Path $HostsFile) { [IO.File]::Replace($tmp, $HostsFile, $prev) } else { [IO.File]::Move($tmp, $HostsFile) }
            break
        } catch {
            if ($i -eq 5) { Remove-Item $tmp -ErrorAction SilentlyContinue; throw "cannot write the hosts file (antivirus lock?): $($_.Exception.Message)" }
            Start-Sleep -Milliseconds 700
        }
    }
    & ipconfig.exe /flushdns | Out-Null
}

function Remove-HostsBlock { if ($Live -and (Test-HostsBlock)) { Write-HostsBlock @(); Say 'DNS blocker: taken out of the hosts file' } }

function Build-DnsList($d) {
    # download the lists, keep valid unique domains, drop the never-block ones; returns the domains (no write)
    $never = Get-DnsNeverSet
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $out = New-Object 'System.Collections.Generic.List[string]'
    $rx = [regex]'^(?:(?:0\.0\.0\.0|127\.0\.0\.1)\s+)?([a-z0-9][a-z0-9._-]*\.[a-z0-9-]+)\s*(?:#.*)?$'
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    $ProgressPreference = 'SilentlyContinue'            # the progress bar makes big downloads very slow in PowerShell 5.1
    foreach ($u in @($d.lists)) {
        try {
            $text = (Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 120 -UserAgent 'cerberus-win').Content
            if ($text -is [byte[]]) { $text = [Text.Encoding]::UTF8.GetString($text) }
        } catch { Say "dns: could not fetch $u" 'Yellow'; continue }
        $n = 0
        foreach ($line in $text.Split("`n")) {
            $m = $rx.Match($line.Trim().ToLowerInvariant())
            if (-not $m.Success) { continue }
            $dom = $m.Groups[1].Value.TrimEnd('.')
            if ($dom -match '^[\d.]+$' -or $dom -match '^(localhost|local)(\.|$)' -or $seen.Contains($dom)) { continue }
            if (Test-UnderSet $dom $never) { continue }
            [void]$seen.Add($dom); $out.Add($dom); $n++
        }
        Say "dns list: $n domains from $u"
    }
    $out.ToArray()                                       # one by one: the caller collects them with @(...)
}

function Apply-DnsBlocker {
    # (re)write the hosts block from the cached download + your own blocks, minus your allow list
    $d = Get-DnsCfg
    $never = Get-DnsNeverSet
    $doms = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($x in @(Read-DomainFile $DnsBlockFile)) { if ($seen.Add($x)) { $doms.Add($x) } }    # your own blocks always win
    foreach ($x in @(Read-DomainFile $DnsCache)) {
        if ($doms.Count -ge $d.max) { break }
        if (-not $seen.Add($x) -or (Test-UnderSet $x $never)) { continue }
        $doms.Add($x)
    }
    Write-HostsBlock $doms.ToArray()
    $doms.Count
}

function Update-DnsBlocker([switch]$Force) {
    $d = Get-DnsCfg
    if (-not $d.on) { return }
    if (($Cfg.ContainsKey('panic') -and $Cfg.panic) -or ($Cfg.ContainsKey('disabled') -and $Cfg.disabled)) { Say 'DNS blocker: paused (Cerberus is disabled / in panic mode)' 'Yellow'; return }
    $age = if (Test-Path $DnsCache) { ((Get-Date) - (Get-Item $DnsCache).LastWriteTime).TotalHours } else { 999 }
    if ($Force -or $age -gt 20) {
        $list = @(Build-DnsList $d)
        if ($list.Count -lt 1000) { Say "dns: the lists returned only $($list.Count) domains (no Internet?): keeping the old list" 'Yellow' }
        elseif ($Live) { New-Item -ItemType Directory -Force -Path $DnsDir | Out-Null; [IO.File]::WriteAllLines($DnsCache, [string[]]$list, (New-Object System.Text.ASCIIEncoding)) }
    }
    if ((Test-Path $DnsCache) -or (Test-Path $DnsBlockFile)) { $n = Apply-DnsBlocker; Say "DNS blocker: $n domains blocked" }
}

function Test-DnsBlocked([string]$name) {
    # blocked = the name gives no usable address: only 0.0.0.0 / ::, or Windows answers "no data" / "not found"
    try { $ips = @([System.Net.Dns]::GetHostAddresses($name) | ForEach-Object { $_.ToString() }) }
    catch {
        $se = $_.Exception.InnerException
        if ($se -is [System.Net.Sockets.SocketException] -and $se.SocketErrorCode -in 'NoData', 'HostNotFound') { return $true }
        return $false                                     # no network / timeout: cannot tell
    }
    -not @($ips | Where-Object { $_ -notin '0.0.0.0', '::' }).Count
}

function Invoke-Dns([string[]]$a) {
    $sub = if ($a) { $a[0] } else { 'status' }
    $val = if ($a.Count -gt 1) { $a[1].Trim().ToLowerInvariant() } else { '' }
    $d = Get-DnsCfg
    switch ($sub) {
        'status' {
            $n = @(Read-DomainFile $DnsCache).Count
            Say "DNS blocker: $(if ($d.on) { 'ON' } else { 'OFF' })   in hosts file: $(if (Test-HostsBlock) { 'yes' } else { 'no' })   downloaded: $n domains (max used: $($d.max))"
            Say "your blocks: $(@(Read-DomainFile $DnsBlockFile).Count)   your allows: $(@(Read-DomainFile $DnsAllowFile).Count)   lists: $(@($d.lists).Count)"
            if (-not $d.on) { Say 'turn it on with: dns on -Apply   (ads, trackers, malware and phishing domains are blocked for the whole PC)' 'Yellow' }
        }
        'on' {
            if (-not (Require-Live)) { Say "[preview] dns on would download $(@($d.lists).Count) block lists and add them to $HostsFile (your own entries stay; a backup is kept). Add -Apply." 'Yellow'; return }
            $d.on = $true; Save-DnsCfg $d
            Update-DnsBlocker
            if (Test-DnsBlocked 'doubleclick.net') { Say 'verified: doubleclick.net now answers 0.0.0.0' } else { Say 'note: doubleclick.net still resolves (it may be cached by your browser; restart it)' 'Yellow' }
            Say 'tip: browsers with "secure DNS" (DNS over HTTPS) may skip the hosts file. Turn that off, or set it to your router.' 'Yellow'
        }
        'off' {
            if (-not (Require-Live)) { Say '[preview] dns off would take the Cerberus block out of the hosts file. Add -Apply.' 'Yellow'; return }
            $d.on = $false; Save-DnsCfg $d
            Remove-HostsBlock
            Say 'DNS blocker: OFF'
        }
        'update' { if (-not $d.on) { Fail 'the DNS blocker is off: dns on -Apply' }; Update-DnsBlocker -Force }
        { $_ -in 'block', 'unblock', 'allow', 'unallow' } {
            if (-not (Test-ValidDomain $val)) { Fail "usage: dns $sub DOMAIN   (e.g. dns $sub example.com)" }
            $file = if ($sub -in 'block', 'unblock') { $DnsBlockFile } else { $DnsAllowFile }
            $cur = @(Read-DomainFile $file)
            $new = if ($sub -in 'block', 'allow') { @($cur + $val | Sort-Object -Unique) } else { @($cur | Where-Object { $_ -ne $val }) }
            if (-not (Require-Live)) { Say "[preview] would $sub $val. Add -Apply." 'Yellow'; return }
            New-Item -ItemType Directory -Force -Path $DnsDir | Out-Null
            Set-Content -Path $file -Value $new -Encoding ASCII
            if ($d.on) { $n = Apply-DnsBlocker; Say "DNS blocker: $n domains blocked" }
            Say "$sub $val$(if ($sub -eq 'block') { '   (the hosts file blocks exact names: add www.' + $val + ' too if you need it)' } elseif ($sub -eq 'allow') { '   (and all its subdomains)' } else { '' })"
        }
        'test' {
            $q = if ($val) { $val } else { 'doubleclick.net' }
            Say "$q : $(if (Test-DnsBlocked $q) { 'BLOCKED (0.0.0.0)' } else { 'resolves normally' })"
        }
        'lists' { @($d.lists) }
        default { Fail 'dns status | on | off | update | block DOMAIN | unblock DOMAIN | allow DOMAIN | unallow DOMAIN | test [DOMAIN] | lists' }
    }
}

# ---------------------------------------------------------------- flood filter (per-IP connection / SYN floods)
# Windows Firewall cannot rate-limit, so every 10 s Cerberus counts the inbound TCP connections to your listening
# ports per remote IP. An IP with too many open or half-open (SYN) connections is banned (or, in alert mode, reported).
# LAN / private addresses, your whitelist, trusted logons and the never-ban list are never banned.
$FloodLog = Join-Path $Dir 'flood.log'
$script:FloodAlertAt = [datetime]::MinValue
$script:FloodSeen = @{}

function Get-Flood {
    $f = @{ on = $true; block = $false; conn = 150; syn = 40; total = 500 }    # alert by default: switch to bans with  flood block -Apply
    if ($Cfg.ContainsKey('flood') -and $Cfg.flood) {
        foreach ($k in 'on', 'block') { if ($null -ne $Cfg.flood.$k) { $f[$k] = [bool]$Cfg.flood.$k } }
        foreach ($k in 'conn', 'syn', 'total') { if ($Cfg.flood.$k) { $f[$k] = [int]$Cfg.flood.$k } }
    }
    $f
}
function Save-Flood($f) { $Cfg['flood'] = $f; Save-Config $Cfg }

function Get-InboundCounts {
    $listen = @{}                                         # "address|port" of every listener (0.0.0.0 / :: = any address)
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -notmatch '^127\.' -and $_.LocalAddress -ne '::1' } |
        ForEach-Object { $listen["$($_.LocalAddress)|$($_.LocalPort)"] = $true }
    $by = @{}
    $half = 0
    foreach ($c in @(Get-NetTCPConnection -State Established, SynReceived -ErrorAction SilentlyContinue)) {
        $lp = $c.LocalPort
        if (-not ($listen.ContainsKey("$($c.LocalAddress)|$lp") -or $listen.ContainsKey("0.0.0.0|$lp") -or $listen.ContainsKey("::|$lp"))) { continue }   # outbound: not a flood against us
        $ip = [string]$c.RemoteAddress
        if ($ip -like '::ffff:*') { $ip = $ip.Substring(7) }
        if ($ip -notmatch '^(\d{1,3}\.){3}\d{1,3}$') { continue }
        if (-not $by.ContainsKey($ip)) { $by[$ip] = @{ est = 0; syn = 0 } }
        if ([string]$c.State -eq 'SynReceived') { $by[$ip].syn++; $half++ } else { $by[$ip].est++ }
    }
    @{ by = $by; half = $half }
}

function Check-Flood {
    $f = Get-Flood
    if (-not $f.on) { return }
    $r = Get-InboundCounts
    $now = Get-Date
    if ($r.half -ge $f.total -and ($now - $script:FloodAlertAt).TotalMinutes -ge 10) {
        $script:FloodAlertAt = $now
        $msg = "SYN flood: $($r.half) half-open inbound connections right now"
        try { Add-Content -Path $FloodLog -Value "$($now.ToString('s'))  $msg" } catch { }
        Say $msg 'Red'
        [void](Send-Telegram "[Cerberus] $msg on $env:COMPUTERNAME")
    }
    foreach ($ip in @($r.by.Keys)) {
        $x = $r.by[$ip]
        $why = if ($x.syn -ge $f.syn) { "$($x.syn) half-open connections (SYN flood)" } elseif ($x.est -ge $f.conn) { "$($x.est) open connections" } else { $null }
        if (-not $why) { continue }
        $t = Format-Target $ip                  # null for LAN / private addresses: never banned
        if (-not $t) { continue }
        if (Test-InWhitelist $t @(Get-SafeAddresses)) { continue }   # CDN / DNS / payment / hub addresses
        if ($script:FloodSeen.ContainsKey($t) -and ($now - $script:FloodSeen[$t]).TotalMinutes -lt 30) { continue }   # once per IP per 30 min
        if ($script:FloodSeen.Count -gt 5000) { $script:FloodSeen.Clear() }
        $script:FloodSeen[$t] = $now
        if ($f.block -and $Live) {
            try { Add-Content -Path $FloodLog -Value "$($now.ToString('s'))  $t  $why" } catch { }
            Ban-Escalated $t 'flood'
        } else {
            try { Add-Content -Path $FloodLog -Value "$($now.ToString('s'))  $t  $why  (alert only)" } catch { }
            Say "FLOOD $t : $why (alert only)" 'Yellow'
            [void](Send-Telegram "[Cerberus] flood from $t ($why) on $env:COMPUTERNAME (alert only)")
        }
    }
}

function Invoke-Flood([string[]]$a) {
    $sub = if ($a) { $a[0] } else { 'status' }
    $f = Get-Flood
    switch ($sub) {
        'status' {
            Say "flood filter: $(if ($f.on) { 'ON' } else { 'OFF' }), mode: $(if ($f.block) { 'BAN' } else { 'alert only' })   limits per IP: $($f.conn) open / $($f.syn) half-open   SYN-flood alert at $($f.total) half-open in total"
            $r = Get-InboundCounts
            $top = @($r.by.GetEnumerator() | Sort-Object { $_.Value.est + $_.Value.syn } -Descending | Select-Object -First 5)
            Say "inbound right now: $(@($r.by.Keys).Count) remote IPs, $($r.half) half-open"
            foreach ($e in $top) { Say ("  {0,-18} {1} open, {2} half-open" -f $e.Key, $e.Value.est, $e.Value.syn) }
        }
        { $_ -in 'on', 'off', 'block', 'alert' } {
            if (-not (Require-Live)) { Say "[preview] would set the flood filter: $sub. Add -Apply." 'Yellow'; return }
            switch ($sub) { 'on' { $f.on = $true } 'off' { $f.on = $false } 'block' { $f.on = $true; $f.block = $true } 'alert' { $f.on = $true; $f.block = $false } }
            Save-Flood $f; Restart-WatchTask
            Say "flood filter: $(if ($f.on) { 'ON' } else { 'OFF' }), mode: $(if ($f.block) { 'BAN' } else { 'alert only' })"
        }
        'set' {
            $n = 0
            if ($a.Count -lt 3 -or $a[1] -notin 'conn', 'syn', 'total' -or -not [int]::TryParse($a[2], [ref]$n) -or $n -lt 5) { Fail 'usage: flood set conn|syn|total NUMBER   (conn = open connections per IP, syn = half-open per IP, total = SYN-flood alert)' }
            if (-not (Require-Live)) { Say "[preview] would set flood $($a[1]) = $n. Add -Apply." 'Yellow'; return }
            $f[$a[1]] = $n; Save-Flood $f; Restart-WatchTask
            Say "flood $($a[1]) = $n"
        }
        'hits' { if (Test-Path $FloodLog) { Get-Content $FloodLog -Tail 20 } else { Say '(no floods caught yet)' } }
        default { Fail 'flood status | on | off | block | alert | set conn|syn|total N | hits' }
    }
}

# ---------------------------------------------------------------- your own CrowdSec: Cerberus Hub client
$HubFile = Join-Path $Dir 'hub.json'
$script:HubStarted = $false

function Get-Hub { if (Test-Path $HubFile) { Get-Content $HubFile -Raw | ConvertFrom-Json } else { $null } }

function Save-Hub($h) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    ConvertTo-Json -InputObject $h | Set-Content -Path $HubFile -Encoding UTF8
    & icacls.exe $HubFile /inheritance:r /grant:r 'SYSTEM:(F)' 'BUILTIN\Administrators:(F)' | Out-Null
}

function Send-HubReport([string]$ip, [string]$scenario) {
    $h = Get-Hub
    if (-not $h -or -not $h.url) { return }
    try {
        Invoke-RestMethod -Uri ($h.url.TrimEnd('/') + '/v1/report') -Method Post -Headers @{ 'X-Api-Key' = $h.key } `
            -ContentType 'application/json' -Body (ConvertTo-Json @{ ip = $ip; scenario = $scenario }) -TimeoutSec 5 | Out-Null
    } catch { }
}

function Sync-Hub([switch]$Startup) {
    $h = Get-Hub
    if (-not $h -or -not $h.url) { return }
    $q = if ($Startup -or -not $script:HubStarted) { 'true' } else { 'false' }
    $hdr = @{ 'X-Api-Key' = $h.key }
    $msg = Invoke-RestMethod -Uri ($h.url.TrimEnd('/') + "/v1/decisions/stream?startup=$q") -Headers $hdr -TimeoutSec 20
    $s = Get-State
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $have = @{}
    foreach ($b in $s.bans) { $have[$b.target] = $true }
    $added = 0; $removed = 0
    foreach ($d in @($msg.new)) {
        if ($d.type -ne 'ban' -or $d.scope -notin 'Ip', 'Range') { continue }
        $t = Format-Target ([string]$d.value)
        if (-not $t -or $have.ContainsKey($t)) { continue }
        if (Test-InWhitelist $t (@($s.whitelist) + @(Get-OwnAddresses))) { continue }
        $s.bans += @{ target = $t; expires = 0; reason = 'hub'; level = 0 }
        $have[$t] = $true; $added++
    }
    $gone = @(@($msg.deleted) | Where-Object { $_ } | ForEach-Object { Format-Target ([string]$_.value) } | Where-Object { $_ })
    if ($gone.Count) {
        $before = $s.bans.Count
        $s.bans = @($s.bans | Where-Object { -not ($_.reason -eq 'hub' -and $_.target -in $gone) })
        $removed = $before - $s.bans.Count
    }
    try {
        $wl = Invoke-RestMethod -Uri ($h.url.TrimEnd('/') + '/v1/whitelist') -Headers $hdr -TimeoutSec 20
        foreach ($w in @($wl.whitelist)) { $t = Format-Target ([string]$w) -AllowPrivate; if ($t -and $t -notin $s.whitelist) { $s.whitelist = @($s.whitelist) + $t } }
    } catch { }
    $script:HubStarted = $true
    if ($added -or $removed) {
        if ($Live) { Save-State $s }
        Sync-Bans
        Say "hub: +$added bans, -$removed removed"
    }
}

function Invoke-Hub([string[]]$a) {
    $sub = if ($a) { $a[0] } else { 'status' }
    switch ($sub) {
        'set' {
            if ($a.Count -lt 3) { Fail 'usage: hub set http://HUB:8480 NODE_KEY   (create the key on the hub: python3 hub.py key add NAME)' }
            if (-not (Require-Live)) { Say '[preview] hub set saves the hub address and key (Administrators only). Run in live mode or with -Apply.' 'Yellow'; return }
            Save-Hub @{ url = $a[1]; key = $a[2] }
            Say 'saved. Pulling now...'
            Sync-Hub -Startup
            Restart-WatchTask
        }
        'sync' { if (-not (Get-Hub)) { Fail 'hub set URL KEY first' }; Sync-Hub -Startup }
        'forget' { if (Require-Live) { Remove-Item $HubFile -ErrorAction SilentlyContinue }; Say 'hub connection removed' }
        default { $h = Get-Hub; Say $(if ($h -and $h.url) { "hub: $($h.url) (reports your bans, pulls everyone's, permanent)" } else { 'hub: not connected (hub set URL KEY)' }) }
    }
}

# ---------------------------------------------------------------- blacklist (your permanent list) - same as a permanent ban
function Invoke-Blacklist([string[]]$a) {
    $sub = if ($a) { $a[0] } else { 'list' }
    switch ($sub) {
        'add' { if ($a.Count -lt 2) { Fail 'usage: blacklist add IP|CIDR' }; Add-Ban $a[1] 'perm' 'blacklist' }
        'remove' { if ($a.Count -lt 2) { Fail 'usage: blacklist remove IP|CIDR' }; Remove-Ban $a[1] }
        'import' { if ($a.Count -lt 2) { Fail 'usage: blacklist import FILE|URL' }; foreach ($x in (Read-Targets $a[1])) { Add-Ban $x 'perm' 'import' } }
        'deport' { if ($a.Count -lt 2) { Fail 'usage: blacklist deport FILE|URL' }; foreach ($x in (Read-Targets $a[1])) { Remove-Ban $x } }
        default { $b = @((Get-State).bans | Where-Object { $_.expires -eq 0 }); if ($b.Count) { $b | ForEach-Object { "{0,-20} {1}" -f $_.target, $_.reason } } else { Say '(blacklist is empty)' }; Say "$($b.Count) permanent entries" }
    }
}

# ---------------------------------------------------------------- never-ban list (safelist)
$SafeFile = Join-Path $Dir 'safe.txt'
$SafeUrls = @('https://www.cloudflare.com/ips-v4', 'https://stripe.com/files/ips/ips_webhooks.txt', 'https://stripe.com/files/ips/ips_api.txt')
$DnsResolvers = @('1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112', '208.67.222.222', '208.67.220.220')

function Get-SafeAddresses {
    # Public DNS resolvers, this machine's own DNS servers, the hub, and the cached CDN / payment ranges.
    $out = @($DnsResolvers)
    try { $out += (Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses } catch { }
    $h = Get-Hub
    if ($h -and $h.url) { try { $hh = ([uri]$h.url).Host; if ($hh -match '^(\d{1,3}\.){3}\d{1,3}$') { $out += $hh } } catch { } }
    if (Test-Path $SafeFile) { $out += @(Get-Content $SafeFile) }
    $out | Where-Object { $_ -match '^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$' } | Sort-Object -Unique
}

function Update-SafeList {
    $found = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($u in $SafeUrls) {
        try {
            $text = (Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 30 -UserAgent 'cerberus-win').Content
            foreach ($m in [regex]::Matches($text, '\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b')) { [void]$found.Add($m.Value) }
        } catch { Say "safelist: could not fetch $u" 'Yellow' }
    }
    if ($found.Count -gt 0 -and $Live) {
        New-Item -ItemType Directory -Force -Path $Dir | Out-Null
        @($found) | Sort-Object | Set-Content -Path $SafeFile -Encoding ASCII
    }
    Say "safelist: $($found.Count) CDN/payment ranges are never banned"
}

function Invoke-Safelist([string[]]$a) {
    $sub = if ($a) { $a[0] } else { 'list' }
    if ($sub -eq 'update') { Update-SafeList; return }
    Say 'never banned (besides your whitelist):'
    Get-SafeAddresses | ForEach-Object { "  $_" }
}

# ---------------------------------------------------------------- integrity watch
$IntegrityFile = Join-Path $Dir 'integrity.json'

function Get-IntegritySnapshot {
    $snap = @{}
    $hashText = {
        param($text)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$text)))) -replace '-', ''
    }
    try { $snap['local administrators'] = & $hashText ((Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | ForEach-Object { $_.Name } | Sort-Object) -join ',') } catch { }
    try {
        $run = foreach ($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run') {
            $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
            if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "$($_.Name)=$($_.Value)" } }
        }
        $snap['autorun keys'] = & $hashText (($run | Sort-Object) -join ';')
    } catch { }
    try {
        $tasks = Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } |
                 ForEach-Object { "$($_.TaskPath)$($_.TaskName)|" + (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ',') }
        $snap['scheduled tasks'] = & $hashText (($tasks | Sort-Object) -join ';')
    } catch { }
    try {
        $start = Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp" -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }
        $snap['startup folder'] = & $hashText (($start | Sort-Object) -join ';')
    } catch { }
    try {
        # without a Cerberus block: the whole file (as before). With one: only your own entries, so DNS list updates do not alert
        $snap['hosts file'] = if (Test-HostsBlock) { & $hashText ((Get-HostsOwnLines) -join "`n") } else { (Get-FileHash -Path $HostsFile -Algorithm SHA256).Hash }
    } catch { }
    try { $snap['rdp enabled'] = & $hashText ((Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop).fDenyTSConnections) } catch { }
    try { $snap['dns servers'] = & $hashText (((Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses | Sort-Object) -join ',') } catch { }
    $snap
}

function Invoke-Integrity([string[]]$a) {
    $accept = ($a -and $a[0] -eq 'accept')
    $now = Get-IntegritySnapshot
    if ($accept -or -not (Test-Path $IntegrityFile)) {
        if ($Live) { New-Item -ItemType Directory -Force -Path $Dir | Out-Null; ConvertTo-Json -InputObject $now | Set-Content -Path $IntegrityFile -Encoding ASCII }
        Say "integrity baseline $(if ($Live) { 'saved' } else { '(preview, not saved)' }): $($now.Count) items watched"
        return
    }
    $old = Get-Content $IntegrityFile -Raw | ConvertFrom-Json
    $changed = @()
    foreach ($k in $now.Keys) { if ($old.PSObject.Properties.Name -notcontains $k -or $old.$k -ne $now[$k]) { $changed += $k } }
    if ($changed.Count) {
        Say "CHANGED: $($changed -join ', ')" 'Red'
        [void](Send-Telegram "[Cerberus] system changed on $env:COMPUTERNAME : $($changed -join ', ')")
        if ($Live) { ConvertTo-Json -InputObject $now | Set-Content -Path $IntegrityFile -Encoding ASCII }   # alert once per change
    } else { Say "integrity: no changes ($($now.Count) items watched)" }
}

# ---------------------------------------------------------------- audit (suggestions only, changes nothing)
function Invoke-Audit {
    Say 'Windows self-check (things attackers use):'
    $row = {
        param($bad, $warn, $okmsg)
        if ($bad) { Say "  WARNING: $warn" 'Yellow' } else { Say "  ok: $okmsg" }
    }
    try {
        $ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
        $rdp = ($ts.fDenyTSConnections -eq 0)
        & $row $rdp 'Remote Desktop is ON: keep it behind a VPN, never open port 3389 to the Internet' 'Remote Desktop is off'
        if ($rdp) {
            $nla = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop).UserAuthentication
            & $row ($nla -ne 1) 'Remote Desktop does not require Network Level Authentication' 'Remote Desktop requires NLA'
        }
    } catch { Say '  (could not read the Remote Desktop settings)' 'Yellow' }
    try { & $row ((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) 'SMB1 is enabled (old and dangerous)' 'SMB1 is off' } catch { }
    try { & $row ((Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled -eq $false) 'Defender real-time protection is off' 'Defender real-time protection is on' } catch { }
    try {
        $off = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
        & $row ($off.Count -gt 0) "Windows Firewall is OFF for: $($off -join ', ')" 'Windows Firewall is on for all profiles'
    } catch { }
    try { & $row ((Get-LocalUser -Name 'Guest' -ErrorAction Stop).Enabled) 'the Guest account is enabled' 'the Guest account is off' } catch { }
    try {
        $al = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop).AutoAdminLogon
        & $row ($al -eq '1') 'automatic logon is on (the password sits in the registry)' 'no automatic logon'
    } catch { }
    try {
        $admin = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1
        & $row ($admin -and $admin.Enabled -and $admin.Name -eq 'Administrator') 'the built-in Administrator account is enabled under its default name (rename or disable it)' 'built-in Administrator is renamed or off'
    } catch { }
    Say '(suggestions only: nothing is changed)'
}

# ---------------------------------------------------------------- ban burst alert
$script:BanTimes = @()
$script:BurstAlertAt = 0
function Test-BanBurst {
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $script:BanTimes = @($script:BanTimes | Where-Object { $_ -ge ($now - 60) }) + $now
    if ($script:BanTimes.Count -ge 30 -and ($now - $script:BurstAlertAt) -gt 600) {
        $script:BurstAlertAt = $now
        [void](Send-Telegram "[Cerberus] $($script:BanTimes.Count) bans in one minute on $env:COMPUTERNAME : under attack, or a bad feed?")
    }
}

# ---------------------------------------------------------------- install / uninstall / tasks
function Get-ScriptPath { Join-Path $Dir 'cerberus.ps1' }

function Install-Cerberus {
    if (-not (Require-Live)) {
        Say '[preview] install would: copy itself to ProgramData\Cerberus, add the "cerberus" command,' 'Yellow'
        Say '          turn on failed-logon auditing, register 2 scheduled tasks (watch at boot, update every 6h),' 'Yellow'
        Say '          turn on the Windows firewall drop log (for the blocked counters), and load the threat feeds. Re-run with -Apply as Administrator.' 'Yellow'
        return
    }
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    Copy-Item -Path $PSCommandPath -Destination (Get-ScriptPath) -Force
    $shim = "@echo off`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$(Get-ScriptPath)`" %*`r`n"
    Set-Content -Path (Join-Path $Dir 'cerberus.cmd') -Value $shim -Encoding ASCII
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if (($userPath -split ';') -notcontains $Dir) {
        [Environment]::SetEnvironmentVariable('Path', "$userPath;$Dir", 'Machine')
        Say "added $Dir to PATH: open a NEW PowerShell window, then just type: cerberus"
    }
    # Failed logons are only recorded in the Security log when auditing is on.
    & auditpol.exe /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
    $run = "-NoProfile -ExecutionPolicy Bypass -File `"$(Get-ScriptPath)`""
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
    Register-ScheduledTask -TaskName 'Cerberus Watch' -Force -Principal $principal `
        -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "$run watch -Apply") `
        -Trigger (New-ScheduledTaskTrigger -AtStartup) `
        -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)) | Out-Null
    Register-ScheduledTask -TaskName 'Cerberus Update' -Force -Principal $principal `
        -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "$run update -Apply") `
        -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 6)) | Out-Null
    Enable-DropLog
    Start-ScheduledTask -TaskName 'Cerberus Watch'
    Save-Config $Cfg
    Say 'installed: watching failed logons, updating feeds every 6 hours, starts at boot.'
    Update-Feeds
}

function Uninstall-Cerberus([bool]$yes) {
    if ($Live -and -not $yes) { Fail 'uninstall removes the firewall rules and scheduled tasks. Re-run with: uninstall yes' }
    if ($Live) { foreach ($g in $GroupTrip, $GroupLock) { Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule } }
    foreach ($t in 'Cerberus Watch', 'Cerberus Update', 'Cerberus Re-enable', 'Cerberus Guard', 'Cerberus Lockdown Release') {
        if ($Live) { Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue }
        else { Say "[preview] would remove scheduled task '$t'" 'Yellow' }
    }
    Clear-FirewallGroups
    try { Remove-HostsBlock } catch { Say "hosts file: $($_.Exception.Message)" 'Red' }
    Say "uninstalled. Your lists and ban history stay in $Dir (delete the folder to remove them)."
}

function Disable-Cerberus([string]$minutes) {
    Clear-FirewallGroups
    try { Remove-HostsBlock } catch { Say "hosts file: $($_.Exception.Message)" 'Red' }
    if ($Live) { $Cfg['disabled'] = $true; Save-Config $Cfg }
    if ($minutes -and $Live) {
        $run = "-NoProfile -ExecutionPolicy Bypass -File `"$(Get-ScriptPath)`" enable -Apply"
        Register-ScheduledTask -TaskName 'Cerberus Re-enable' -Force `
            -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest) `
            -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $run) `
            -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes([int]$minutes)) | Out-Null
        Say "Cerberus is OFF for $minutes min, then switches itself back on."
    } else { Say 'Cerberus is OFF until you run: cerberus enable' }
}

function Enable-Cerberus {
    Unregister-ScheduledTask -TaskName 'Cerberus Re-enable' -Confirm:$false -ErrorAction SilentlyContinue
    if ($Live) {
        foreach ($t in 'Cerberus Watch', 'Cerberus Update') { if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { Enable-ScheduledTask -TaskName $t | Out-Null } }
        if ($Cfg.ContainsKey('panic') -and $Cfg.panic) { Start-ScheduledTask -TaskName 'Cerberus Watch' -ErrorAction SilentlyContinue; $Cfg['panic'] = $false; Save-Config $Cfg }
    }
    Sync-Bans
    Update-Feeds
    Update-Geo
    if ((Get-StrictPorts).Count + (Get-StrictUdpPorts).Count) { Update-Strict }
    if ($Live -and $Cfg.ContainsKey('disabled') -and $Cfg.disabled) { $Cfg['disabled'] = $false; Save-Config $Cfg }
    if ((Get-DnsCfg).on -and (Test-Path $DnsCache)) { $n = Apply-DnsBlocker; Say "DNS blocker: $n domains blocked" }
    Restore-OutBlocks
}

# ---------------------------------------------------------------- blocked-connection counters
# Windows Firewall keeps no per-rule counters, so Cerberus reads Windows' own drop log (pfirewall.log)
# and counts dropped connections whose remote address is in a Cerberus list. Lifetime totals are kept in state.
$FwLog = Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'

function Enable-DropLog {
    & netsh.exe advfirewall set allprofiles logging droppedconnections enable | Out-Null
    & netsh.exe advfirewall set allprofiles logging maxfilesize 16384 | Out-Null
}

function Get-BlockIndex {
    $targets = New-Object 'System.Collections.Generic.List[string]'
    $f = Join-Path $Dir 'feed.txt'
    if (Test-Path $f) { foreach ($l in (Get-Content $f)) { if ($l) { $targets.Add($l) } } }
    $gf = Join-Path $Dir 'geo.txt'
    if (Test-Path $gf) { foreach ($l in (Get-Content $gf)) { if ($l) { $targets.Add($l) } } }
    foreach ($b in (Get-State).bans) { $targets.Add($b.target) }
    $spans = foreach ($t in $targets) { $sp = Get-Span $t; [pscustomobject]@{ S = [long]$sp[0]; E = [long]$sp[1] } }
    $starts = New-Object 'System.Collections.Generic.List[long]'
    $ends = New-Object 'System.Collections.Generic.List[long]'
    foreach ($x in ($spans | Sort-Object S)) {
        $n = $ends.Count
        if ($n -and $x.S -le $ends[$n - 1] + 1) { if ($x.E -gt $ends[$n - 1]) { $ends[$n - 1] = $x.E } }
        else { $starts.Add($x.S); $ends.Add($x.E) }
    }
    @{ starts = [long[]]$starts.ToArray(); ends = [long[]]$ends.ToArray() }
}

function Test-InIndex($idx, [string]$ip) {
    if ($ip -notmatch '^(\d{1,3}\.){3}\d{1,3}$' -or $idx.starts.Count -eq 0) { return $false }
    $v = ConvertTo-Long $ip
    $i = [Array]::BinarySearch($idx.starts, $v)
    if ($i -ge 0) { return $true }
    $pos = -bnot $i
    ($pos -gt 0) -and ($v -le $idx.ends[$pos - 1])
}

# Reads only the new part of the log since last time. Returns the state with updated totals.
function Update-BlockedCounts {
    $s = Get-State
    $script:LogOk = Test-Path $FwLog
    if (-not $script:LogOk) { return $s }
    try { $fs = [IO.File]::Open($FwLog, 'Open', 'Read', 'ReadWrite') } catch { $script:LogOk = $false; return $s }
    try {
        $off = [long]($s.logOffset + 0)
        if ($fs.Length -lt $off) { $off = 0 }            # log was rotated
        if ($fs.Length -eq $off) { return $s }
        [void]$fs.Seek($off, 'Begin')
        $sr = New-Object IO.StreamReader($fs)
        $idx = Get-BlockIndex
        $in = 0; $out = 0
        while ($null -ne ($line = $sr.ReadLine())) {
            $f = $line.Split(' ')
            if ($f.Count -lt 17 -or $f[2] -ne 'DROP') { continue }
            if ($f[16] -eq 'RECEIVE' -and (Test-InIndex $idx $f[4])) { $in++ }
            elseif ($f[16] -eq 'SEND' -and (Test-InIndex $idx $f[5])) { $out++ }
        }
        $s.blockedIn = [long]($s.blockedIn + 0) + $in
        $s.blockedOut = [long]($s.blockedOut + 0) + $out
        $s.logOffset = $fs.Position
    } finally { $fs.Dispose() }
    try { Save-State $s } catch { }
    $s
}

# ---------------------------------------------------------------- status
function Show-Status {
    $s = Update-BlockedCounts
    $perm = @($s.bans | Where-Object { $_.expires -eq 0 }).Count
    $feedRules = @(Get-NetFirewallRule -Group $GroupFeed -ErrorAction SilentlyContinue).Count
    $banRules = @(Get-NetFirewallRule -Group $GroupBans -ErrorAction SilentlyContinue).Count
    $tasks = @('Cerberus Watch', 'Cerberus Update') | ForEach-Object {
        $t = Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue
        "$_ : $(if ($t) { $t.State } else { 'not installed' })" }
    $ips = $s.feedCount + @($s.bans | Where-Object { $_.target -notmatch '/' }).Count
    $ranges = $s.feedRanges + @($s.bans | Where-Object { $_.target -match '/' }).Count
    $dIps = $ips - ($s.prevIps + 0); $dRanges = $ranges - ($s.prevRanges + 0)
    Say ('+' + ('=' * 70) + '+')
    Say ("| Cerberus Firewall (Windows) $Version".PadRight(71) + '|')
    Say ('+' + ('=' * 70) + '+')
    Say "Mode              : $(if ($Live) { 'LIVE' } else { 'PREVIEW (add -Apply, or: cerberus mode live)' })"
    Say "Bans              : $($s.bans.Count) active ($perm permanent)   Whitelist: $($s.whitelist.Count)"
    Say "Firewall rules    : feed $feedRules, bans $banRules   outbound blocking: $(if ($Cfg.outbound) { 'ON' } else { 'OFF' })"
    $tw = Get-Tripwire
    $shs = Get-Shield
    Say "Web bot jail     : bad scanners, exploit probes, 404 scans and floods in IIS/nginx/Apache logs ($(@(Get-ChildItem -Path (Get-WebLogPatterns) -ErrorAction SilentlyContinue).Count) log files found)"
    Say "Ransomware shield : $(if ($shs.on) { 'ON, action ' + $shs.action } else { 'OFF  (enable: shield on)' })$(if ($Cfg.ContainsKey('panic') -and $Cfg.panic) { '   ** PANIC MODE: rules removed, run: enable **' })"
    Say "Country blocks    : $(if (@($s.countries).Count) { (@($s.countries) | ForEach-Object { $_.ToUpper() }) -join ', ' } else { 'none' })   telegram: $(if ((Get-Telegram) -and (Get-Telegram).enabled -ne $false) { 'ON' } else { 'OFF' })   bait files: $((Get-BaitFiles).Count)"
    Say "Tripwire ports    : $(if ($tw.ports.Count) { $tw.ports -join ', ' } else { 'none (add with: tripwire add 23 2323 3306)' })"
    $pgs = Get-PortGuard; $sp = @(Get-StrictPorts)
    $spu = @(Get-StrictUdpPorts); $ogs = Get-OutGuard
    Say "Strict ports      : $(if ($sp.Count) { $sp -join ', ' } else { 'none (add with: strict add 3389 445)' })$(if ($spu.Count) { '  UDP ' + ($spu -join ', ') })$(if (Test-StrictLanTrusted) { '  (trusted LAN only)' })   port guard: $(if ($pgs.on) { Get-PortGuardMode $pgs } else { 'OFF' })"
    Say "Outbound guard    : $(if ($ogs.on) { $(if ($ogs.block) { 'ON, blocks risky new programs' } else { 'ON, alert only' }) + ', ' + @($ogs.known).Count + ' known programs' } else { 'OFF (outguard on)' })"
    $dn = Get-DnsCfg; $fl = Get-Flood
    Say "DNS blocker       : $(if ($dn.on) { 'ON' } else { 'OFF (dns on)' })   flood filter: $(if ($fl.on) { $(if ($fl.block) { 'ON, ban' } else { 'ON, alert only' }) } else { 'OFF' }) ($($fl.conn) open / $($fl.syn) half-open per IP)"
    Say "Feed cap          : $($Cfg.maxEntries) entries   jail: $($Cfg.threshold) failed logons / $($Cfg.window)s"
    foreach ($t in $tasks) { Say $t }
    Say ''
    Say "$ips IPs (+$dIps) -- $ranges Ranges Banned (+$dRanges) || $([long]($s.blockedIn + 0)) Inbound -- $([long]($s.blockedOut + 0)) Outbound Connections Blocked!"
    if (-not $script:LogOk) { Say 'blocked counters need the Windows drop log: run install -Apply once (it turns it on)' 'Yellow' }
}

function Show-Debug {
    Say "cerberus $Version   PowerShell $($PSVersionTable.PSVersion)   admin: $(Test-Admin)"
    Say "data folder: $Dir"
    Say "auditing: $(& auditpol.exe /get /subcategory:'Logon' 2>&1 | Select-String 'Logon' | Select-Object -First 1)"
    Get-NetFirewallRule -Group $GroupFeed, $GroupBans -ErrorAction SilentlyContinue |
        Select-Object DisplayName, Enabled, Direction, Action | Format-Table -AutoSize | Out-String | Write-Host
}

function Show-Stats {
    $s = Update-BlockedCounts
    $bansIps = @($s.bans | Where-Object { $_.target -notmatch '/' }).Count
    $bansRg = $s.bans.Count - $bansIps
    $perm = @($s.bans | Where-Object { $_.expires -eq 0 }).Count
    Say "$($s.feedCount + $bansIps) IPs (+$($s.feedCount + $bansIps - ($s.prevIps + 0))) -- $($s.feedRanges + $bansRg) Ranges Banned (+$($s.feedRanges + $bansRg - ($s.prevRanges + 0))) || $([long]($s.blockedIn + 0)) Inbound -- $([long]($s.blockedOut + 0)) Outbound Connections Blocked!"
    Say ''
    Say 'BLACKLIST'
    Say ("  {0,-28}{1} IPs   {2} ranges   ({3} permanent)" -f 'Your bans (manual + jail)', $bansIps, $bansRg, $perm)
    Say ("  {0,-28}{1} IPs   {2} ranges" -f 'Threat feeds', $s.feedCount, $s.feedRanges)
    Say ("  {0,-28}{1} entries" -f 'Whitelist', $s.whitelist.Count)
    $by = $s.bans | Group-Object { $_.reason } | Sort-Object Count -Descending
    if ($by) { Say ''; Say 'BANS BY REASON'; foreach ($g in $by) { Say ("  {0,-28}{1}" -f $g.Name, $g.Count) } }
    try {
        $recent = @(Get-FailedLogonIps (Get-Date).AddHours(-1))
        $top = $recent | Group-Object Ip | Sort-Object Count -Descending | Select-Object -First 5
        Say ''
        Say "FAILED LOGONS (last hour): $($recent.Count)"
        foreach ($g in $top) { Say ("  {0,-28}{1}" -f $g.Name, $g.Count) }
    } catch { Say '' ; Say 'FAILED LOGONS: need Administrator to read the Security log' 'Yellow' }
    Say ''
    Say 'BLOCKED CONNECTIONS (lifetime)'
    Say ("  {0,-28}{1}" -f 'Inbound', [long]($s.blockedIn + 0))
    Say ("  {0,-28}{1}" -f 'Outbound', [long]($s.blockedOut + 0))
    if (-not $script:LogOk) { Say '  drop log not found: run install -Apply once to turn it on' 'Yellow' }
}

# ---------------------------------------------------------------- settings
function Set-Setting([string]$key, [string]$value) {
    $ints = 'maxEntries', 'threshold', 'window', 'geoMax', 'trustDays', 'scanPorts'
    if ($key -in $ints) { $Cfg[$key] = [int]$value }
    elseif ($key -in 'live', 'outbound') { $Cfg[$key] = ($value -in 'on', 'true', 'yes') }
    else { Fail "unknown setting '$key' (live, outbound, maxEntries, threshold, window)" }
    Save-Config $Cfg
    Say "$key = $($Cfg[$key])"
}

# ---------------------------------------------------------------- banner (menu only; commands print one line)
$BannerArt = @'
########################################################################
##                                                                    ##
##           /\_______/\      /\_______/\      /\_______/\            ##
##          /  \     /  \    /  \     /  \    /  \     /  \           ##
##         |  \ \   / /  |  |  \ \   / /  |  |  \ \   / /  |          ##
##         |   (@)_(@)   |  |   (@)_(@)   |  |   (@)_(@)   |          ##
##          \     ^     /    \     ^     /    \     ^     /           ##
##           \  /\_/\  /      \  /\_/\  /      \  /\_/\  /            ##
##            | |VVV| |        | |VVV| |        | |VVV| |             ##
##            |  \_/  |        |  \_/  |        |  \_/  |             ##
##             \_____/          \_____/          \_____/              ##
##                |                |                |                 ##
##                \                |                /                 ##
##                 \_______________|_______________/                  ##
##                                 |                                  ##
##                            _____|_____                             ##
##                           /___________\                            ##
##                                                                    ##
##            ________________  ____  __________  __  _______         ##
##           / ____/ ____/ __ \/ __ )/ ____/ __ \/ / / / ___/         ##
##          / /   / __/ / /_/ / __  / __/ / /_/ / / / /\__ \          ##
##         / /___/ /___/ _, _/ /_/ / /___/ _, _/ /_/ /___/ /          ##
##         \____/_____/_/ |_/_____/_____/_/ |_|\____//____/           ##
##                          F I R E W A L L                           ##
## IP/MAC bans  |  DNS sinkhole  |  country blocks  |  log auto-bans  ##
##                              {STATUS}                              ##
##                                                                    ##
##                        coded by OSINTGH0ST                         ##
##                                                                    ##
########################################################################
'@

function Show-Banner {
    $mode = if ($Live) { 'LIVE' } else { 'PREVIEW: add -Apply to change anything' }
    $status = "v$Version  |  $mode"
    $pad = 66
    $left = [int][math]::Floor(($pad - $status.Length) / 2)
    $centered = (' ' * $left) + $status
    foreach ($ln in ($BannerArt -split "`r?`n")) {
        if ($ln -match '\{STATUS\}') { $ln = '## ' + $centered.PadRight($pad) + ' ##' }
        Write-Host $ln -ForegroundColor Green
    }
    Write-Host ''
}

function Show-HeaderLine {
    Write-Host "Cerberus Firewall v$Version  |  $(if ($Live) { 'LIVE' } else { 'PREVIEW' })  |  coded by OSINTGH0ST" -ForegroundColor Green
}

# ---------------------------------------------------------------- menu
function Show-Menu {
    Show-Banner
    $items = '1 Unban', '2 Ban', '3 Malware Blacklist (update feeds)', '4 Whitelist', '5 Import IP List', '6 Deport IP List',
             '7 Save', '8 Restart Cerberus', '9 Temporarily Disable Cerberus', '10 Update Cerberus', '11 Settings',
             '12 Debug Options', '13 Stats', '14 Install Cerberus', '15 Uninstall', '16 Tripwire Ports', '17 Country Blocks', '18 Telegram Alerts', '19 Trusted Users', '20 Why is this blocked?', '21 Bait Files', '22 Ransomware Shield', '23 Panic / Safe Mode', '24 Local Dashboard', '25 Strict Ports', '26 Hub (own CrowdSec)', '27 Blacklist', '28 Safe-list', '29 Integrity watch', '30 Self-check (audit)', '31 Port Guard (new open ports)', '32 DNS Blocker (hosts file)', '33 Flood Filter', '34 Outbound Guard (new programs online)', '35 Port Audit (who is listening)'
    while ($true) {
        Write-Host ''
        Show-Status
        Write-Host ''
        Say 'Select Menu Option'
        foreach ($i in $items) { $n, $label = $i -split ' ', 2; Say ("[$n]".PadRight(6) + "--> $label") }
        Say '[e]   --> Exit'
        $c = (Read-Host 'Option').Trim().ToLower()
        switch ($c) {
            '1' { $t = Read-Host 'IP / CIDR to unban (or: all)'; if ($t) { Remove-Ban $t } }
            '2' { $t = Read-Host 'IP / CIDR to ban'; if ($t) { $d = Read-Host 'seconds or perm [perm]'; Add-Ban $t $(if ($d) { $d } else { 'perm' }) } }
            '3' { Update-Feeds }
            '4' { $a = Read-Host 'whitelist: add / remove / list'; Invoke-Command-Line @('whitelist', $a) }
            '5' { $t = Read-Host 'file or URL with one IP/CIDR per line'; if ($t) { foreach ($x in (Read-Targets $t)) { Add-Ban $x 'perm' 'import' } } }
            '6' { $t = Read-Host 'file or URL with the IP/CIDRs to remove'; if ($t) { foreach ($x in (Read-Targets $t)) { Remove-Ban $x } } }
            '7' { Say "state is saved after every change: $StateFile" }
            '8' { Sync-Bans; Update-Feeds }
            '9' { $m = Read-Host 'minutes (blank = until you enable it)'; Disable-Cerberus $m }
            '10' { Update-Feeds }
            '11' { $k = Read-Host 'setting (live/outbound/maxEntries/threshold/window)'; $v = Read-Host 'value'; if ($k -and $v) { Set-Setting $k $v } }
            '12' { Show-Debug }
            '13' { Show-Stats }
            '14' { if ((Read-Host 'install now? type yes') -eq 'yes') { Install-Cerberus } }
            '15' { if ((Read-Host 'uninstall? type yes') -eq 'yes') { Uninstall-Cerberus $true } }
            '17' { $act = Read-Host 'geo: list / add / remove / update [list]'; $more = if ($act -in 'add', 'remove') { Read-Host 'country codes, e.g. cn ru' } else { '' }; Invoke-Geo @(@($(if ($act) { $act } else { 'list' })) + @($more -split '\s+' | Where-Object { $_ })) }
            '18' { $act = Read-Host 'telegram: setup / test / on / off / status / forget [status]'; Invoke-Telegram @($(if ($act) { $act } else { 'status' })) }
            '19' { $act = Read-Host 'trusted: list / add / remove / clear [list]'; $more = if ($act -in 'add', 'remove') { Read-Host 'IP' } else { '' }; Invoke-Trusted @(@($(if ($act) { $act } else { 'list' })) + @($more | Where-Object { $_ })) }
            '20' { $q = Read-Host 'IP to check'; if ($q) { Show-Why $q } }
            '21' { $act = Read-Host 'bait: list / add / remove / hits [list]'; Invoke-Bait @($(if ($act) { $act } else { 'list' })) }
            '22' { $act = Read-Host 'shield: status / on / off / add / remove / action / limit / release / hits [status]'; $more = if ($act -in 'add', 'remove', 'action', 'limit') { Read-Host 'value (folder, alert|lockdown, or number)' } else { '' }; Invoke-Shield @(@($(if ($act) { $act } else { 'status' })) + @($more | Where-Object { $_ })) }
            '23' { $act = Read-Host 'panic (remove ALL rules now) / guard (auto-rollback in 5 min) / confirm [guard]'; switch ($act) { 'panic' { Invoke-Panic } 'confirm' { Confirm-Guard } default { Set-Guard 5 } } }
            '24' { Write-Dashboard; Say "dashboard written: $DashFile"; Start-Process $DashFile }
            '25' { $act = Read-Host 'strict: list / add / remove [list]'; $more = if ($act -in 'add', 'remove') { Read-Host 'ports, e.g. 3389 445' } else { '' }; Invoke-Strict @(@($(if ($act) { $act } else { 'list' })) + @($more -split '\s+' | Where-Object { $_ })) }
            '26' { $act = Read-Host 'hub: status / set / sync / forget [status]'; if ($act -eq 'set') { $u = Read-Host 'hub URL'; $k = Read-Host 'node key'; Invoke-Hub @('set', $u, $k) } else { Invoke-Hub @($(if ($act) { $act } else { 'status' })) } }
            '28' { Invoke-Safelist @($(Read-Host 'safelist: list / update [list]')) }
            '29' { Invoke-Integrity @($(Read-Host 'integrity: check / accept [check]')) }
            '30' { Invoke-Audit }
            '31' { $act = Read-Host 'ports: status / list / baseline / on / off / alert / strict / block / public / allow / unblock / hits [status]'; $more = if ($act -in 'allow', 'unblock') { @(Read-Host 'port (or all)') } elseif ($act -eq 'public') { @((Read-Host 'add|remove PORT') -split '\s+') } else { @() }; Invoke-Ports @(@($(if ($act) { $act } else { 'status' })) + @($more | Where-Object { $_ })) }
            '32' { $act = Read-Host 'dns: status / on / off / update / block / unblock / allow / unallow / test [status]'; $more = if ($act -in 'block', 'unblock', 'allow', 'unallow', 'test') { Read-Host 'domain' } else { '' }; Invoke-Dns @(@($(if ($act) { $act } else { 'status' })) + @($more | Where-Object { $_ })) }
            '33' { $act = Read-Host 'flood: status / on / off / block / alert / set / hits [status]'; $more = if ($act -eq 'set') { @((Read-Host 'conn|syn|total NUMBER') -split '\s+' | Where-Object { $_ }) } else { @() }; Invoke-Flood @(@($(if ($act) { $act } else { 'status' })) + $more) }
            '34' { $act = Read-Host 'outguard: status / list / on / off / alert / block / allow / unblock / hits [status]'; $more = if ($act -in 'allow', 'unblock') { Read-Host 'program path (or all)' } else { '' }; Invoke-Outguard @(@($(if ($act) { $act } else { 'status' })) + @($more | Where-Object { $_ })) }
            '35' { Show-PortAudit (Get-PortGuard) }
            '27' { $act = Read-Host 'blacklist: list / add / remove / import / deport [list]'; $more = if ($act -in 'add', 'remove', 'import', 'deport') { Read-Host 'IP, CIDR, file or URL' } else { '' }; Invoke-Blacklist @(@($(if ($act) { $act } else { 'list' })) + @($more | Where-Object { $_ })) }
            '16' { $act = Read-Host 'tripwire: list / add / remove / bantime / hits [list]'; $more = if ($act -in 'add', 'remove', 'bantime') { Read-Host 'ports or length' } else { '' }; Invoke-Tripwire @(@($(if ($act) { $act } else { 'list' })) + @($more -split '\s+' | Where-Object { $_ })) }
            { $_ -in 'e', 'exit', 'q', 'quit' } { return }
            '' { }
            default {
                # typed a real command, e.g. "stats" or "ban 1.2.3.4"
                try { Invoke-Command-Line @($c -split '\s+') } catch { Say "error: $($_.Exception.Message)" 'Red' }
            }
        }
    }
}

function Invoke-Command-Line([string[]]$argv) {
    $cmd = $argv[0]; $a = @($argv | Select-Object -Skip 1)
    if ($cmd -notin 'menu', 'watch', 'help') { Show-HeaderLine }
    switch ($cmd) {
        'menu' { Show-Menu }
        'status' { Show-Status }
        'stats' { Show-Stats }
        'update' { Update-Feeds; Update-DnsBlocker }
        'ban' { if (-not $a) { Fail 'usage: ban IP [seconds|perm]' }; Add-Ban $a[0] $(if ($a.Count -gt 1) { $a[1] } else { 'perm' }) }
        'unban' { if (-not $a) { Fail 'usage: unban IP|all' }; Remove-Ban $a[0] }
        'list' { (Get-State).bans | ForEach-Object { "{0,-20} {1,-18} {2}" -f $_.target, $_.reason, $(if ($_.expires -eq 0) { 'permanent' } else { [DateTimeOffset]::FromUnixTimeSeconds($_.expires).LocalDateTime }) } }
        'whitelist' {
            $s = Get-State
            switch ($(if ($a) { $a[0] } else { 'list' })) {
                'list' { if ($s.whitelist.Count) { $s.whitelist } else { Say '(whitelist is empty)' }; Say 'this machine and live RDP/SSH peers are always allowed' }
                'add' { $t = Format-Target $a[1] -AllowPrivate; if (-not $t) { Fail 'give a valid IPv4 or CIDR' }; $s.whitelist = @($s.whitelist + $t | Sort-Object -Unique); if ($Live) { Save-State $s }; Say "whitelisted $t"; Update-Feeds }
                'remove' { $s.whitelist = @($s.whitelist | Where-Object { $_ -ne $a[1] }); if ($Live) { Save-State $s }; Say "removed $($a[1])" }
                'me' {
                    $me = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 3389, 22 } | ForEach-Object { $_.RemoteAddress } | Sort-Object -Unique)
                    foreach ($ip in $me) { $t = Format-Target $ip -AllowPrivate; if ($t) { $s.whitelist = @($s.whitelist + $t | Sort-Object -Unique); Say "whitelisted $t (your RDP/SSH client)" } }
                    if ($Live) { Save-State $s }
                }
                default { Fail 'whitelist add|remove|list|me [IP]' }
            }
        }
        'import' { if (-not $a) { Fail 'usage: import FILE|URL' }; foreach ($x in (Read-Targets $a[0])) { Add-Ban $x 'perm' 'import' } }
        'deport' { if (-not $a) { Fail 'usage: deport FILE|URL' }; foreach ($x in (Read-Targets $a[0])) { Remove-Ban $x } }
        'watch' { Watch-Logons }
        'tripwire' { Invoke-Tripwire $a }
        'geo' { Invoke-Geo $a }
        'telegram' { Invoke-Telegram $a }
        'trusted' { Invoke-Trusted $a }
        'why' { Show-Why $(if ($a) { $a[0] } else { '' }) }
        'bait' { Invoke-Bait $a }
        'shield' { Invoke-Shield $a }
        'hub' { Invoke-Hub $a }
        'safelist' { Invoke-Safelist $a }
        'integrity' { Invoke-Integrity $a }
        'audit' { Invoke-Audit }
        'blacklist' { Invoke-Blacklist $a }
        'strict' { Invoke-Strict $a }
        'ports' { Invoke-Ports $a }
        'dns' { Invoke-Dns $a }
        'outguard' { Invoke-Outguard $a }
        'flood' { Invoke-Flood $a }
        'portscans' { if (Test-Path $ScanLog) { Get-Content $ScanLog -Tail 20 } else { Say '(no port scans caught yet)' } }
        'webbots' { if (Test-Path $WebLog) { Get-Content $WebLog -Tail 20 } else { Say '(no web bots caught yet)' } }
        'panic' { Invoke-Panic }
        'guard' { Set-Guard $(if ($a -and $a[0] -match '^\d+$') { [int]$a[0] } else { 5 }) }
        'confirm' { Confirm-Guard }
        'dashboard' { Write-Dashboard; Say "dashboard written: $DashFile"; Start-Process $DashFile }
        'install' { Install-Cerberus }
        'uninstall' { Uninstall-Cerberus ($a.Count -gt 0 -and $a[0] -eq 'yes') }
        'disable' { Disable-Cerberus $(if ($a) { $a[0] } else { '' }) }
        'enable' { Enable-Cerberus }
        'restart' { Sync-Bans; Update-Feeds }
        'debug' { Show-Debug }
        'mode' {
            if (-not $a -or $a[0] -notin 'live', 'safe') { Say "mode: $(if ($Cfg.live) { 'LIVE' } else { 'SAFE (preview unless -Apply)' })   usage: mode live|safe"; return }
            $Cfg.live = ($a[0] -eq 'live'); Save-Config $Cfg; Say "mode: $($a[0].ToUpper())"
        }
        'settings' { if ($a.Count -ge 3 -and $a[0] -eq 'set') { Set-Setting $a[1] $a[2] } else { $Cfg.GetEnumerator() | Where-Object Name -ne 'feeds' | Sort-Object Name | ForEach-Object { "{0,-14} {1}" -f $_.Name, $_.Value } } }
        'help' { Say "commands: menu status update ban unban list whitelist geo telegram trusted why tripwire bait hub blacklist safelist integrity audit strict ports outguard dns flood shield panic guard confirm dashboard webbots portscans import deport watch install uninstall disable enable restart debug mode settings`nAdd -Apply (or run: mode live) to actually change the firewall." }
        default { Fail "unknown command '$cmd'. Try: help" }
    }
}

try {
    Invoke-Command-Line (@($Command) + @($Rest))
} catch {
    Write-Host "error: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
