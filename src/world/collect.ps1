# Read-only inventory of one Windows machine, printed as JSON (same shape as collect.py).
# Records names, dates and versions. Never file contents or key material.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
function T($d) { [int64]([DateTimeOffset]$d.ToUniversalTime()).ToUnixTimeSeconds() }

$installed = (Get-CimInstance Win32_OperatingSystem).InstallDate
$release = if ((Get-CimInstance Win32_OperatingSystem).Caption -match 'Windows (Server )?(\d+)') { $Matches[2] } else { '' }
$accounts = @(); $files = @(); $keys = @()
foreach ($user in Get-LocalUser | Where-Object Enabled) {
    $profile = Get-CimInstance Win32_UserProfile | Where-Object SID -eq $user.SID.Value
    $userHome = $profile.LocalPath
    $created = if ($userHome) { (Get-Item -LiteralPath $userHome -Force).CreationTimeUtc } else { $installed }
    $accounts += @{ username = $user.Name; created_at = (T $created) }
    if (-not $userHome) { continue }
    $found = foreach ($dir in Get-ChildItem -LiteralPath $userHome -Directory | Where-Object { $_.Name -ne 'AppData' -and $_.Name -notlike '.*' }) {
        Get-ChildItem -LiteralPath $dir.FullName -File -Recurse -Depth 3 | Where-Object { $_.Name -notlike '.*' }
    }
    foreach ($f in $found | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 200) {
        $files += @{ path = $f.FullName.Replace('\', '/'); owner = $user.Name
                     created_at = (T $f.CreationTimeUtc); modified_at = (T $f.LastWriteTimeUtc) }
    }
    $auth = Join-Path $userHome '.ssh\authorized_keys'
    if (Test-Path $auth) {
        $count = @(Get-Content $auth | Where-Object { $_.Trim() -and -not $_.StartsWith('#') }).Count
        if ($count) { $keys += @{ username = $user.Name; count = $count; modified_at = (T (Get-Item $auth -Force).LastWriteTimeUtc) } }
    }
}

$services = @{}
foreach ($c in Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1$)' -and $_.LocalPort -lt 49152 }) {
    if ($services.ContainsKey([int]$c.LocalPort)) { continue }
    $p = Get-Process -Id $c.OwningProcess
    $version = if ($p.Path) { (Get-Item -LiteralPath $p.Path).VersionInfo.ProductVersion } else { '' }
    $stamp = if ($p.Path) { (Get-Item -LiteralPath $p.Path).LastWriteTimeUtc } else { $installed }
    if ($stamp -lt $installed) { $stamp = $installed }
    $services[[int]$c.LocalPort] = @{ name = $p.ProcessName; port = [int]$c.LocalPort; version = "$version"; installed_at = (T $stamp) }
}

$names = $accounts | ForEach-Object { $_.username }
$logins = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624 } -MaxEvents 2000 |
    Where-Object { $_.Properties[8].Value -in 2, 10, 11 -and $_.Properties[5].Value -in $names } |
    Select-Object -First 50 | ForEach-Object { @{ username = $_.Properties[5].Value; at = (T $_.TimeCreated) } })

@{ hostname = $env:COMPUTERNAME; os = "windows-$release"; created_at = (T $installed); collected_at = (T (Get-Date))
   accounts = @($accounts); services = @($services.Values | Sort-Object { $_.port }); files = @($files)
   logins = @($logins); authorized_keys = @($keys) } | ConvertTo-Json -Depth 5 -Compress
