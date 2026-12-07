# Windows Battery Heartbeat Reporter for HomeGuard (open-aot5222zy)
# Schedule via Task Scheduler every 1-5 minutes (hidden PowerShell).
$Url = if ($env:HOMEGUARD_URL) { $env:HOMEGUARD_URL } else { "http://192.168.1.1:8080/api/heartbeat" }
$Batt = Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
$Pct = if ($Batt) { [int]$Batt.EstimatedChargeRemaining } else { $null }
$Charging = if ($Batt -and ($Batt.BatteryStatus -in 2, 6, 7, 8, 9)) { $true } else { $false }
$Body = @{
    name     = $env:COMPUTERNAME
    platform = "windows"
    battery  = $Pct
    charging = $Charging
} | ConvertTo-Json -Compress

try {
    Invoke-RestMethod -Uri $Url -Method Post -ContentType "application/json" -Body $Body -TimeoutSec 3 | Out-Null
} catch {}
