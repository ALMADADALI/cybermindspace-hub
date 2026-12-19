# Cyber Mind Space lab: investigate a suspicious Windows login
# Works on a synthetic CSV we wrote by hand. It reads no real logs and needs no admin rights.
# Run from this folder:  powershell -ExecutionPolicy Bypass -File .\investigate.ps1

$events = Import-Csv -Path (Join-Path $PSScriptRoot 'security-events.csv')
$suspect = '203.0.113.45'

"== Step 1: failed logons (4625) per source address"
$events | Where-Object EventId -eq '4625' |
    Group-Object SourceIp | Sort-Object Count -Descending |
    Select-Object Count, Name | Format-Table -AutoSize

"== Step 2: names tried from $suspect, and why each failed"
$events | Where-Object { $_.EventId -eq '4625' -and $_.SourceIp -eq $suspect } |
    Group-Object Account, SubStatus | Sort-Object Count -Descending |
    Select-Object Count, Name | Format-Table -AutoSize

"== Step 3: did $suspect ever log in successfully (4624)?"
$events | Where-Object { $_.EventId -eq '4624' -and $_.SourceIp -eq $suspect } |
    Select-Object TimeCreatedUtc, Account, LogonType | Format-Table -AutoSize

"== Step 4: everything that happened in that same second"
$hit = ($events | Where-Object { $_.EventId -eq '4624' -and $_.SourceIp -eq $suspect } | Select-Object -First 1).TimeCreatedUtc
$events | Where-Object TimeCreatedUtc -eq $hit | Format-Table -AutoSize

"== Step 5: the same rows in India Standard Time (UTC+5:30)"
$events | Where-Object SourceIp -eq $suspect | ForEach-Object {
    $utc = [datetime]::Parse($_.TimeCreatedUtc, [Globalization.CultureInfo]::InvariantCulture,
                             [Globalization.DateTimeStyles]::AdjustToUniversal)
    [pscustomobject]@{
        IST     = $utc.AddHours(5.5).ToString('yyyy-MM-dd HH:mm:ss')
        EventId = $_.EventId
        Account = $_.Account
    }
} | Format-Table -AutoSize
