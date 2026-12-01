#Requires -Version 5.1
<#
.SYNOPSIS
    Опрос принтеров/МФУ по SNMP и заполнение Excel-отчётов по серийному номеру.
.DESCRIPTION
    Вкладка «Опрос SNMP» сканирует подсети или заданные IP. Вкладка «Отчёты»
    использует IP из файла, заданную область поиска или комбинированный режим.
    Вкладка «Поиск по серийнику» ищет устройства по списку серийных номеров.
    Предпросмотр не меняет файл; сохранение создаёт новый Excel-файл.
    Windows Forms GUI не требует MyQ/принт-серверов и внешних SNMP-модулей.
    Длинные операции выполняются в отдельном runspace.
.PARAMETER Community
    SNMP community (по умолчанию public).
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File Get-PrinterCountersGui.ps1
#>
[CmdletBinding()]
param([string]$Community = 'public')

$scriptVersion = '2.11 PS5.1'

# This standalone edition is intended for Windows PowerShell 5.1 Desktop.
if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or
    $PSVersionTable.PSVersion.Minor -ne 1) {
    throw 'Запускайте этот файл через Windows PowerShell 5.1: powershell.exe -STA -File Get-PrinterCountersGui-PS51.ps1'
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# ===== SNMP worker (runs in a separate runspace) =====
# All SNMP helpers + execution logic in one script block so they share scope.
$workerScript = @'
# $sync is provided by the runspace via SetVariable (NOT via param — a param($sync)
# with no argument would shadow it with $null and break the worker).
param($savePreview)

function ConvertTo-OidBytes([string]$oid) {
    $parts = $oid.Split('.') | ForEach-Object { [int]$_ }
    if ($parts.Count -lt 2) { return , [byte[]]@(0) }
    $list = New-Object System.Collections.Generic.List[byte]
    $null = $list.Add([byte](40 * $parts[0] + $parts[1]))
    for ($i = 2; $i -lt $parts.Count; $i++) {
        $v = $parts[$i]
        if ($v -lt 128) { $null = $list.Add([byte]$v); continue }
        $groups = New-Object System.Collections.Generic.List[int]
        do { $groups.Add($v -band 0x7F); $v = $v -shr 7 } while ($v -gt 0)
        for ($k = $groups.Count - 1; $k -ge 0; $k--) {
            if ($k -ne 0) { $null = $list.Add([byte]($groups[$k] -bor 0x80)) } else { $null = $list.Add([byte]$groups[$k]) }
        }
    }
    ,$list.ToArray()
}
function ConvertFrom-OidBytes([byte[]]$bytes) {
    if ($null -eq $bytes -or $bytes.Length -eq 0) { return '' }
    $first = [int]$bytes[0]
    if ($first -lt 40) { $firstArc = 0; $secondArc = $first }
    elseif ($first -lt 80) { $firstArc = 1; $secondArc = $first - 40 }
    else { $firstArc = 2; $secondArc = $first - 80 }
    $oid = "$firstArc.$secondArc"
    $v = 0
    for ($i = 1; $i -lt $bytes.Length; $i++) {
        $v = ($v -shl 7) -bor ($bytes[$i] -band 0x7F)
        if (($bytes[$i] -band 0x80) -eq 0) { $oid += ".$v"; $v = 0 }
    }
    $oid
}
function Build-BerLength([int]$len) {
    if ($len -lt 0x80) { return , [byte[]]@([byte]$len) }
    $bytes = New-Object System.Collections.Generic.List[byte]
    while ($len -gt 0) { $bytes.Insert(0, [byte]($len -band 0xFF)); $len = $len -shr 8 }
    ,@([byte](0x80 -bor $bytes.Count)) + $bytes.ToArray()
}
function Build-Tlv([byte]$tag, [byte[]]$value) { ,(@($tag) + (Build-BerLength $value.Length) + $value) }
function Build-Integer([int]$n) {
    if ($n -eq 0) { return ,(Build-Tlv 0x02 @(0x00)) }
    $list = New-Object System.Collections.Generic.List[byte]
    $v = $n
    while ($v -ne 0) { $list.Insert(0, [byte]($v -band 0xFF)); $v = $v -shr 8 }
    ,(Build-Tlv 0x02 $list.ToArray())
}
function Build-OctetString([string]$s) { ,(Build-Tlv 0x04 ([System.Text.Encoding]::ASCII.GetBytes($s))) }
function Build-SnmpV1Packet([string]$oidStr, [string]$community, [bool]$getNext) {
    $ver = Build-Integer 0
    $comm = Build-OctetString $community
    $oidTlv = Build-Tlv 0x06 (ConvertTo-OidBytes $oidStr)
    $nullTlv = [byte[]]@(0x05, 0x00)
    $vb = Build-Tlv 0x30 (@($oidTlv) + $nullTlv)
    $vbl = Build-Tlv 0x30 $vb
    $reqId = Build-Integer 1
    $pdu = Build-Tlv ([byte]$(if ($getNext) { 0xA1 } else { 0xA0 })) (@($reqId) + (Build-Integer 0) + (Build-Integer 0) + $vbl)
    ,(Build-Tlv 0x30 (@($ver) + $comm + $pdu))
}
function Read-BerLen([byte[]]$d, [ref]$idx) {
    $first = $d[$idx.Value]; $idx.Value++
    if ($first -lt 0x80) { return $first }
    $n = $first -band 0x7F; $len = 0
    for ($k = 0; $k -lt $n; $k++) { $len = ($len -shl 8) -bor $d[$idx.Value]; $idx.Value++ }
    $len
}
function Skip-Tlv([byte[]]$d, [ref]$idx) {
    $tag = $d[$idx.Value]; $idx.Value++
    $len = Read-BerLen $d $idx; $start = $idx.Value
    if ($tag -band 0x20) { $end = $start + $len; while ($idx.Value -lt $end) { Skip-Tlv $d $idx } }
    else { $idx.Value = $start + $len }
}
function Parse-FirstValue([byte[]]$data) {
    $idx = 0; $idx++                                  # SEQUENCE
    $null = Read-BerLen $data ([ref]$idx)
    Skip-Tlv $data ([ref]$idx)                        # version
    Skip-Tlv $data ([ref]$idx)                        # community
    $idx++                                            # PDU tag
    $null = Read-BerLen $data ([ref]$idx)
    Skip-Tlv $data ([ref]$idx)                        # reqId
    Skip-Tlv $data ([ref]$idx)                        # errStat
    Skip-Tlv $data ([ref]$idx)                        # errIdx
    if ($data[$idx] -ne 0x30) { return $null }
    $idx++; $null = Read-BerLen $data ([ref]$idx)
    if ($data[$idx] -ne 0x30) { return $null }
    $idx++; $null = Read-BerLen $data ([ref]$idx)
    Skip-Tlv $data ([ref]$idx)                        # OID
    $vTag = $data[$idx]; $idx++
    $vLen = Read-BerLen $data ([ref]$idx)
    $valueBytes = [byte[]]@()
    if ($vLen -gt 0) { $valueBytes = [byte[]]$data[$idx..($idx + $vLen - 1)] }
    @{ Tag = $vTag; Bytes = $valueBytes }
}
function Parse-VarBind([byte[]]$data) {
    $idx = 0; $idx++; $null = Read-BerLen $data ([ref]$idx)
    Skip-Tlv $data ([ref]$idx); Skip-Tlv $data ([ref]$idx)
    $idx++; $null = Read-BerLen $data ([ref]$idx)
    Skip-Tlv $data ([ref]$idx); Skip-Tlv $data ([ref]$idx); Skip-Tlv $data ([ref]$idx)
    if ($data[$idx] -ne 0x30) { return $null }
    $idx++; $null = Read-BerLen $data ([ref]$idx)
    if ($data[$idx] -ne 0x30) { return $null }
    $idx++; $null = Read-BerLen $data ([ref]$idx)
    if ($data[$idx] -ne 0x06) { return $null }
    $idx++; $oidLen = Read-BerLen $data ([ref]$idx)
    $oidBytes = $data[$idx..($idx + $oidLen - 1)]; $idx += $oidLen
    $oidStr = ConvertFrom-OidBytes $oidBytes
    $vTag = $data[$idx]; $idx++
    $vLen = Read-BerLen $data ([ref]$idx)
    $valueBytes = [byte[]]@()
    if ($vLen -gt 0) { $valueBytes = [byte[]]$data[$idx..($idx + $vLen - 1)] }
    @{ Oid = $oidStr; Tag = $vTag; Bytes = $valueBytes }
}
function Convert-ValueToString($val) {
    if ($null -eq $val) { return '' }
    $tag = $val.Tag; $bytes = $val.Bytes
    # noSuchObject, noSuchInstance, endOfMibView
    if ($tag -in 0x80, 0x81, 0x82) { return '' }
    if ($tag -eq 0x04) {
        try {
            if (@($bytes | Where-Object { $_ -gt 127 }).Count -gt 0) {
                try { return ([System.Text.UTF8Encoding]::new($false, $true).GetString($bytes)).Trim() }
                catch { return ([System.Text.Encoding]::GetEncoding(1251).GetString($bytes)).Trim() }
            }
            return ([System.Text.Encoding]::ASCII.GetString($bytes)).Trim()
        } catch { return '' }
    }
    if ($tag -eq 0x06) { return (ConvertFrom-OidBytes $bytes) }
    if ($tag -in 0x02, 0x41, 0x42, 0x43) { $n = 0; foreach ($b in $bytes) { $n = ($n -shl 8) -bor $b }; return "$n" }
    if ($tag -eq 0x40) { return ($bytes -join '.') }
    try { return ([System.Text.Encoding]::ASCII.GetString($bytes)).Trim() } catch { return ($bytes -join ' ') }
}
function Invoke-SnmpGet([string]$IP, [string]$Oid, [string]$Community, [int]$TimeoutMs) {
    $packet = Build-SnmpV1Packet $Oid $Community $false
    try {
        $udp = New-Object Net.Sockets.UdpClient; $udp.Client.ReceiveTimeout = $TimeoutMs
        $ep = [Net.IPEndPoint]::new([Net.IPAddress]::Parse($IP), 161)
        $udp.Send($packet, $packet.Length, $ep) | Out-Null
        $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        $resp = $udp.Receive([ref]$remote); $udp.Close()
        if ($null -eq $resp -or $resp.Length -eq 0) { return $null }
        Convert-ValueToString (Parse-FirstValue $resp)
    } catch { return $null }
}
function Invoke-SnmpWalk([string]$IP, [string]$OidRoot, [string]$Community, [int]$TimeoutMs) {
    $result = New-Object System.Collections.Generic.List[object]
    $current = $OidRoot.TrimEnd('.'); $maxIter = 200
    for ($n = 0; $n -lt $maxIter; $n++) {
        $packet = Build-SnmpV1Packet $current $Community $true
        try {
            $udp = New-Object Net.Sockets.UdpClient; $udp.Client.ReceiveTimeout = $TimeoutMs
            $ep = [Net.IPEndPoint]::new([Net.IPAddress]::Parse($IP), 161)
            $udp.Send($packet, $packet.Length, $ep) | Out-Null
            $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
            $resp = $udp.Receive([ref]$remote); $udp.Close()
        } catch { break }
        if ($null -eq $resp) { break }
        $parsed = Parse-VarBind $resp
        if ($null -eq $parsed) { break }
        $nextOid = $parsed.Oid
        $val = Convert-ValueToString @{ Tag = $parsed.Tag; Bytes = $parsed.Bytes }
        if ($nextOid -ne $OidRoot -and -not $nextOid.StartsWith("$OidRoot.")) { break }
        $null = $result.Add([pscustomobject]@{ Oid = $nextOid; Value = $val })
        if ($nextOid -eq $current) { break }
        $current = $nextOid
    }
    $result.ToArray()
}
function Invoke-SnmpSweep([string[]]$IPs, [string]$Community, [int]$CollectMs) {
    $packet = Build-SnmpV1Packet '1.3.6.1.2.1.1.1.0' $Community $false
    $found = @{}
    try {
        $udp = New-Object Net.Sockets.UdpClient; $udp.ExclusiveAddressUse = $false; $udp.Client.ReceiveTimeout = 500
        foreach ($ip in $IPs) { try { $udp.Send($packet, $packet.Length, ([Net.IPEndPoint]::new([Net.IPAddress]::Parse($ip), 161))) | Out-Null } catch { } }
        $endTime = (Get-Date).AddMilliseconds($CollectMs)
        while ((Get-Date) -lt $endTime) {
            $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
            try { $resp = $udp.Receive([ref]$remote); if ($resp -and $resp.Length -gt 0) { $found[$remote.Address.ToString()] = (Convert-ValueToString (Parse-FirstValue $resp)) } }
            catch { }
        }
        $udp.Close()
    } catch { }
    $found
}
function Expand-Subnet([string]$spec) {
    $list = New-Object System.Collections.Generic.List[string]
    $spec = $spec.Trim()
    if ($spec -match 'X' -or $spec.ToUpper().EndsWith('/16') -or ($spec.Split('.').Count -eq 2 -and -not $spec.Contains('/'))) {
        if ($spec -match '^(\d+)\.(\d+)') { $a = $matches[1]; $b = $matches[2]; for ($c = 0; $c -le 255; $c++) { for ($d = 1; $d -le 254; $d++) { $list.Add("$a.$b.$c.$d") } } }
        return ,$list
    }
    if ($spec -match '^(\d+)\.(\d+)\.(\d+)-(\d+)(?:\.\d+)?(?:/24)?$') {
        $a = $matches[1]; $b = $matches[2]; $from = [int]$matches[3]; $to = [int]$matches[4]
        for ($c = $from; $c -le $to; $c++) { for ($d = 1; $d -le 254; $d++) { $list.Add("$a.$b.$c.$d") } }
        return ,$list
    }
    if ($spec -match '^(\d+)\.(\d+)\.(\d+)\.\d+/24$') { $a = $matches[1]; $b = $matches[2]; $c = $matches[3]; for ($d = 1; $d -le 254; $d++) { $list.Add("$a.$b.$c.$d") }; return ,$list }
    if ($spec -match '^(\d+)\.(\d+)\.(\d+)$') { $a = $matches[1]; $b = $matches[2]; $c = $matches[3]; for ($d = 1; $d -le 254; $d++) { $list.Add("$a.$b.$c.$d") }; return ,$list }
    if ($spec -match '^(\d+\.){3}\d+$') { $list.Add($spec); return ,$list }
    ,$list
}
function Expand-Subnets([string]$inputText) {
    $all = New-Object System.Collections.Generic.List[string]
    foreach ($part in ($inputText -split '[,\s]+' | Where-Object { $_ })) { foreach ($ip in (Expand-Subnet $part)) { $all.Add($ip) } }
    return $all.ToArray()
}

function Get-OidIndex([string]$oid) {
    if ($oid -match '\.(\d+)$') { return [int]$matches[1] }
    return -1
}
function Test-UsefulText([string]$value) {
    if ([string]::IsNullOrWhiteSpace($value)) { return $false }
    $v = $value.Trim()
    if ($v -match '^(?i:unknown|n/?a|none|null|not configured|no such (object|instance)|-+|0+)$') { return $false }
    return $true
}
function Normalize-Text([string]$value, [int]$maxLength = 127) {
    if (-not (Test-UsefulText $value)) { return '' }
    $v = (($value -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', ' ') -replace '\s+', ' ').Trim()
    if ($v -match '^(?i)(.{4,}?)(?:\s+\1){1,4}$') { $v = $matches[1].Trim() }
    if ($v.Length -gt $maxLength) { $v = $v.Substring(0, $maxLength) }
    $v
}
function Test-UsefulSerial([string]$value, [string[]]$rejectValues = @()) {
    $v = Normalize-Text $value 80
    if (-not $v -or $v.Length -lt 4 -or $v -notmatch '[A-Za-z0-9]') { return $false }
    if ($v -match '^(?i:serial( number)?|model|product|printer|device|default|undefined)$') { return $false }
    foreach ($reject in $rejectValues) {
        if ($reject -and $v -eq (Normalize-Text $reject 80)) { return $false }
    }
    return $true
}
function Get-PrinterIndexes([string]$ip, [string]$com, [int]$to) {
    $root = '1.3.6.1.2.1.25.3.2.1.2'
    $rows = Invoke-SnmpWalk $ip $root $com $to
    $indexes = New-Object System.Collections.Generic.List[int]
    foreach ($row in $rows) {
        if ($row.Value -eq '1.3.6.1.2.1.25.3.1.5') {
            $idx = Get-OidIndex $row.Oid
            if ($idx -ge 0 -and -not $indexes.Contains($idx)) { $indexes.Add($idx) }
        }
    }
    $indexes.ToArray()
}
function Get-IndexedValue([object[]]$rows, [int[]]$indexes) {
    foreach ($idx in $indexes) {
        $match = $rows | Where-Object { (Get-OidIndex $_.Oid) -eq $idx -and (Test-UsefulText $_.Value) } | Select-Object -First 1
        if ($match) { return (Normalize-Text $match.Value) }
    }
    $first = $rows | Where-Object { Test-UsefulText $_.Value } | Select-Object -First 1
    if ($first) { return (Normalize-Text $first.Value) }
    ''
}
function Resolve-ReverseDnsName([string]$ip) {
    try {
        $nslookupPath = Join-Path $env:SystemRoot 'System32\nslookup.exe'
        if (Test-Path -LiteralPath $nslookupPath) {
            $lines = & $nslookupPath $ip 2>$null
            $nslookupName = ''
            foreach ($line in $lines) {
                if ("$line" -match ':\s*([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})\s*$') {
                    $nslookupName = Normalize-Text $matches[1]
                }
            }
            if ($nslookupName) { return $nslookupName }
        }
    } catch { }
    try {
        $answer = Resolve-DnsName -Name $ip -Type PTR -DnsOnly -QuickTimeout -ErrorAction Stop |
            Where-Object { $_.NameHost } | Select-Object -First 1
        if ($answer) { return (Normalize-Text "$($answer.NameHost)".TrimEnd('.')) }
    } catch { }
    try {
        $hostEntry = [Net.Dns]::GetHostEntry($ip)
        $hostName = Normalize-Text "$($hostEntry.HostName)".TrimEnd('.')
        if ($hostName -and $hostName -ne $ip) { return $hostName }
    } catch { }
    ''
}
function Get-ReverseDnsMap([string[]]$ips) {
    $map = @{}
    foreach ($ip in @($ips | Sort-Object -Unique)) {
        $name = Resolve-ReverseDnsName $ip
        if ($name) { $map[$ip] = $name }
    }
    $map
}
function Get-ChannelNetworkName([string]$ip, [string]$com, [int]$to) {
    $rows = Invoke-SnmpWalk $ip '1.3.6.1.2.1.43.14.1.1.10' $com $to
    foreach ($row in $rows) {
        $value = Normalize-Text $row.Value 255
        if (-not $value) { continue }
        if ($value -match '(?i)(?:^|[;,\s])(?:name|printer|queue|pserver)\s*[:=]\s*([^;,]+)') {
            $candidate = Normalize-Text $matches[1]
            if ($candidate -and $candidate -notmatch '^\d+$') { return $candidate }
        }
        if ($value -match '(?i)(?:ipp|ipps|lpd)://([^/:;\s]+)') {
            $candidate = Normalize-Text $matches[1]
            if ($candidate -and $candidate -notmatch '^\d{1,3}(?:\.\d{1,3}){3}$') { return $candidate }
        }
    }
    ''
}
function Get-DirectoryPrinterMap {
    $map = @{}
    $searcher = $null
    $rootDse = $null
    $searchRoot = $null
    try {
        $rootDse = New-Object DirectoryServices.DirectoryEntry('LDAP://RootDSE')
        $namingContext = "$($rootDse.Properties['defaultNamingContext'].Value)"
        if (-not $namingContext) { return $map }
        $searchRoot = New-Object DirectoryServices.DirectoryEntry("LDAP://$namingContext")
        $searcher = New-Object DirectoryServices.DirectorySearcher($searchRoot)
        $searcher.Filter = '(objectCategory=printQueue)'
        $searcher.PageSize = 500
        $searcher.ClientTimeout = [TimeSpan]::FromSeconds(5)
        $searcher.ServerTimeLimit = [TimeSpan]::FromSeconds(5)
        foreach ($property in 'name','displayName','printerName','portName','uNCName','serverName','shortServerName','url') {
            [void]$searcher.PropertiesToLoad.Add($property)
        }
        foreach ($item in $searcher.FindAll()) {
            $props = $item.Properties
            $printerName = ''
            foreach ($property in 'printername','displayname','name') {
                if ($props[$property] -and $props[$property].Count -gt 0) {
                    $printerName = Normalize-Text "$($props[$property][0])"
                    if ($printerName) { break }
                }
            }
            $networkName = ''
            foreach ($property in 'portname','url','uncname') {
                foreach ($rawValue in @($props[$property])) {
                    $raw = Normalize-Text "$rawValue" 255
                    if (-not $raw) { continue }
                    if (-not $networkName -and $raw -match '(?i)(?:^|[_/:\\])([a-z0-9][a-z0-9.-]*\.[a-z]{2,})(?:$|[_/:\\])') {
                        $networkName = Normalize-Text $matches[1]
                    }
                    foreach ($match in [regex]::Matches($raw, '(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)')) {
                        $address = $match.Value
                        $validIp = $null
                        if ([Net.IPAddress]::TryParse($address, [ref]$validIp)) {
                            $map[$address] = [pscustomobject]@{
                                PrinterName = $printerName
                                NetworkName = $networkName
                                PortName = if ($props['portname'].Count -gt 0) { Normalize-Text "$($props['portname'][0])" } else { '' }
                            }
                        }
                    }
                }
            }
        }
    } catch { }
    finally {
        if ($searcher) { try { $searcher.Dispose() } catch { } }
        if ($searchRoot) { try { $searchRoot.Dispose() } catch { } }
        if ($rootDse) { try { $rootDse.Dispose() } catch { } }
    }
    $map
}
function Add-IppUInt16([System.Collections.Generic.List[byte]]$buffer, [int]$value) {
    $buffer.Add([byte](($value -shr 8) -band 0xFF))
    $buffer.Add([byte]($value -band 0xFF))
}
function Add-IppAttribute(
    [System.Collections.Generic.List[byte]]$buffer,
    [byte]$tag,
    [string]$name,
    [string]$value
) {
    $nameBytes = [Text.Encoding]::ASCII.GetBytes($name)
    $valueBytes = [Text.Encoding]::UTF8.GetBytes($value)
    $buffer.Add($tag)
    Add-IppUInt16 $buffer $nameBytes.Length
    if ($nameBytes.Length -gt 0) { $buffer.AddRange($nameBytes) }
    Add-IppUInt16 $buffer $valueBytes.Length
    if ($valueBytes.Length -gt 0) { $buffer.AddRange($valueBytes) }
}
function Read-IppUInt16([byte[]]$data, [ref]$offset) {
    if ($offset.Value + 2 -gt $data.Length) { return -1 }
    $value = ([int]$data[$offset.Value] -shl 8) -bor [int]$data[$offset.Value + 1]
    $offset.Value += 2
    $value
}
function Read-IppAttributes([byte[]]$data) {
    $result = @{}
    if ($null -eq $data -or $data.Length -lt 9) { return $result }
    $offset = 8
    $lastName = ''
    while ($offset -lt $data.Length) {
        $tag = $data[$offset]; $offset++
        if ($tag -eq 0x03) { break }
        if ($tag -le 0x0F) { $lastName = ''; continue }
        $nameLength = Read-IppUInt16 $data ([ref]$offset)
        if ($nameLength -lt 0 -or $offset + $nameLength -gt $data.Length) { break }
        if ($nameLength -gt 0) {
            $lastName = [Text.Encoding]::ASCII.GetString($data, $offset, $nameLength)
            $offset += $nameLength
        }
        $valueLength = Read-IppUInt16 $data ([ref]$offset)
        if ($valueLength -lt 0 -or $offset + $valueLength -gt $data.Length) { break }
        $value = [Text.Encoding]::UTF8.GetString($data, $offset, $valueLength)
        $offset += $valueLength
        if ($lastName -and -not $result.ContainsKey($lastName) -and (Test-UsefulText $value)) {
            $result[$lastName] = Normalize-Text $value 255
        }
    }
    $result
}
function Invoke-IppGetPrinterAttributes([string]$ip, [int]$timeoutMs) {
    $paths = '/ipp/print','/ipp/printer','/ipp'
    foreach ($path in $paths) {
        $printerUri = "ipp://${ip}${path}"
        $body = New-Object 'System.Collections.Generic.List[byte]'
        $body.AddRange([byte[]]@(0x01,0x01,0x00,0x0B,0x00,0x00,0x00,0x01,0x01))
        Add-IppAttribute $body 0x47 'attributes-charset' 'utf-8'
        Add-IppAttribute $body 0x48 'attributes-natural-language' 'ru'
        Add-IppAttribute $body 0x45 'printer-uri' $printerUri
        Add-IppAttribute $body 0x44 'requested-attributes' 'printer-name'
        Add-IppAttribute $body 0x44 '' 'printer-dns-sd-name'
        Add-IppAttribute $body 0x44 '' 'printer-info'
        Add-IppAttribute $body 0x44 '' 'printer-uri-supported'
        $body.Add(0x03)

        $request = $null
        $response = $null
        $requestStream = $null
        $responseStream = $null
        try {
            $request = [Net.HttpWebRequest]::Create("http://${ip}:631${path}")
            $request.Method = 'POST'
            $request.ContentType = 'application/ipp'
            $request.Accept = 'application/ipp'
            $request.Proxy = $null
            $request.Timeout = [Math]::Max(300, [Math]::Min(1500, $timeoutMs))
            $request.ReadWriteTimeout = $request.Timeout
            $request.ContentLength = $body.Count
            $requestStream = $request.GetRequestStream()
            $requestStream.Write($body.ToArray(), 0, $body.Count)
            $requestStream.Close(); $requestStream = $null
            $response = $request.GetResponse()
            $responseStream = $response.GetResponseStream()
            $memory = New-Object IO.MemoryStream
            $responseStream.CopyTo($memory)
            $attributes = Read-IppAttributes $memory.ToArray()
            $memory.Dispose()
            if ($attributes.Count -gt 0) {
                return [pscustomobject]@{
                    Detected = $true
                    PrinterName = Normalize-Text $attributes['printer-name']
                    DnsSdName = Normalize-Text $attributes['printer-dns-sd-name']
                    PrinterInfo = Normalize-Text $attributes['printer-info']
                    PrinterUri = Normalize-Text $attributes['printer-uri-supported']
                }
            }
        } catch { }
        finally {
            if ($requestStream) { try { $requestStream.Dispose() } catch { } }
            if ($responseStream) { try { $responseStream.Dispose() } catch { } }
            if ($response) { try { $response.Dispose() } catch { } }
            if ($request) { try { $request.Abort() } catch { } }
        }
    }
    [pscustomobject]@{ Detected=$false; PrinterName=''; DnsSdName=''; PrinterInfo=''; PrinterUri='' }
}
function Test-TcpPort([string]$ip, [int]$port, [int]$timeoutMs = 250) {
    $client = $null
    $async = $null
    try {
        $client = New-Object Net.Sockets.TcpClient
        $async = $client.BeginConnect($ip, $port, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne($timeoutMs)) { return $false }
        $client.EndConnect($async)
        $client.Connected
    } catch { $false }
    finally {
        if ($async -and $async.AsyncWaitHandle) { try { $async.AsyncWaitHandle.Close() } catch { } }
        if ($client) { try { $client.Close() } catch { } }
    }
}
function Get-EntitySerial([string]$ip, [string]$com, [int]$to, [string[]]$rejectValues) {
    $serialRoot = '1.3.6.1.2.1.47.1.1.1.1.11'
    $classRoot = '1.3.6.1.2.1.47.1.1.1.1.5'
    $serialRows = Invoke-SnmpWalk $ip $serialRoot $com $to
    if (-not $serialRows) { return '' }
    $classRows = Invoke-SnmpWalk $ip $classRoot $com $to
    $chassisIndexes = @($classRows | Where-Object { $_.Value -eq '3' } | ForEach-Object { Get-OidIndex $_.Oid })
    foreach ($idx in $chassisIndexes) {
        $candidate = $serialRows | Where-Object { (Get-OidIndex $_.Oid) -eq $idx } | Select-Object -First 1
        if ($candidate -and (Test-UsefulSerial $candidate.Value $rejectValues)) { return (Normalize-Text $candidate.Value 80) }
    }
    foreach ($row in $serialRows) {
        if (Test-UsefulSerial $row.Value $rejectValues) { return (Normalize-Text $row.Value 80) }
    }
    ''
}
function Get-Vendor([string]$sysObjectId, [string]$description) {
    $s = "$sysObjectId $description".ToLowerInvariant()
    if ($s -match 'kyocera|taskalfa|ecosys|1\.3\.6\.1\.4\.1\.1347') { return 'Kyocera' }
    if ($s -match 'hewlett|laserjet|\bhp\b|1\.3\.6\.1\.4\.1\.11(\.|$)') { return 'HP' }
    if ($s -match 'canon|imagerunner|1\.3\.6\.1\.4\.1\.1602') { return 'Canon' }
    if ($s -match 'xerox|workcentre|versalink|altalink|1\.3\.6\.1\.4\.1\.253') { return 'Xerox' }
    if ($s -match 'brother|1\.3\.6\.1\.4\.1\.2435') { return 'Brother' }
    if ($s -match 'ricoh|1\.3\.6\.1\.4\.1\.367') { return 'Ricoh' }
    if ($s -match 'konica|minolta|bizhub|1\.3\.6\.1\.4\.1\.18334') { return 'Konica Minolta' }
    if ($s -match 'samsung|1\.3\.6\.1\.4\.1\.236') { return 'Samsung' }
    if ($s -match 'sharp|1\.3\.6\.1\.4\.1\.1536') { return 'Sharp' }
    if ($s -match 'epson|1\.3\.6\.1\.4\.1\.1248') { return 'Epson' }
    if ($s -match 'lexmark|1\.3\.6\.1\.4\.1\.641') { return 'Lexmark' }
    ''
}
function Get-VendorSerial([string]$ip, [string]$vendor, [string]$com, [int]$to, [string[]]$rejectValues) {
    $oids = switch ($vendor) {
        'Kyocera'       { @('1.3.6.1.4.1.1347.43.5.1.1.28.0') }
        'HP'            { @('1.3.6.1.4.1.11.2.3.9.1.1.7.0') }
        'Canon'         { @('1.3.6.1.4.1.1602.1.2.1.4.0') }
        'Xerox'         { @('1.3.6.1.4.1.253.8.53.3.2.1.3.1') }
        'Brother'       { @('1.3.6.1.4.1.2435.2.3.9.1.2.1.5.2.0') }
        'Ricoh'         { @('1.3.6.1.4.1.367.3.2.1.2.1.4.0') }
        'Konica Minolta'{ @('1.3.6.1.4.1.18334.1.1.1.5.2.1.3.0') }
        'Samsung'       { @('1.3.6.1.4.1.236.11.5.1.1.1.4.0') }
        'Sharp'         { @('1.3.6.1.4.1.1536.1.3.1.6.2.1.1.5.1') }
        'Epson'         { @('1.3.6.1.4.1.1248.1.1.3.1.3.0') }
        'Lexmark'       { @('1.3.6.1.4.1.641.2.1.2.1.6.1') }
        default         { @() }
    }
    foreach ($oid in $oids) {
        $raw = Invoke-SnmpGet $ip $oid $com $to
        if ($vendor -eq 'HP' -and $raw) {
            if ($raw -match '(?i)(?:SERN|SERIALNUMBER)\s*[:=]\s*([^;,\x00]+)') { $raw = $matches[1] }
            else { $raw = '' }
        }
        if (Test-UsefulSerial $raw $rejectValues) { return (Normalize-Text $raw 80) }
    }
    ''
}
function Get-CounterNumber([string]$ip, [string]$oid, [string]$com, [int]$to) {
    $value = Invoke-SnmpGet $ip $oid $com $to
    if ($null -ne $value -and "$value" -match '^\d+$') { return [long]$value }
    return $null
}
$script:VerifiedKonicaModels = @('C308')
function Get-SplitCounters([string]$ip, [string]$vendor, [string]$model, [string]$com, [int]$to, [string]$total) {
    $result = [ordered]@{ Mono='-'; Color='-'; MonoSource='-'; ColorSource='-' }
    if ($vendor -eq 'Kyocera' -and $model -match '(?i)TASKalfa\s+305[01]ci\b') {
        $base = '1.3.6.1.4.1.1347.42.3.1.2.1.1'
        $parts = @{}
        foreach ($suffix in @('1.1','1.2','1.3','2.1','2.2','2.3')) {
            $parts[$suffix] = Get-CounterNumber $ip "$base.$suffix" $com $to
            if ($null -eq $parts[$suffix]) { return [pscustomobject]$result }
        }
        $mono = $parts['1.1'] + $parts['2.1']
        $color = $parts['1.2'] + $parts['1.3'] + $parts['2.2'] + $parts['2.3']
        if ($total -match '^\d+$' -and [math]::Abs(($mono + $color) - [long]$total) -gt 10) { return [pscustomobject]$result }
        $result.Mono = "$mono"; $result.Color = "$color"
        $result.MonoSource = "Kyocera 1347.42.3 ($base.1.1+$base.2.1)"
        $result.ColorSource = "Kyocera 1347.42.3 ($base.1.2+$base.1.3+$base.2.2+$base.2.3)"
    } elseif ($vendor -eq 'Konica Minolta' -and $model -match '(?i)bizhub\s+(C258|C308)\b' -and
        $script:VerifiedKonicaModels -contains $matches[1].ToUpperInvariant()) {
        if ($total -notmatch '^\d+$') { return [pscustomobject]$result }
        $base = '1.3.6.1.4.1.18334.1.1.1.5.7.2.2.1.5'
        $parts = @{}
        foreach ($suffix in @('1.1','1.2','2.1','2.2','3.1','4.1','4.2')) {
            $parts[$suffix] = Get-CounterNumber $ip "$base.$suffix" $com $to
            if ($null -eq $parts[$suffix]) { return [pscustomobject]$result }
        }
        $color = $parts['2.1'] + $parts['2.2'] + $parts['3.1'] + $parts['4.1'] + $parts['4.2']
        $mono = [long]$total - $color
        $monoCopyPrint = $parts['1.1'] + $parts['1.2']
        if ($mono -lt 0 -or $mono -lt $monoCopyPrint -or ($mono - $monoCopyPrint) -gt 10) { return [pscustomobject]$result }
        $result.Mono = "$mono"; $result.Color = "$color"
        $result.MonoSource = "Konica Total by Color: Printer-MIB Total - ($base.2.1+.2.2+.3.1+.4.1+.4.2)"
        $result.ColorSource = "Konica Total by Color: $base.2.1+.2.2+.3.1+.4.1+.4.2"
    }
    [pscustomobject]$result
}
function Get-PrinterInfo(
    [string]$ip,
    [string]$com,
    [int]$to,
    [string]$sysDescrHint = '',
    [hashtable]$directoryPrinters = $null,
    [hashtable]$dnsNames = $null,
    [bool]$includeSplit = $false
) {
    $sysDescr = Normalize-Text $sysDescrHint 255
    if (-not $sysDescr) { $sysDescr = Normalize-Text (Invoke-SnmpGet $ip '1.3.6.1.2.1.1.1.0' $com $to) 255 }
    if (-not $sysDescr) {
        return [pscustomobject]@{ IP=$ip; Type='-'; NetworkName='-'; PrinterName='-'; Model='-'; Serial='-'; Count='-'; Source='-'; Mono='-'; Color='-'; MonoSource='-'; ColorSource='-'; ReadAt=(Get-Date); Error='недоступен' }
    }

    $sysObjectId = Normalize-Text (Invoke-SnmpGet $ip '1.3.6.1.2.1.1.2.0' $com $to)
    $indexes = @(Get-PrinterIndexes $ip $com $to)
    $modelRows = @(Invoke-SnmpWalk $ip '1.3.6.1.2.1.25.3.2.1.3' $com $to)
    $model = Get-IndexedValue $modelRows $indexes
    if (-not $model) { $model = Normalize-Text (($sysDescr -split "`n")[0]) 120 }

    $printerNameRows = @(Invoke-SnmpWalk $ip '1.3.6.1.2.1.43.5.1.1.16' $com $to)
    $printerName = Get-IndexedValue $printerNameRows $indexes
    $directoryPrinter = $null
    if ($directoryPrinters -and $directoryPrinters.ContainsKey($ip)) {
        $directoryPrinter = $directoryPrinters[$ip]
        if (-not $printerName -and $directoryPrinter.PrinterName) { $printerName = $directoryPrinter.PrinterName }
    }
    $sysName = Normalize-Text (Invoke-SnmpGet $ip '1.3.6.1.2.1.1.5.0' $com $to)
    $dnsName = ''
    if ($dnsNames -and $dnsNames.ContainsKey($ip)) { $dnsName = Normalize-Text "$($dnsNames[$ip])" }
    elseif ($null -eq $dnsNames) { $dnsName = Resolve-ReverseDnsName $ip }
    $channelName = ''
    if (-not $dnsName -and -not $sysName -and -not $printerName) {
        $channelName = Get-ChannelNetworkName $ip $com $to
    }
    $ipp = $null
    if (-not $printerName -and -not $dnsName -and -not $sysName -and -not $channelName -and
        (Test-TcpPort $ip 631 250)) {
        $ipp = Invoke-IppGetPrinterAttributes $ip $to
    }
    if (-not $printerName -and $ipp -and $ipp.PrinterName) { $printerName = $ipp.PrinterName }
    if (-not $printerName -and $ipp -and $ipp.PrinterInfo) { $printerName = $ipp.PrinterInfo }
    if (-not $printerName) { $printerName = '-' }

    $networkName = $dnsName
    if (-not $networkName) { $networkName = $sysName }
    if (-not $networkName -and $directoryPrinter -and $directoryPrinter.NetworkName) { $networkName = $directoryPrinter.NetworkName }
    if (-not $networkName -and $ipp -and $ipp.DnsSdName) { $networkName = $ipp.DnsSdName }
    if (-not $networkName -and $ipp -and $ipp.PrinterUri -match '(?i)ipp(?:s)?://([^/:;\s]+)') {
        $uriHost = Normalize-Text $matches[1]
        if ($uriHost -and $uriHost -notmatch '^\d{1,3}(?:\.\d{1,3}){3}$') { $networkName = $uriHost }
    }
    if (-not $networkName -and $printerName -ne '-') { $networkName = $printerName }
    if (-not $networkName) { $networkName = $channelName }
    if (-not $networkName) { $networkName = '-' }

    $low = "$sysDescr $model $printerName".ToLowerInvariant()
    $vendor = Get-Vendor $sysObjectId "$sysDescr $model"
    $isPrinter = $indexes.Count -gt 0 -or $printerNameRows.Count -gt 0 -or ($ipp -and $ipp.Detected)
    if (-not $isPrinter) { foreach ($k in $kw) { if ($low.Contains($k)) { $isPrinter = $true; break } } }
    $serialRows = @(Invoke-SnmpWalk $ip '1.3.6.1.2.1.43.5.1.1.17' $com $to)
    $serial = ''
    $reject = @($model, $printerName, $networkName, $sysDescr)
    foreach ($idx in $indexes) {
        $candidate = $serialRows | Where-Object { (Get-OidIndex $_.Oid) -eq $idx } | Select-Object -First 1
        if ($candidate -and (Test-UsefulSerial $candidate.Value $reject)) { $serial = Normalize-Text $candidate.Value 80; break }
    }
    if (-not $serial) {
        foreach ($candidate in $serialRows) {
            if (Test-UsefulSerial $candidate.Value $reject) { $serial = Normalize-Text $candidate.Value 80; break }
        }
    }
    if (-not $serial) { $serial = Get-EntitySerial $ip $com $to $reject }
    if (-not $serial) {
        $serial = Get-VendorSerial $ip $vendor $com $to $reject
    }
    if (-not $serial) { $serial = '-' }

    $count = '-'; $source = '-'
    $kyoceraCount = ''
    if ($vendor -eq 'Kyocera') {
        $kyoceraCount = Invoke-SnmpGet $ip '1.3.6.1.4.1.1347.43.10.1.1.12.1.1' $com $to
    }
    if ($kyoceraCount -and $kyoceraCount -match '^\d+$' -and [long]$kyoceraCount -gt 0) {
        $count = $kyoceraCount; $source = 'Kyocera'
    } else {
        $countRows = Invoke-SnmpWalk $ip '1.3.6.1.2.1.43.10.2.1.4' $com $to
        $max = 0
        foreach ($row in $countRows) { if ($row.Value -match '^\d+$' -and [long]$row.Value -gt $max) { $max = [long]$row.Value } }
        if ($max -gt 0) { $count = "$max"; $source = 'Std' }
    }
    if ($count -ne '-') { $isPrinter = $true }
    $type = if ($isPrinter) { 'Принтер/МФУ' } else { 'Устройство' }
    $split = if ($includeSplit) { Get-SplitCounters $ip $vendor "$model $sysDescr" $com $to "$count" } else {
        [pscustomobject]@{ Mono='-'; Color='-'; MonoSource='-'; ColorSource='-' }
    }
    if ($includeSplit -and $vendor -eq 'Konica Minolta' -and $split.Mono -match '^\d+$' -and $split.Color -match '^\d+$') {
        $count = "$([long]$split.Mono + [long]$split.Color)"
        $source = 'Konica: копии + печать (ч/б + цвет)'
    }
    [pscustomobject]@{ IP=$ip; Type=$type; NetworkName=$networkName; PrinterName=$printerName; Model=$model; Serial=$serial; Count=$count; Source=$source; Mono=$split.Mono; Color=$split.Color; MonoSource=$split.MonoSource; ColorSource=$split.ColorSource; ReadAt=(Get-Date); Error='' }
}
function Add-Row($row) {
    [void]$sync.Results.Add($row)
    $rowType = "$($row.Type)"
    $rowCount = "$($row.Count)"
    if ($rowType -like 'Принтер*' -or ($rowCount -match '^\d+$' -and [long]$rowCount -gt 0)) {
        $sync.PrinterCount = [int]$sync.PrinterCount + 1
    }
    if ("$($row.Serial)" -eq '-') {
        $sync.MissingSerialCount = [int]$sync.MissingSerialCount + 1
    }
    if ("$($row.Error)" -eq 'недоступен') {
        $sync.UnavailableCount = [int]$sync.UnavailableCount + 1
    }
}

function Normalize-ReportSerial([string]$value) {
    if ([string]::IsNullOrWhiteSpace($value)) { return '' }
    return ([regex]::Replace($value, '\s+', '')).ToUpperInvariant()
}
function Test-ReportIPv4([string]$value) {
    $address = $null
    return [System.Net.IPAddress]::TryParse($value, [ref]$address) -and
        $address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and
        $value -match '^\d{1,3}(?:\.\d{1,3}){3}$'
}
function Get-ReportNumber($value) {
    if ($null -eq $value) { return $null }
    $text = [regex]::Replace("$value", '[\s\u00a0]', '')
    if ($text -notmatch '^\d+$') { return $null }
    try { return [long]::Parse($text) } catch { return $null }
}
function Get-ReportMode([string]$description, [bool]$repeated) {
    if ($description -match '(?i)(ч\s*/\s*б|черн(?:о)?-?бел|монохром)') { return 'Mono' }
    if ($description -match '(?i)(\(\s*цв|цветн|\bcolor\b)') { return 'Color' }
    if ($repeated) { return 'Unknown' }
    return 'Total'
}
function Release-Com($object) {
    if ($null -ne $object -and [Runtime.InteropServices.Marshal]::IsComObject($object)) {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($object)
    }
}
function Get-ReportFileHash([string]$path) {
    $stream = [IO.File]::OpenRead($path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
    finally { $sha.Dispose(); $stream.Dispose() }
}
function New-ReportExcel {
    $excel = New-Object -ComObject Excel.Application
    $excel.Visible = $false
    $excel.DisplayAlerts = $false
    $excel.AskToUpdateLinks = $false
    $excel.AutomationSecurity = 3
    return $excel
}
function Get-ReportSheetProtection($sheet) {
    if (-not $sheet.ProtectContents) { return $null }
    $p = $sheet.Protection
    [pscustomobject]@{
        Drawing=[bool]$sheet.ProtectDrawingObjects; Contents=[bool]$sheet.ProtectContents
        Scenarios=[bool]$sheet.ProtectScenarios; Selection=[int]$sheet.EnableSelection
        FormatCells=[bool]$p.AllowFormattingCells; FormatColumns=[bool]$p.AllowFormattingColumns
        FormatRows=[bool]$p.AllowFormattingRows; InsertColumns=[bool]$p.AllowInsertingColumns
        InsertRows=[bool]$p.AllowInsertingRows; InsertLinks=[bool]$p.AllowInsertingHyperlinks
        DeleteColumns=[bool]$p.AllowDeletingColumns; DeleteRows=[bool]$p.AllowDeletingRows
        Sort=[bool]$p.AllowSorting; Filter=[bool]$p.AllowFiltering; Pivot=[bool]$p.AllowUsingPivotTables
    }
}
function Restore-ReportSheetProtection($sheet, $state) {
    if ($null -eq $state) { return }
    $sheet.Protect('', $state.Drawing, $state.Contents, $state.Scenarios, $false,
        $state.FormatCells, $state.FormatColumns, $state.FormatRows,
        $state.InsertColumns, $state.InsertRows, $state.InsertLinks,
        $state.DeleteColumns, $state.DeleteRows, $state.Sort, $state.Filter, $state.Pivot)
    $sheet.EnableSelection = $state.Selection
    if (-not $sheet.ProtectContents) { throw 'Не удалось вернуть защиту листа после записи H.' }
}
function Run-ReportPreview([string]$path, [string]$com, [int]$to) {
    $excel = $null; $book = $null
    $sync.ReportError = ''; $sync.ReportRows = @(); $sync.ReportFileHash = ''; $sync.ReportPreview = $null
    $sync.ReportReady = 0; $sync.ReportSkipped = 0; $sync.ReportIPReady = 0
    try {
        if (-not [IO.File]::Exists($path)) { throw "Файл отчёта не найден: $path" }
        if ([IO.Path]::GetExtension($path).ToLowerInvariant() -notin @('.xls', '.xlsx')) {
            throw 'Поддерживаются только .xls и .xlsx.'
        }
        $sourceHash = Get-ReportFileHash $path
        $excel = New-ReportExcel
        $book = $excel.Workbooks.Open($path, 0, $true)
        if (-not $book.ReadOnly) { throw 'Excel не открыл источник только для чтения.' }
        $records = New-Object System.Collections.ArrayList
        for ($sheetIndex = 1; $sheetIndex -le $book.Worksheets.Count; $sheetIndex++) {
            $sheet = $book.Worksheets.Item($sheetIndex)
            try {
                $headers = @([string]$sheet.Cells.Item(4,5).Text, [string]$sheet.Cells.Item(4,7).Text,
                    [string]$sheet.Cells.Item(4,8).Text, [string]$sheet.Cells.Item(5,8).Text,
                    [string]$sheet.Cells.Item(5,9).Text)
                if ($headers[0] -notmatch 'серийн' -or $headers[1] -notmatch '(?i)IP' -or
                    $headers[2] -notmatch 'показани' -or $headers[3] -notmatch 'пред' -or
                    $headers[4] -notmatch 'отчетн') { continue }
                $lastRow = [Math]::Min(10000, [int]($sheet.UsedRange.Row + $sheet.UsedRange.Rows.Count - 1))
                for ($row = 6; $row -le $lastRow; $row++) {
                    $serial = [string]$sheet.Cells.Item($row,5).Text
                    if ($serial -eq '' -or $serial -match 'Отчет предоставил|Итого') { continue }
                    if ($null -eq (Get-ReportNumber $sheet.Cells.Item($row,2).Value2)) { continue }
                    $cell = $sheet.Cells.Item($row,9)
                    $ipCell = $sheet.Cells.Item($row,7)
                    $current = $cell.Value2
                    $placeholder = $null -eq $current -or [string]::IsNullOrWhiteSpace("$current") -or
                        "$current".Trim() -match '^(?i:заполняет клиент)$'
                    $existingNumber = Get-ReportNumber $current
                    [void]$records.Add([pscustomobject]@{
                        Sheet=[string]$sheet.Name; Row=$row; Serial=$serial
                        SerialKey=(Normalize-ReportSerial $serial)
                        IP=([string]$ipCell.Text).Trim(); FoundIP=''; MatchSource=''
                        IPHasFormula=[bool]$ipCell.HasFormula; IPAfter=([string]$ipCell.Text).Trim()
                        IPResult='Нет совпадения'
                        Description=[string]$sheet.Cells.Item($row,4).Text
                        Previous=(Get-ReportNumber $sheet.Cells.Item($row,8).Value2)
                        Existing=$existingNumber
                        ExistingText=if ($null -eq $current) { '' } else { [string]$cell.Text }
                        Candidate=(($placeholder -or $null -ne $existingNumber) -and -not $cell.HasFormula)
                        Mode=''; Value=''; ReadAt=''; Source=''; Note=''; Reason=''; Status='Пропущено'
                    })
                }
            } finally { Release-Com $sheet }
        }
        $book.Close($false); Release-Com $book; $book = $null
        if ($records.Count -eq 0) { throw 'Не найдены строки отчёта с ожидаемыми заголовками E/G/H/I.' }
        if ((Get-ReportFileHash $path) -ne $sourceHash) { throw 'Исходный файл изменился во время чтения.' }

        $serialCounts = @{}
        foreach ($record in $records) {
            if (-not $serialCounts.ContainsKey($record.SerialKey)) { $serialCounts[$record.SerialKey] = 0 }
            $serialCounts[$record.SerialKey]++
        }
        $devices = @{}
        $fileTargets = @()
        $sync.ReportTargetCount = 0
        $sync.ReportWideSearchUsed = $false
        if ($sync.ReportAddressMode -in @('file','combined')) {
            $fileTargets = @($records | Where-Object { $_.SerialKey -and $_.SerialKey -ne '-' -and (Test-ReportIPv4 $_.IP) } |
                ForEach-Object { $_.IP } | Sort-Object -Unique)
            $sync.ReportTargetCount = $fileTargets.Count
            $index = 0
            foreach ($ip in $fileTargets) {
                $index++
                $sync.Status = "IP из отчёта: $index из $($fileTargets.Count) — $ip"
                $sync.Progress = [int](35 * $index / [Math]::Max(1, $fileTargets.Count))
                $devices[$ip] = Get-PrinterInfo $ip $com $to '' @{} @{} $true
                Add-Row $devices[$ip]
            }
        }
        $needsWideSearch = $sync.ReportAddressMode -eq 'custom'
        if ($sync.ReportAddressMode -eq 'combined') {
            foreach ($record in $records) {
                if (-not $record.SerialKey -or $record.SerialKey -eq '-') { continue }
                if (-not (Test-ReportIPv4 $record.IP)) { $needsWideSearch = $true; break }
                $deviceAtReportIP = $devices[$record.IP]
                if (-not $deviceAtReportIP -or $deviceAtReportIP.Error -or
                    (Normalize-ReportSerial "$($deviceAtReportIP.Serial)") -cne $record.SerialKey) {
                    $needsWideSearch = $true; break
                }
            }
        }
        if ($needsWideSearch) {
            $sync.ReportWideSearchUsed = $true
            if ($sync.ReportInputKind -eq 'scan') {
                $expanded = Expand-Subnets $sync.Subnet
                $targets = @($expanded | Sort-Object -Unique)
                if ($targets.Count -eq 0) { throw 'Не указаны подсети для широкого поиска.' }
                foreach ($ip in $targets) {
                    if (-not (Test-ReportIPv4 "$ip")) { throw "Некорректный IP в подсетях: $ip" }
                }
                $sync.ReportTargetCount = [int]$sync.ReportTargetCount + $targets.Count
                $found = @{}
                for ($offset = 0; $offset -lt $targets.Count; $offset += 255) {
                    $last = [Math]::Min($offset + 254, $targets.Count - 1)
                    $slice = [string[]]$targets[$offset..$last]
                    $sync.Status = "Широкий поиск: $($last + 1) из $($targets.Count) адресов"
                    $sync.Progress = 35 + [int](35 * ($last + 1) / $targets.Count)
                    $part = Invoke-SnmpSweep -IPs $slice -Community $com -CollectMs ($to + 500)
                    foreach ($ip in $part.Keys) { $found[$ip] = $part[$ip] }
                }
                $targets = @($found.Keys | Sort-Object { try { [version]$_ } catch { $_ } })
            } else {
                $targets = @($sync.IPs -split '[,\s]+' | Where-Object { $_ } | Sort-Object -Unique)
                if ($targets.Count -eq 0) { throw 'Не указаны IP для широкого поиска.' }
                foreach ($ip in $targets) {
                    if (-not (Test-ReportIPv4 "$ip")) { throw "Некорректный IP: $ip" }
                }
                $sync.ReportTargetCount = [int]$sync.ReportTargetCount + $targets.Count
            }
            $index = 0
            foreach ($ip in $targets) {
                $index++
                if ($devices.ContainsKey($ip)) { continue }
                $sync.Status = "Широкий SNMP: $index из $($targets.Count) — $ip"
                $sync.Progress = 70 + [int](15 * $index / [Math]::Max(1, $targets.Count))
                $hint = if ($sync.ReportInputKind -eq 'scan') { $found[$ip] } else { '' }
                $devices[$ip] = Get-PrinterInfo $ip $com $to $hint @{} @{} $true
                Add-Row $devices[$ip]
            }
        }
        if ($sync.ReportAddressMode -notin @('file','custom','combined')) {
            throw 'Не выбран источник IP для отчёта.'
        }

        $bySerial = @{}
        foreach ($ip in $devices.Keys) {
            $device = $devices[$ip]
            if ($device.Error -or "$($device.Serial)" -eq '-') { continue }
            $key = Normalize-ReportSerial "$($device.Serial)"
            if (-not $key) { continue }
            if (-not $bySerial.ContainsKey($key)) { $bySerial[$key] = @{} }
            $bySerial[$key][$ip] = $device
        }
        foreach ($record in $records) {
            $record.Mode = Get-ReportMode $record.Description ($serialCounts[$record.SerialKey] -gt 1)
            if (-not $record.SerialKey -or $record.SerialKey -eq '-') {
                $record.Reason = 'Нет серийного номера в E'; continue
            }
            if ($sync.ReportAddressMode -eq 'file') {
                if (-not (Test-ReportIPv4 $record.IP)) {
                    $record.Reason = 'Нет корректного IP в G (включая USB)'; continue
                }
                $device = $devices[$record.IP]
                if (-not $device -or $device.Error -or $device.Serial -eq '-') {
                    $record.Reason = 'Устройство или серийный номер недоступны по SNMP'; continue
                }
                if ((Normalize-ReportSerial "$($device.Serial)") -cne $record.SerialKey) {
                    $record.Reason = "Серийный номер не совпадает: SNMP=$($device.Serial)"; continue
                }
                if ($bySerial[$record.SerialKey].Count -gt 1) {
                    $record.Reason = 'Неоднозначный серийный номер у опрошенных устройств'; continue
                }
                $record.MatchSource = 'IP из отчёта'
            } elseif ($sync.ReportAddressMode -eq 'custom') {
                if (-not $bySerial.ContainsKey($record.SerialKey)) {
                    $record.Reason = 'Серийный номер не найден среди моих IP/подсетей'; continue
                }
                if ($bySerial[$record.SerialKey].Count -ne 1) {
                    $record.Reason = 'Неоднозначный серийный номер у опрошенных устройств'; continue
                }
                $matchedIP = @($bySerial[$record.SerialKey].Keys)[0]
                $device = $bySerial[$record.SerialKey][$matchedIP]
                $record.MatchSource = 'Мои IP/подсети'
            } else {
                if (-not $bySerial.ContainsKey($record.SerialKey)) {
                    $atReportIP = if (Test-ReportIPv4 $record.IP) { $devices[$record.IP] } else { $null }
                    if ($atReportIP -and -not $atReportIP.Error -and $atReportIP.Serial -ne '-' -and
                        (Normalize-ReportSerial "$($atReportIP.Serial)") -cne $record.SerialKey) {
                        $record.Reason = "Серийный номер по G: $($atReportIP.Serial); в E: $($record.Serial). В широкой области совпадение не найдено"
                    } else {
                        $record.Reason = 'Серийный номер не найден после проверки IP и широкого SNMP'
                    }
                    continue
                }
                if ($bySerial[$record.SerialKey].Count -ne 1) {
                    $record.Reason = 'Неоднозначный серийный номер у опрошенных устройств'; continue
                }
                $matchedIP = @($bySerial[$record.SerialKey].Keys)[0]
                $device = $bySerial[$record.SerialKey][$matchedIP]
                $record.MatchSource = if ($record.IP -eq $matchedIP) { 'IP из отчёта' } else { 'Широкий SNMP' }
            }
            $record.FoundIP = "$($device.IP)"
            if (-not (Test-ReportIPv4 $record.FoundIP)) {
                $record.Reason = 'У найденного устройства некорректный IP'; continue
            }
            if ($record.IP -eq $record.FoundIP) {
                $record.IPResult = 'Без изменений'
            } elseif ($record.IPHasFormula) {
                $record.IPResult = 'Пропущено: формула в G'
            } else {
                $record.IPAfter = $record.FoundIP
                $record.IPResult = 'Будет обновлён'
            }
            if ($sync.ReportAddressMode -in @('custom','combined')) {
                if ($record.IP -eq '') { $record.Note = 'IP отсутствует в отчёте' }
                elseif ($record.IP -eq 'USB') { $record.Note = 'В отчёте указан USB' }
                elseif ($record.IP -ne $record.FoundIP) { $record.Note = 'IP в отчёте отличается от найденного' }
            }
            if (-not $record.Candidate) { $record.Reason = 'В I формула или нечисловое значение'; continue }
            if ($record.Mode -eq 'Unknown') {
                $record.Reason = 'Неизвестный тип счётчика для повторяющегося серийного номера'; continue
            }
            switch ($record.Mode) {
                'Mono'  { $reading = $device.Mono;  $readingSource = $device.MonoSource }
                'Color' { $reading = $device.Color; $readingSource = $device.ColorSource }
                default { $reading = $device.Count; $readingSource = $device.Source }
            }
            $number = Get-ReportNumber $reading
            if ($null -eq $number) {
                $record.Reason = "Нет проверенного счётчика $($record.Mode) для этой модели"; continue
            }
            $record.Value = "$number"; $record.Source = "$readingSource"
            $record.ReadAt = $device.ReadAt.ToString('yyyy-MM-dd HH:mm:ss')
            if ($null -eq $record.Previous) { $record.Reason = 'Нет числового прошлого показания в H'; continue }
            if ($number -lt $record.Previous) {
                $record.Reason = "Текущее показание $number меньше H=$($record.Previous)"; continue
            }
            if ($null -ne $record.Existing -and $number -lt $record.Existing) {
                $record.Reason = "Текущее показание $number меньше уже записанного I=$($record.Existing)"; continue
            }
            $record.Status = 'Готово'
        }
        $previewRows = [object[]]$records.ToArray()
        $sync.ReportRows = $previewRows
        $sync.ReportFileHash = $sourceHash
        $sync.ReportPreview = [pscustomobject]@{ Path=$path; FileHash=$sourceHash; Rows=$previewRows }
        $sync.ReportReady = @($records | Where-Object Status -eq 'Готово').Count
        $sync.ReportIPReady = @($records | Where-Object IPResult -eq 'Будет обновлён').Count
        $sync.ReportSkipped = $records.Count - $sync.ReportReady
        $sync.Progress = 100
        $sync.Status = "Счётчики: $($sync.ReportReady), IP для обновления: $($sync.ReportIPReady), пропущено: $($sync.ReportSkipped)"
    } catch {
        $sync.ReportError = $_.Exception.Message
        $sync.ReportRows = @(); $sync.ReportFileHash = ''; $sync.ReportPreview = $null
        $sync.Status = "Ошибка сопоставления: $($sync.ReportError)"
    } finally {
        if ($book) { try { $book.Close($false) } catch {}; Release-Com $book }
        if ($excel) { try { $excel.Quit() } catch {}; Release-Com $excel }
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    }
}
function Run-ReportSave([string]$path, $preview) {
    $excel = $null; $sourceBook = $null; $copyBook = $null
    $sync.ReportError = ''; $sync.ReportOutput = ''; $sync.ReportIPsUpdated = 0
    $output = ''
    try {
        if ($null -eq $preview) { throw 'Результат поиска не передан в сохранение. Повторите проверку.' }
        if ($preview.Path -ne $path) { throw 'После проверки выбран другой отчёт. Повторите проверку.' }
        if (-not $preview.FileHash) { throw 'У предпросмотра нет отпечатка файла. Повторите проверку.' }
        if ($null -eq $preview.Rows -or $preview.Rows.Count -eq 0) {
            throw 'У предпросмотра нет строк отчёта. Повторите проверку.'
        }
        $previewRows = $preview.Rows
        $previewFileHash = $preview.FileHash
        if ((Get-ReportFileHash $path) -ne $previewFileHash) {
            throw 'Исходный отчёт изменился после предпросмотра. Повторите поиск.'
        }
        $excel = New-ReportExcel
        $sourceBook = $excel.Workbooks.Open($path, 0, $true)
        if (-not $sourceBook.ReadOnly) { throw 'Excel не открыл источник только для чтения.' }
        if ((Get-ReportFileHash $path) -ne $previewFileHash) {
            throw 'Исходный отчёт изменился после предпросмотра. Повторите поиск.'
        }
        $directory = [IO.Path]::GetDirectoryName($path)
        $name = [IO.Path]::GetFileNameWithoutExtension($path)
        $ext = [IO.Path]::GetExtension($path)
        $stem = Join-Path $directory "${name}_заполнено_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
        $output = "$stem$ext"; $suffix = 1
        while ([IO.File]::Exists($output)) {
            $output = "${stem}_$suffix$ext"; $suffix++
        }
        $sync.Status = 'Сохраняю отчёт в новый файл...'
        $sourceBook.SaveCopyAs($output)
        $sourceBook.Close($false); Release-Com $sourceBook; $sourceBook = $null
        $copyBook = $excel.Workbooks.Open($output, 0, $false)
        if ($copyBook.ReadOnly) { throw 'Копия отчёта открылась только для чтения.' }
        foreach ($record in $previewRows) {
            if ($record.Status -ne 'Готово' -and $record.IPResult -ne 'Будет обновлён') { continue }
            $sheet = $copyBook.Worksheets.Item($record.Sheet)
            try {
                if ($record.IPResult -eq 'Будет обновлён') {
                    try {
                        $ipCell = $sheet.Cells.Item($record.Row,7)
                        if ($ipCell.HasFormula) {
                            $record.IPResult = 'Пропущено: формула в G'; $record.IPAfter = $record.IP
                        } elseif (([string]$ipCell.Text).Trim() -ne $record.IP) {
                            $record.IPResult = 'Пропущено: G изменилась'; $record.IPAfter = $record.IP
                        } elseif (-not (Test-ReportIPv4 $record.FoundIP)) {
                            $record.IPResult = 'Пропущено: некорректный IP'; $record.IPAfter = $record.IP
                        } else {
                            [void]$ipCell.GetType().InvokeMember('Value2', [Reflection.BindingFlags]::SetProperty,
                                $null, $ipCell, @([string]$record.FoundIP))
                            $record.IPResult = 'Обновлён'
                        }
                    } catch {
                        $record.IPResult = "Ошибка записи G: $($_.Exception.Message)"
                        $record.IPAfter = $record.IP
                    }
                }
                if ($record.Status -eq 'Готово') {
                    $cell = $sheet.Cells.Item($record.Row,9)
                    $copyValue = $cell.Value2
                    $copyWritable = $null -eq $copyValue -or [string]::IsNullOrWhiteSpace("$copyValue") -or
                        "$copyValue".Trim() -match '^(?i:заполняет клиент)$' -or
                        $null -ne (Get-ReportNumber $copyValue)
                    if ($cell.HasFormula -or -not $copyWritable) {
                        $record.Status = 'Пропущено'; $record.Reason = 'Ячейка I изменилась перед сохранением'; $record.Value = ''
                    } else {
                        $previousCell = $sheet.Cells.Item($record.Row,8)
                        $previousValue = $previousCell.Value2
                        $previousNumber = Get-ReportNumber $previousValue
                        if ($null -eq $previousNumber -or $previousNumber -ne $record.Previous) {
                            $record.Status = 'Пропущено'; $record.Reason = 'Прошлое показание H изменилось перед сохранением'; $record.Value = ''
                            continue
                        }
                        if (-not $previousCell.HasFormula -and $previousValue -is [string]) {
                            $protection = Get-ReportSheetProtection $sheet
                            $unprotected = $false
                            try {
                                if ($protection -and $previousCell.Locked) {
                                    $sheet.Unprotect()
                                    $unprotected = $true
                                }
                                [void]$previousCell.GetType().InvokeMember('Value2', [Reflection.BindingFlags]::SetProperty,
                                    $null, $previousCell, @([double]$previousNumber))
                            } catch {
                                $record.Status = 'Пропущено'; $record.Reason = "Не удалось преобразовать текст H в число: $($_.Exception.Message)"; $record.Value = ''
                                continue
                            } finally {
                                if ($unprotected) { Restore-ReportSheetProtection $sheet $protection }
                            }
                        }
                        $readingValue = [double]::Parse([string]$record.Value, [Globalization.CultureInfo]::InvariantCulture)
                        [void]$cell.GetType().InvokeMember('Value2', [Reflection.BindingFlags]::SetProperty, $null, $cell, @($readingValue))
                        $record.Status = 'Заполнено'
                    }
                }
            } finally { Release-Com $sheet }
        }
        $copyBook.Save()
        $copyBook.Close($false); Release-Com $copyBook; $copyBook = $null
        $sync.ReportFilled = @($previewRows | Where-Object Status -eq 'Заполнено').Count
        $sync.ReportIPsUpdated = @($previewRows | Where-Object IPResult -eq 'Обновлён').Count
        $sync.ReportSkipped = $previewRows.Count - $sync.ReportFilled
        $sync.ReportOutput = $output
        $sync.Progress = 100
        $sync.Status = "Готово: счётчиков $($sync.ReportFilled), IP обновлено $($sync.ReportIPsUpdated), счётчиков пропущено $($sync.ReportSkipped)"
    } catch {
        $sync.ReportError = "$($_.Exception.Message) | $($_.ScriptStackTrace)"
        $sync.Status = "Ошибка сохранения: $($sync.ReportError)"
    } finally {
        if ($copyBook) { try { $copyBook.Close($false) } catch {}; Release-Com $copyBook }
        if ($sourceBook) { try { $sourceBook.Close($false) } catch {}; Release-Com $sourceBook }
        if ($excel) { try { $excel.Quit() } catch {}; Release-Com $excel }
        [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    }
}
function Find-PrinterBySerial {
    param(
        [string[]]$Serials,
        [string[]]$IPs,
        [string]$Community,
        [int]$TimeoutMs,
        [hashtable]$DnsNames
    )
    $wanted = @{}
    foreach ($s in $Serials) {
        $k = Normalize-ReportSerial $s
        if ($k -and -not $wanted.ContainsKey($k)) { $wanted[$k] = "$s".Trim() }
    }
    if ($wanted.Count -eq 0) {
        return [pscustomobject]@{ MatchIPs = 0; UniqueSerials = 0; RequestedCount = 0 }
    }
    $foundSerials = @{}
    $matchIPs = 0
    $i = 0
    foreach ($ip in $IPs) {
        $i++
        $sync.Status = "Серийник: $i из $($IPs.Count) — $ip"
        $sync.Progress = [int](100 * $i / [Math]::Max(1, $IPs.Count))
        $info = Get-PrinterInfo $ip $Community $TimeoutMs '' @{} $DnsNames $false
        $label = ''
        $isMatch = $false
        if ($info.Error -eq 'недоступен') {
            $label = 'недоступен'
        } elseif ("$($info.Serial)" -eq '-') {
            $label = 'серийник не прочитан'
        } else {
            $k = Normalize-ReportSerial "$($info.Serial)"
            if ($k -and $wanted.ContainsKey($k)) {
                $label = "✓ $($wanted[$k])"
                $isMatch = $true
                $matchIPs++
                $foundSerials[$k] = $true
            } else {
                $label = '—'
            }
        }
        [void]$sync.Results.Add([pscustomobject]@{
            IP = $info.IP; NetworkName = $info.NetworkName; PrinterName = $info.PrinterName
            Model = $info.Model; Serial = $info.Serial; Count = $info.Count; Source = $info.Source
            Match = $isMatch; Status = $label; ReadAt = $info.ReadAt; Error = $info.Error
        })
        if ("$($info.Serial)" -eq '-')    { $sync.MissingSerialCount = [int]$sync.MissingSerialCount + 1 }
        if ($info.Error -eq 'недоступен') { $sync.UnavailableCount    = [int]$sync.UnavailableCount    + 1 }
    }
    [pscustomobject]@{ MatchIPs = $matchIPs; UniqueSerials = $foundSerials.Count; RequestedCount = $wanted.Count }
}

$kw = 'printer','mfp','kyocera','laserjet','hp ','canon','xerox','brother','samsung','konica','sharp','ricoh','epson','lexmark','taskalfa','ecosys','imagerunner','workcentre','bizhub'
$com = $sync.Community; $to = $sync.Timeout
$sync.Done = $false; $sync.Progress = 0; $sync.Status = 'Подготовка...'
$sync.PrinterCount = 0; $sync.MissingSerialCount = 0; $sync.UnavailableCount = 0
$directoryPrinters = @{}

if ($sync.Mode -eq 'report-preview') {
    Run-ReportPreview $sync.ReportPath $com $to
    $sync.Done = $true
    return
}
if ($sync.Mode -eq 'report-save') {
    Run-ReportSave $sync.ReportPath $savePreview
    $sync.Done = $true
    return
}
if ($sync.Mode -eq 'serial-search') {
    $serials = @($sync.Serials -split "`r?`n" | Where-Object { $_ -and $_.Trim() })
    if ($serials.Count -eq 0) {
        $sync.Status = 'Ошибка: не заданы серийные номера'; $sync.Done = $true; return
    }
    if ($sync.SerialInputKind -eq 'scan') {
        $all = Expand-Subnets $sync.Subnet
        if ($all.Count -eq 0) { $sync.Status = 'Ошибка: IP не сгенерировано'; $sync.Done = $true; return }
        $sync.Status = "Sweep: $($all.Count) адресов..."
        $found = @{}
        for ($s = 0; $s -lt $all.Count; $s += 255) {
            $last  = [Math]::Min($s + 254, $all.Count - 1)
            $slice = [string[]]$all[$s..$last]
            $sync.Status = "Sweep: $($last + 1) из $($all.Count) адресов"
            $part  = Invoke-SnmpSweep -IPs $slice -Community $com -CollectMs ($to + 500)
            foreach ($k in $part.Keys) { $found[$k] = $part[$k] }
        }
        $targets = @($found.Keys | Sort-Object { try { [version]$_ } catch { $_ } })
    } else {
        $targets = @($sync.IPs -split '[,\s]+' | Where-Object { $_ } | Sort-Object -Unique)
        foreach ($ip in $targets) {
            if (-not (Test-ReportIPv4 "$ip")) { $sync.Status = "Ошибка: некорректный IP $ip"; $sync.Done = $true; return }
        }
    }
    if ($targets.Count -eq 0) { $sync.Status = 'Ошибка: нет адресов для опроса'; $sync.Done = $true; return }
    $sync.Status = "DNS: получаю имена для $($targets.Count) IP..."
    $dnsNames = Get-ReverseDnsMap @($targets)
    $result = Find-PrinterBySerial -Serials $serials -IPs $targets -Community $com -TimeoutMs $to -DnsNames $dnsNames
    $sync.SerialMatchCount     = $result.UniqueSerials
    $sync.SerialRequestedCount = $result.RequestedCount
    $sync.Progress = 100
    $sync.Status   = "Готово: найдено $($result.UniqueSerials) из $($result.RequestedCount) серийников, совпавших IP: $($result.MatchIPs)"
    $sync.Done = $true
    return
}

if ($sync.Mode -eq 'scan') {
    $ips = Expand-Subnets $sync.Subnet
    if ($ips.Count -eq 0) { $sync.Status = 'Ошибка: IP не сгенерировано'; $sync.Done = $true; return }
    $sync.Status = "Сканирую $($ips.Count) IP (SNMP-sweep)..."
    $found = @{}
    if ($ips.Count -le 256) {
        $found = Invoke-SnmpSweep -IPs $ips -Community $com -CollectMs ($to + 500)
    } else {
        $chunk = 255; $total = $ips.Count
        for ($s = 0; $s -lt $total; $s += $chunk) {
            $slice = $ips[$s..([Math]::Min($s + $chunk - 1, $total - 1))]
            $sync.Status = "Sweep: $s / $total"; $sync.Progress = [int](100 * $s / $total)
            $part = Invoke-SnmpSweep -IPs $slice -Community $com -CollectMs ($to + 500)
            foreach ($k in $part.Keys) { $found[$k] = $part[$k] }
        }
    }
    $sync.Progress = 70
    $sorted = $found.Keys | Sort-Object { try { [version]$_ } catch { $_ } }
    $sync.Status = "Найдено $($found.Count) устройств. Получаю сетевые имена..."
    $dnsNames = Get-ReverseDnsMap @($sorted)
    $sync.Status = "DNS: $($dnsNames.Count) имён. Опрашиваю счётчики..."
    $i = 0
    foreach ($ip in $sorted) {
        $i++; $sync.Progress = 70 + [int](25 * $i / [Math]::Max(1, $sorted.Count))
        Add-Row (Get-PrinterInfo $ip $com $to $found[$ip] $directoryPrinters $dnsNames)
    }
} else {
    $ips = ($sync.IPs -split '[,\s]+' | Where-Object { $_ })
    $sync.Status = "Получаю сетевые имена для $($ips.Count) IP..."
    $dnsNames = Get-ReverseDnsMap @($ips)
    $sync.Status = "DNS: $($dnsNames.Count) имён. Опрашиваю $($ips.Count) IP..."
    $i = 0
    foreach ($ip in $ips) {
        $i++; $sync.Progress = [int](95 * $i / [Math]::Max(1, $ips.Count))
        Add-Row (Get-PrinterInfo $ip $com $to '' $directoryPrinters $dnsNames)
    }
}

$sync.Progress = 100
$sync.Status = 'Готово (v2.11 PS5.1)'
$sync.Done = $true
'@

# ===== Shared state (synchronized, accessible from runspace + UI) =====
$sync = [hashtable]::Synchronized(@{
    Results = [System.Collections.ArrayList]::Synchronized([System.Collections.ArrayList]::new())
    Progress = 0
    Status = ''
    Done = $true
    Mode = 'scan'
    Subnet = ''
    IPs = ''
    Community = $Community
    Timeout = 1500
    LastSeen = 0
    PrinterCount = 0
    MissingSerialCount = 0
    UnavailableCount = 0
    ReportPath = ''
    ReportFilled = 0
    ReportSkipped = 0
    ReportOutput = ''
    ReportIPReady = 0
    ReportIPsUpdated = 0
    ReportError = ''
    ReportRows = @()
    ReportFileHash = ''
    ReportPreview = $null
    ReportAddressMode = 'file'
    ReportInputKind = 'scan'
    ReportReady = 0
    ReportTargetCount = 0
    ReportWideSearchUsed = $false
    Serials = ''
    SerialInputKind = 'scan'
    SerialMatchCount = 0
    SerialRequestedCount = 0
})

# Runspace objects held in script scope so GC doesn't dispose them mid-run
$script:rs = $null
$script:ps = $null
$script:handle = $null
$script:uiPrinterCount = 0
$script:uiMissingSerialCount = 0
$script:uiUnavailableCount = 0
$script:previewSignature = ''
$script:previewSnapshot = $null
$script:updatingReportControls = $false
$script:selectedReportPath = ''

# ===== Build form =====
$form = New-Object Windows.Forms.Form -Property @{
    Text = "Счётчики принтеров/МФУ (SNMP) — v$scriptVersion"
    Width = 1320; Height = 810
    StartPosition = 'CenterScreen'
    MinimumSize = New-Object Drawing.Size(1100, 680)
    BackColor = [Drawing.Color]::FromArgb(245, 246, 248)
}
$form.Font = New-Object Drawing.Font('Segoe UI', 9)
$tabs = New-Object Windows.Forms.TabControl -Property @{ Dock = 'Fill' }
$tabScan = New-Object Windows.Forms.TabPage -Property @{ Text = 'Опрос SNMP'; BackColor = [Drawing.Color]::FromArgb(245, 246, 248) }
$tabReports = New-Object Windows.Forms.TabPage -Property @{ Text = 'Отчёты'; BackColor = [Drawing.Color]::FromArgb(245, 246, 248) }
$tabSerial = New-Object Windows.Forms.TabPage -Property @{ Text = 'Поиск по серийнику'; BackColor = [Drawing.Color]::FromArgb(245, 246, 248) }
$tabs.TabPages.Add($tabScan); $tabs.TabPages.Add($tabReports); $tabs.TabPages.Add($tabSerial)
$form.Controls.Add($tabs)

$rbScan = New-Object Windows.Forms.RadioButton -Property @{ Text = 'Сканировать подсети'; Location = New-Object Drawing.Point(15, 12); Checked = $true; Width = 160 }
$rbManual = New-Object Windows.Forms.RadioButton -Property @{ Text = 'IP вручную'; Location = New-Object Drawing.Point(180, 12); Width = 120 }
$tabScan.Controls.Add($rbScan); $tabScan.Controls.Add($rbManual)

$lblInput = New-Object Windows.Forms.Label -Property @{ Text = 'Подсети (по одной на строку):'; Location = New-Object Drawing.Point(15, 38); AutoSize = $false; Width = 150; Height = 40 }
$txtInput = New-Object Windows.Forms.TextBox -Property @{ Location = New-Object Drawing.Point(170, 36); Width = 300; Height = 80; Multiline = $true; ScrollBars = 'Vertical'; AcceptsReturn = $true; WordWrap = $false; Text = "10.2.1.0/24`r`n10.2.3.0/24"; Font = New-Object Drawing.Font('Consolas', 9) }
$tabScan.Controls.Add($lblInput); $tabScan.Controls.Add($txtInput)

$lblComm = New-Object Windows.Forms.Label -Property @{ Text = 'Community:'; Location = New-Object Drawing.Point(490, 38); AutoSize = $true }
$txtComm = New-Object Windows.Forms.TextBox -Property @{ Location = New-Object Drawing.Point(570, 35); Width = 80; Text = $Community }
$lblTimeout = New-Object Windows.Forms.Label -Property @{ Text = 'Таймаут, мс:'; Location = New-Object Drawing.Point(660, 38); AutoSize = $true }
$numTimeout = New-Object Windows.Forms.NumericUpDown
$numTimeout.Location = New-Object Drawing.Point(750, 35)
$numTimeout.Width = 75
$numTimeout.Minimum = 500
$numTimeout.Maximum = 30000
$numTimeout.Value = 1500
$tabScan.Controls.Add($lblComm); $tabScan.Controls.Add($txtComm); $tabScan.Controls.Add($lblTimeout); $tabScan.Controls.Add($numTimeout)

$btnStart = New-Object Windows.Forms.Button -Property @{ Text = 'Старт'; Location = New-Object Drawing.Point(1135, 34); Width = 150; Height = 30; Anchor = 'Top,Right'; BackColor = [Drawing.Color]::FromArgb(0, 120, 215); ForeColor = [Drawing.Color]::White; FlatStyle = 'Flat' }
$btnClear = New-Object Windows.Forms.Button -Property @{ Text = 'Очистить'; Location = New-Object Drawing.Point(15, 125); Width = 110 }
$btnCsv = New-Object Windows.Forms.Button -Property @{ Text = 'Экспорт CSV'; Location = New-Object Drawing.Point(135, 125); Width = 110 }
$tabScan.Controls.Add($btnStart); $tabScan.Controls.Add($btnClear); $tabScan.Controls.Add($btnCsv)

$uiProgressBar = New-Object Windows.Forms.ProgressBar -Property @{ Location = New-Object Drawing.Point(435, 127); Width = 850; Height = 22; Anchor = 'Top,Left,Right'; Minimum = 0; Maximum = 100 }
$tabScan.Controls.Add($uiProgressBar)
$lblStatus = New-Object Windows.Forms.Label -Property @{ Location = New-Object Drawing.Point(15, 152); Width = 1270; Anchor = 'Top,Left,Right'; AutoSize = $false; Height = 18; ForeColor = [Drawing.Color]::FromArgb(80, 80, 80) }
$tabScan.Controls.Add($lblStatus)

$reportGroup = New-Object Windows.Forms.GroupBox -Property @{
    Text = 'Отчёт по счётчикам'; Location = New-Object Drawing.Point(15, 15)
    Size = New-Object Drawing.Size(1270, 255); Anchor = 'Top,Left,Right'
}
$lblReportDrop = New-Object Windows.Forms.Label -Property @{
    Text = 'Перетащите файл .xls/.xlsx сюда или нажмите «Выбрать файл…»'
    Location = New-Object Drawing.Point(10, 19); Size = New-Object Drawing.Size(675, 40)
    Anchor = 'Top,Left,Right'; BorderStyle = 'FixedSingle'; TextAlign = 'MiddleLeft'
    BackColor = [Drawing.Color]::FromArgb(232, 242, 252); AutoEllipsis = $true
}
$lblReportDrop.Cursor = [Windows.Forms.Cursors]::Hand
$reportFileTip = New-Object Windows.Forms.ToolTip
$btnReport = New-Object Windows.Forms.Button -Property @{ Text = 'Выбрать файл…'; Location = New-Object Drawing.Point(695, 19); Width = 140; Height = 40; Anchor = 'Top,Right' }
$btnPreview = New-Object Windows.Forms.Button -Property @{
    Text = 'Старт проверки'; Location = New-Object Drawing.Point(845, 19)
    Width = 190; Height = 40; Anchor = 'Top,Right'
    BackColor = [Drawing.Color]::FromArgb(0, 120, 215)
    ForeColor = [Drawing.Color]::White; FlatStyle = 'Flat'
    Font = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)
}
$btnSaveReport = New-Object Windows.Forms.Button -Property @{ Text = 'Сохранить отчёт'; Location = New-Object Drawing.Point(1045, 19); Width = 210; Height = 40; Anchor = 'Top,Right'; Enabled = $false }
$lblReportMode = New-Object Windows.Forms.Label -Property @{ Text = 'Где искать устройства:'; Location = New-Object Drawing.Point(10, 77); Width = 160 }
$reportSourcePanel = New-Object Windows.Forms.Panel -Property @{ Location = New-Object Drawing.Point(175, 73); Size = New-Object Drawing.Size(495, 28) }
$rbReportFile = New-Object Windows.Forms.RadioButton -Property @{ Text = 'По IP из файла'; Location = New-Object Drawing.Point(0, 2); Width = 135 }
$rbReportCustom = New-Object Windows.Forms.RadioButton -Property @{ Text = 'По моим IP/подсетям'; Location = New-Object Drawing.Point(140, 2); Width = 180 }
$rbReportCombined = New-Object Windows.Forms.RadioButton -Property @{ Text = 'Комбинированный'; Location = New-Object Drawing.Point(330, 2); Width = 165; Checked = $true }
$reportSourcePanel.Controls.AddRange(@($rbReportFile,$rbReportCustom,$rbReportCombined))
$lblReportScope = New-Object Windows.Forms.Label -Property @{ Location = New-Object Drawing.Point(680, 77); Width = 575; Height = 22; Anchor = 'Top,Left,Right'; AutoEllipsis = $true }
$lblReportHelp = New-Object Windows.Forms.Label -Property @{
    Location = New-Object Drawing.Point(10, 105); Size = New-Object Drawing.Size(1245, 24)
    Anchor = 'Top,Left,Right'; AutoEllipsis = $true
    ForeColor = [Drawing.Color]::FromArgb(50, 83, 116)
}
$reportModeTips = New-Object Windows.Forms.ToolTip
$reportModeTips.SetToolTip($rbReportFile, 'Только IP из колонки G. Сверка серийного номера обязательна; пустой IP и USB пропускаются.')
$reportModeTips.SetToolTip($rbReportCustom, 'Только адреса из поля ниже. Найденный по серийному номеру IP записывается в G нового отчёта.')
$reportModeTips.SetToolTip($rbReportCombined, 'Сначала G, затем при необходимости широкий поиск. Найденный по серийнику IP записывается в G нового отчёта.')
$reportModeTips.SetToolTip($btnPreview, 'Опросить устройства и показать предпросмотр. Отчёт сохраняется отдельной кнопкой.')
$reportModeTips.SetToolTip($btnSaveReport, 'Сохранить счётчики и найденные IP в новый Excel-файл рядом с исходным.')
$lblReportInput = New-Object Windows.Forms.Label -Property @{ Text = 'Широкий поиск:'; Location = New-Object Drawing.Point(10, 141); Width = 140 }
$reportInputPanel = New-Object Windows.Forms.Panel -Property @{ Location = New-Object Drawing.Point(160, 135); Size = New-Object Drawing.Size(280, 28) }
$rbReportScan = New-Object Windows.Forms.RadioButton -Property @{ Text = 'Подсети'; Location = New-Object Drawing.Point(0, 2); Width = 105; Checked = $true }
$rbReportManual = New-Object Windows.Forms.RadioButton -Property @{ Text = 'IP вручную'; Location = New-Object Drawing.Point(120, 2); Width = 125 }
$reportInputPanel.Controls.AddRange(@($rbReportScan,$rbReportManual))
$txtReportInput = New-Object Windows.Forms.TextBox -Property @{
    Location = New-Object Drawing.Point(160, 166); Width = 705; Height = 75
    Multiline = $true; ScrollBars = 'Vertical'; WordWrap = $false
    Text = "10.2.1.0/24`r`n10.2.3.0/24"; Font = New-Object Drawing.Font('Consolas', 9)
    Anchor = 'Top,Left,Right'
}
$lblReportComm = New-Object Windows.Forms.Label -Property @{ Text = 'Community:'; Location = New-Object Drawing.Point(890, 170); Width = 85; Anchor = 'Top,Right' }
$txtReportComm = New-Object Windows.Forms.TextBox -Property @{ Location = New-Object Drawing.Point(975, 166); Width = 90; Text = $Community; Anchor = 'Top,Right' }
$lblReportTimeout = New-Object Windows.Forms.Label -Property @{ Text = 'Таймаут, мс:'; Location = New-Object Drawing.Point(890, 203); Width = 95; Anchor = 'Top,Right' }
$numReportTimeout = New-Object Windows.Forms.NumericUpDown
$numReportTimeout.Location = New-Object Drawing.Point(990, 200)
$numReportTimeout.Width = 85
$numReportTimeout.Minimum = 500
$numReportTimeout.Maximum = 30000
$numReportTimeout.Value = 1500
$numReportTimeout.Anchor = 'Top,Right'
$reportGroup.Controls.AddRange(@($lblReportDrop,$btnReport,$btnPreview,$btnSaveReport,
    $lblReportMode,$reportSourcePanel,$lblReportScope,$lblReportHelp,
    $lblReportInput,$reportInputPanel,$txtReportInput,$lblReportComm,$txtReportComm,
    $lblReportTimeout,$numReportTimeout))
$tabReports.Controls.Add($reportGroup)

$reportProgressBar = New-Object Windows.Forms.ProgressBar -Property @{ Location = New-Object Drawing.Point(15, 280); Width = 1270; Height = 20; Anchor = 'Top,Left,Right'; Minimum = 0; Maximum = 100 }
$lblReportStatus = New-Object Windows.Forms.Label -Property @{ Location = New-Object Drawing.Point(15, 304); Width = 1270; Height = 18; Anchor = 'Top,Left,Right'; AutoEllipsis = $true; ForeColor = [Drawing.Color]::FromArgb(80,80,80) }
$tabReports.Controls.Add($reportProgressBar); $tabReports.Controls.Add($lblReportStatus)

$grid = New-Object Windows.Forms.DataGridView -Property @{
    Location = New-Object Drawing.Point(15, 275)
    Size = New-Object Drawing.Size(1270, 430)
    Anchor = 'Top,Bottom,Left,Right'
    AllowUserToAddRows = $false
    ReadOnly = $true
    AutoSizeColumnsMode = 'Fill'
    RowHeadersVisible = $false
    BackgroundColor = [Drawing.Color]::White
    BorderStyle = 'FixedSingle'
    DefaultCellStyle = New-Object Windows.Forms.DataGridViewCellStyle -Property @{ Font = New-Object Drawing.Font('Segoe UI', 9) }
}
$dt = New-Object Data.DataTable
[void]$dt.Columns.Add('IP'); [void]$dt.Columns.Add('Тип'); [void]$dt.Columns.Add('Сетевое имя'); [void]$dt.Columns.Add('Модель'); [void]$dt.Columns.Add('Серийник'); [void]$dt.Columns.Add('Счётчик'); [void]$dt.Columns.Add('Источник'); [void]$dt.Columns.Add('Статус')
$grid.DataSource = $dt
$tabScan.Controls.Add($grid)
$reportDt = New-Object Data.DataTable
foreach ($column in @('Лист','Строка','Серийник','IP в отчёте','Найденный IP','IP в новом отчёте','Изменение G','Найден через','Тип счётчика','Конец пред. месяца (H)','Было в I','Новое показание','Время','Источник','Результат','Примечание')) {
    [void]$reportDt.Columns.Add($column)
}
$reportGrid = New-Object Windows.Forms.DataGridView -Property @{
    Location = New-Object Drawing.Point(15, 330)
    Size = New-Object Drawing.Size(1270, 375)
    Anchor = 'Top,Bottom,Left,Right'
    AllowUserToAddRows = $false; ReadOnly = $true; RowHeadersVisible = $false
    AutoSizeColumnsMode = 'DisplayedCells'; BackgroundColor = [Drawing.Color]::White
    BorderStyle = 'FixedSingle'
    DefaultCellStyle = New-Object Windows.Forms.DataGridViewCellStyle -Property @{ Font = New-Object Drawing.Font('Segoe UI', 9) }
}
$reportGrid.DataSource = $reportDt
$tabReports.Controls.Add($reportGrid)

$lblTotal = New-Object Windows.Forms.Label -Property @{
    Location = New-Object Drawing.Point(15, 715)
    Size = New-Object Drawing.Size(1270, 28)
    AutoSize = $false
    Anchor = 'Bottom,Left,Right'
    BackColor = [Drawing.Color]::White
    BorderStyle = 'FixedSingle'
    TextAlign = 'MiddleLeft'
    Font = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)
    Text = "v$scriptVersion  |  Готов к поиску"
}
$tabScan.Controls.Add($lblTotal)
$lblReportTotal = New-Object Windows.Forms.Label -Property @{
    Location = New-Object Drawing.Point(15, 715); Size = New-Object Drawing.Size(1270, 28)
    AutoSize = $false; Anchor = 'Bottom,Left,Right'; BackColor = [Drawing.Color]::White
    BorderStyle = 'FixedSingle'; TextAlign = 'MiddleLeft'
    Font = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)
    Text = "v$scriptVersion  |  Выберите отчёт и режим поиска"
}
$tabReports.Controls.Add($lblReportTotal)

# === вкладка «Поиск по серийнику» ===
$lblSerialList = New-Object Windows.Forms.Label -Property @{ Text = 'Серийные номера (по одному на строку):'; Location = New-Object Drawing.Point(15, 15); AutoSize = $false; Width = 200; Height = 40 }
$txtSerialList = New-Object Windows.Forms.TextBox -Property @{ Location = New-Object Drawing.Point(220, 12); Width = 400; Height = 100; Multiline = $true; ScrollBars = 'Vertical'; AcceptsReturn = $true; WordWrap = $false; Font = New-Object Drawing.Font('Consolas', 9) }
$tabSerial.Controls.Add($lblSerialList); $tabSerial.Controls.Add($txtSerialList)

$rbSerialScan   = New-Object Windows.Forms.RadioButton -Property @{ Text = 'Сканировать подсети'; Location = New-Object Drawing.Point(640, 12); Checked = $true; Width = 160 }
$rbSerialManual = New-Object Windows.Forms.RadioButton -Property @{ Text = 'IP вручную';           Location = New-Object Drawing.Point(640, 34); Width = 160 }
$tabSerial.Controls.Add($rbSerialScan); $tabSerial.Controls.Add($rbSerialManual)

$lblSerialInput = New-Object Windows.Forms.Label -Property @{ Text = 'Подсети (по одной на строку):'; Location = New-Object Drawing.Point(15, 120); Width = 200 }
$txtSerialInput = New-Object Windows.Forms.TextBox -Property @{ Location = New-Object Drawing.Point(220, 118); Width = 400; Height = 80; Multiline = $true; ScrollBars = 'Vertical'; AcceptsReturn = $true; WordWrap = $false; Text = "10.2.1.0/24`r`n10.2.3.0/24"; Font = New-Object Drawing.Font('Consolas', 9) }
$tabSerial.Controls.Add($lblSerialInput); $tabSerial.Controls.Add($txtSerialInput)

$lblSerialComm    = New-Object Windows.Forms.Label -Property @{ Text = 'Community:'; Location = New-Object Drawing.Point(640, 120); AutoSize = $true }
$txtSerialComm    = New-Object Windows.Forms.TextBox -Property @{ Location = New-Object Drawing.Point(720, 117); Width = 80; Text = $Community }
$lblSerialTimeout = New-Object Windows.Forms.Label -Property @{ Text = 'Таймаут, мс:'; Location = New-Object Drawing.Point(810, 120); AutoSize = $true }
$numSerialTimeout = New-Object Windows.Forms.NumericUpDown
$numSerialTimeout.Location = New-Object Drawing.Point(900, 117)
$numSerialTimeout.Width = 75; $numSerialTimeout.Minimum = 500; $numSerialTimeout.Maximum = 30000; $numSerialTimeout.Value = 1500
$tabSerial.Controls.Add($lblSerialComm); $tabSerial.Controls.Add($txtSerialComm)
$tabSerial.Controls.Add($lblSerialTimeout); $tabSerial.Controls.Add($numSerialTimeout)

$btnSerialStart = New-Object Windows.Forms.Button -Property @{ Text = 'Найти'; Location = New-Object Drawing.Point(1135, 117); Width = 150; Height = 30; BackColor = [Drawing.Color]::FromArgb(0,120,215); ForeColor = [Drawing.Color]::White; FlatStyle = 'Flat' }
$btnSerialClear = New-Object Windows.Forms.Button -Property @{ Text = 'Очистить';     Location = New-Object Drawing.Point(15, 208); Width = 110 }
$btnSerialCsv   = New-Object Windows.Forms.Button -Property @{ Text = 'Экспорт CSV'; Location = New-Object Drawing.Point(135, 208); Width = 110 }
$tabSerial.Controls.Add($btnSerialStart); $tabSerial.Controls.Add($btnSerialClear); $tabSerial.Controls.Add($btnSerialCsv)

$serialProgressBar = New-Object Windows.Forms.ProgressBar -Property @{ Location = New-Object Drawing.Point(435, 210); Width = 850; Height = 22; Minimum = 0; Maximum = 100 }
$tabSerial.Controls.Add($serialProgressBar)
$lblSerialStatus = New-Object Windows.Forms.Label -Property @{ Location = New-Object Drawing.Point(15, 235); Width = 1270; Height = 18; ForeColor = [Drawing.Color]::FromArgb(80,80,80) }
$tabSerial.Controls.Add($lblSerialStatus)

$serialDt = New-Object Data.DataTable
foreach ($col in @('IP','Сетевое имя','Модель','Серийник','Счётчик','Совпадение')) { [void]$serialDt.Columns.Add($col) }
$serialGrid = New-Object Windows.Forms.DataGridView -Property @{
    Location = New-Object Drawing.Point(15, 258); Size = New-Object Drawing.Size(1270, 445)
    AllowUserToAddRows = $false; ReadOnly = $true; RowHeadersVisible = $false
    AutoSizeColumnsMode = 'Fill'; BackgroundColor = [Drawing.Color]::White; BorderStyle = 'FixedSingle'
    DefaultCellStyle = New-Object Windows.Forms.DataGridViewCellStyle -Property @{ Font = New-Object Drawing.Font('Segoe UI', 9) }
}
$serialGrid.DataSource = $serialDt
$tabSerial.Controls.Add($serialGrid)

$lblSerialTotal = New-Object Windows.Forms.Label -Property @{
    Location = New-Object Drawing.Point(15, 715); Size = New-Object Drawing.Size(1270, 28)
    AutoSize = $false; BackColor = [Drawing.Color]::White; BorderStyle = 'FixedSingle'
    TextAlign = 'MiddleLeft'
    Font = New-Object Drawing.Font('Segoe UI', 9, [Drawing.FontStyle]::Bold)
    Text = "v$scriptVersion  |  Введите серийные номера и нажмите «Найти»"
}
$tabSerial.Controls.Add($lblSerialTotal)

# Place controls after the tabs get their real client size. WinForms moves
# right-anchored controls when they are created on an unlaid-out TabPage.
foreach ($control in @($btnStart,$uiProgressBar,$lblStatus,$grid,$lblTotal)) {
    $control.Anchor = 'Top,Left'
}
function Set-ScanLayout {
    if ($tabScan.ClientSize.Width -lt 500) { return }
    $pageWidth = $tabScan.ClientSize.Width
    $pageHeight = $tabScan.ClientSize.Height
    $btnStart.SetBounds(($pageWidth-165),34,150,30)
    $uiProgressBar.SetBounds(435,127,($pageWidth-450),22)
    $lblStatus.SetBounds(15,152,($pageWidth-30),18)
    $footerY = $pageHeight-38
    $grid.SetBounds(15,275,($pageWidth-30),([Math]::Max(150,$footerY-285)))
    $lblTotal.SetBounds(15,$footerY,($pageWidth-30),28)
}
$tabScan.Add_Resize({ Set-ScanLayout })
foreach ($control in @($reportGroup,$lblReportDrop,$btnReport,$btnPreview,$btnSaveReport,
    $lblReportScope,$lblReportHelp,$txtReportInput,$lblReportComm,$txtReportComm,
    $lblReportTimeout,$numReportTimeout,$reportProgressBar,$lblReportStatus,
    $reportGrid,$lblReportTotal)) {
    $control.Anchor = 'Top,Left'
}
function Set-ReportLayout {
    if ($tabReports.ClientSize.Width -lt 500) { return }
    $pageWidth = $tabReports.ClientSize.Width
    $pageHeight = $tabReports.ClientSize.Height
    $reportGroup.SetBounds(15,15,$pageWidth-30,255)
    $innerWidth = $reportGroup.ClientSize.Width
    $lblReportDrop.SetBounds(10,19,$innerWidth-595,40)
    $btnReport.SetBounds(($innerWidth-575),19,140,40)
    $btnPreview.SetBounds(($innerWidth-425),19,190,40)
    $btnSaveReport.SetBounds(($innerWidth-225),19,210,40)
    $lblReportScope.SetBounds(680,77,($innerWidth-695),22)
    $lblReportHelp.SetBounds(10,105,($innerWidth-25),24)
    $txtReportInput.SetBounds(160,166,($innerWidth-565),75)
    $lblReportComm.SetBounds(($innerWidth-380),170,85,20)
    $txtReportComm.SetBounds(($innerWidth-295),166,90,23)
    $lblReportTimeout.SetBounds(($innerWidth-380),203,95,20)
    $numReportTimeout.SetBounds(($innerWidth-280),200,85,23)
    $reportProgressBar.SetBounds(15,280,($pageWidth-30),20)
    $lblReportStatus.SetBounds(15,304,($pageWidth-30),18)
    $footerY = $pageHeight-38
    $reportGrid.SetBounds(15,330,($pageWidth-30),([Math]::Max(150,$footerY-340)))
    $lblReportTotal.SetBounds(15,$footerY,($pageWidth-30),28)
}
$tabReports.Add_Resize({ Set-ReportLayout })
foreach ($control in @($btnSerialStart,$serialProgressBar,$lblSerialStatus,$serialGrid,$lblSerialTotal)) {
    $control.Anchor = 'Top,Left'
}
function Set-SerialLayout {
    if ($tabSerial.ClientSize.Width -lt 500) { return }
    $pageWidth  = $tabSerial.ClientSize.Width
    $pageHeight = $tabSerial.ClientSize.Height
    $btnSerialStart.SetBounds(($pageWidth-165),117,150,30)
    $serialProgressBar.SetBounds(435,210,($pageWidth-450),22)
    $lblSerialStatus.SetBounds(15,235,($pageWidth-30),18)
    $footerY = $pageHeight-38
    $serialGrid.SetBounds(15,258,($pageWidth-30),([Math]::Max(150,$footerY-268)))
    $lblSerialTotal.SetBounds(15,$footerY,($pageWidth-30),28)
}
$tabSerial.Add_Resize({ Set-SerialLayout })
$tabs.Add_SelectedIndexChanged({
    if ($tabs.SelectedTab -eq $tabReports) { Set-ReportLayout }
    elseif ($tabs.SelectedTab -eq $tabSerial) { Set-SerialLayout }
    else { Set-ScanLayout }
})
$form.Add_Shown({ Set-ScanLayout; Set-ReportLayout; Set-SerialLayout })
$form.AllowDrop = $true

# ===== Runspace launcher =====
$timer = New-Object Windows.Forms.Timer -Property @{ Interval = 250 }

function Update-InputHint {
    if ($rbScan.Checked) { $lblInput.Text = 'Подсети (по одной на строку):' }
    else { $lblInput.Text = 'IP (по одному на строку):' }
}
function Get-ReportSettingsSignature {
    return (@($script:selectedReportPath, $rbReportFile.Checked, $rbReportCustom.Checked,
        $rbReportCombined.Checked, $rbReportScan.Checked, $txtReportInput.Text,
        $txtReportComm.Text, $numReportTimeout.Value) -join [char]0)
}
function Invalidate-ReportPreview {
    if (-not $sync.Done -or $script:updatingReportControls) { return }
    $btnSaveReport.Enabled = $false
    $script:previewSignature = ''
    $script:previewSnapshot = $null
    $sync.ReportRows = @(); $sync.ReportFileHash = ''; $sync.ReportPreview = $null
    $reportDt.Clear()
}
function Update-ReportScope {
    $entryCount = @($txtReportInput.Text -split '[,\s]+' | Where-Object { $_ }).Count
    if ($rbReportFile.Checked) {
        $lblReportScope.Text = 'Только адреса из отчёта'
        $lblReportHelp.Text = 'По IP из файла: опросить G и сверить серийник; строки без IP и с USB пропустить.'
    } elseif ($rbReportCombined.Checked) {
        $lblReportScope.Text = "Сначала G; широкий поиск при необходимости: $entryCount записей"
        $lblReportHelp.Text = 'Комбинированный: сначала G, затем при необходимости ВСЕ подсети/IP ниже; найденный IP записать в G при сохранении.'
    } elseif ($rbReportScan.Checked) {
        $lblReportScope.Text = "Только подсети ниже: $entryCount записей"
        $lblReportHelp.Text = 'По моим IP/подсетям: опросить подсети ниже, найти устройство по серийнику и записать найденный IP в G.'
    } else {
        $lblReportScope.Text = "Только IP ниже: $entryCount записей"
        $lblReportHelp.Text = 'По моим IP/подсетям: опросить IP ниже, найти устройство по серийнику и записать найденный IP в G.'
    }
    $reportInputPanel.Enabled = -not $rbReportFile.Checked
    $txtReportInput.Enabled = -not $rbReportFile.Checked
    $txtReportComm.Enabled = $true
    $numReportTimeout.Enabled = $true
}
$script:scanInputKind = 'scan'
$script:scanSubnetInput = $txtInput.Text
$script:scanManualInput = ''
function Select-ScanInputKind([string]$kind) {
    if ($script:scanInputKind -eq $kind) { return }
    if ($script:scanInputKind -eq 'scan') { $script:scanSubnetInput = $txtInput.Text }
    else { $script:scanManualInput = $txtInput.Text }
    $script:scanInputKind = $kind
    $txtInput.Text = if ($kind -eq 'scan') { $script:scanSubnetInput } else { $script:scanManualInput }
    Update-InputHint
}
$rbScan.Add_CheckedChanged({ if ($rbScan.Checked -and $sync.Done) { Select-ScanInputKind 'scan' } })
$rbManual.Add_CheckedChanged({ if ($rbManual.Checked -and $sync.Done) { Select-ScanInputKind 'manual' } })

$script:reportInputKind = 'scan'
$script:reportSubnetInput = $txtReportInput.Text
$script:reportManualInput = ''
function Select-ReportInputKind([string]$kind) {
    if ($script:reportInputKind -eq $kind -or -not $sync.Done -or $script:updatingReportControls) { return }
    if ($script:reportInputKind -eq 'scan') { $script:reportSubnetInput = $txtReportInput.Text }
    else { $script:reportManualInput = $txtReportInput.Text }
    $script:reportInputKind = $kind
    $txtReportInput.Text = if ($kind -eq 'scan') { $script:reportSubnetInput } else { $script:reportManualInput }
    Update-ReportScope
    Invalidate-ReportPreview
}
$rbReportFile.Add_CheckedChanged({ Update-ReportScope; Invalidate-ReportPreview })
$rbReportCustom.Add_CheckedChanged({ Update-ReportScope; Invalidate-ReportPreview })
$rbReportCombined.Add_CheckedChanged({ Update-ReportScope; Invalidate-ReportPreview })
$rbReportScan.Add_CheckedChanged({ if ($rbReportScan.Checked) { Select-ReportInputKind 'scan' } })
$rbReportManual.Add_CheckedChanged({ if ($rbReportManual.Checked) { Select-ReportInputKind 'manual' } })
$txtReportInput.Add_TextChanged({
    if ($script:reportInputKind -eq 'scan') { $script:reportSubnetInput = $txtReportInput.Text }
    else { $script:reportManualInput = $txtReportInput.Text }
    Update-ReportScope
    Invalidate-ReportPreview
})
$txtReportComm.Add_TextChanged({ Invalidate-ReportPreview })
$numReportTimeout.Add_ValueChanged({ Invalidate-ReportPreview })

$script:serialInputKind = 'scan'
$script:serialSubnetInput = $txtSerialInput.Text
$script:serialManualInput = ''
function Select-SerialInputKind([string]$kind) {
    if ($script:serialInputKind -eq $kind -or -not $sync.Done) { return }
    if ($script:serialInputKind -eq 'scan') { $script:serialSubnetInput = $txtSerialInput.Text }
    else { $script:serialManualInput = $txtSerialInput.Text }
    $script:serialInputKind = $kind
    $txtSerialInput.Text = if ($kind -eq 'scan') { $script:serialSubnetInput } else { $script:serialManualInput }
    $lblSerialInput.Text = if ($kind -eq 'scan') { 'Подсети (по одной на строку):' } else { 'IP (по одному на строку):' }
}
$rbSerialScan.Add_CheckedChanged({   if ($rbSerialScan.Checked)   { Select-SerialInputKind 'scan' } })
$rbSerialManual.Add_CheckedChanged({ if ($rbSerialManual.Checked) { Select-SerialInputKind 'manual' } })

function Start-Worker([string]$mode, [string]$reportPath = '', $savePreview = $null) {
    if (-not $sync.Done) { return }
    if ($mode -ne 'report-save') {
        $sync.Results.Clear(); $sync.LastSeen = 0
        $sync.PrinterCount = 0; $sync.MissingSerialCount = 0; $sync.UnavailableCount = 0
        $script:uiPrinterCount = 0; $script:uiMissingSerialCount = 0; $script:uiUnavailableCount = 0
        if ($mode -eq 'report-preview') { $reportDt.Clear() }
        elseif ($mode -eq 'serial-search') { $serialDt.Clear() }
        else { $dt.Clear() }
    }
    if ($mode -eq 'report-preview') { $lblReportTotal.Text = "v$scriptVersion  |  Ищу устройства для отчёта..." }
    elseif ($mode -eq 'report-save') { $lblReportTotal.Text = "v$scriptVersion  |  Сохраняю отчёт..." }
    elseif ($mode -eq 'serial-search') { $lblSerialTotal.Text = "v$scriptVersion  |  Поиск по серийнику..." }
    else { $lblTotal.Text = "v$scriptVersion  |  Поиск выполняется..." }

    $sync.Mode = $mode; $sync.ReportPath = $reportPath
    if ($mode -eq 'serial-search') {
        $sync.Serials = $txtSerialList.Text
        $sync.SerialInputKind = if ($rbSerialScan.Checked) { 'scan' } else { 'manual' }
        if ($sync.SerialInputKind -eq 'scan') { $sync.Subnet = $txtSerialInput.Text.Trim() }
        else { $sync.IPs = $txtSerialInput.Text.Trim() }
        $sync.Community = $txtSerialComm.Text.Trim()
        $sync.Timeout   = [int]$numSerialTimeout.Value
    } elseif ($mode -like 'report-*') {
        $sync.Subnet = $txtReportInput.Text.Trim(); $sync.IPs = $txtReportInput.Text.Trim()
        $sync.ReportAddressMode = if ($rbReportFile.Checked) { 'file' } elseif ($rbReportCombined.Checked) { 'combined' } else { 'custom' }
        $sync.ReportInputKind = if ($rbReportScan.Checked) { 'scan' } else { 'manual' }
        $sync.Community = $txtReportComm.Text.Trim(); $sync.Timeout = [int]$numReportTimeout.Value
    } else {
        $sync.Subnet = $txtInput.Text.Trim(); $sync.IPs = $txtInput.Text.Trim()
        $sync.Community = $txtComm.Text.Trim(); $sync.Timeout = [int]$numTimeout.Value
    }
    $sync.ReportError = ''; $sync.ReportOutput = ''
    $sync.Done = $false; $sync.Progress = 0; $sync.Status = 'Запуск...'
    $activeProgressBar = if ($mode -like 'report-*') { $reportProgressBar } elseif ($mode -eq 'serial-search') { $serialProgressBar } else { $uiProgressBar }
    $activeProgressBar.Style = 'Marquee'; $activeProgressBar.MarqueeAnimationSpeed = 30

    $btnStart.Enabled = $false; $btnReport.Enabled = $false; $btnPreview.Enabled = $false
    $btnSaveReport.Enabled = $false; $btnClear.Enabled = $false; $btnCsv.Enabled = $false
    $btnSerialStart.Enabled = $false; $btnSerialClear.Enabled = $false; $btnSerialCsv.Enabled = $false
    $txtInput.Enabled = $false; $rbScan.Enabled = $false; $rbManual.Enabled = $false
    $txtComm.Enabled = $false; $numTimeout.Enabled = $false
    $rbReportFile.Enabled = $false; $rbReportCustom.Enabled = $false; $rbReportCombined.Enabled = $false
    $rbReportScan.Enabled = $false; $rbReportManual.Enabled = $false; $txtReportInput.Enabled = $false
    $txtReportComm.Enabled = $false; $numReportTimeout.Enabled = $false
    $txtSerialList.Enabled = $false; $rbSerialScan.Enabled = $false; $rbSerialManual.Enabled = $false
    $txtSerialInput.Enabled = $false; $txtSerialComm.Enabled = $false; $numSerialTimeout.Enabled = $false

    $timer.Start()
    if ($script:handle) { try { $script:ps.EndInvoke($script:handle) } catch {} }
    if ($script:ps) { try { $script:ps.Dispose() } catch {} }
    if ($script:rs) { try { $script:rs.Close() } catch {} }
    $script:rs = [runspacefactory]::CreateRunspace()
    $script:rs.ApartmentState = 'STA'; $script:rs.ThreadOptions = 'ReuseThread'; $script:rs.Open()
    $script:rs.SessionStateProxy.SetVariable('sync', $sync)
    $script:ps = [powershell]::Create(); $script:ps.Runspace = $script:rs
    [void]$script:ps.AddScript($workerScript)
    if ($mode -eq 'report-save') { [void]$script:ps.AddArgument($savePreview) }
    $script:handle = $script:ps.BeginInvoke()
}

$btnStart.Add_Click({
        if (-not $sync.Done) { return }
        if ([string]::IsNullOrWhiteSpace($txtInput.Text)) { [void][Windows.Forms.MessageBox]::Show($form, 'Введите подсеть или IP', 'Внимание', 'OK', 'Warning'); return }
        Start-Worker $(if ($rbScan.Checked) { 'scan' } else { 'manual' })
    })

function Select-Report([string]$path) {
    if (-not $sync.Done) { return }
    if ([IO.Path]::GetExtension($path).ToLowerInvariant() -notin @('.xls','.xlsx')) {
        [void][Windows.Forms.MessageBox]::Show($form, 'Выберите файл .xls или .xlsx', 'Отчёт', 'OK', 'Warning'); return
    }
    if (-not [IO.File]::Exists($path)) {
        [void][Windows.Forms.MessageBox]::Show($form, 'Файл отчёта не найден', 'Отчёт', 'OK', 'Warning'); return
    }
    $script:selectedReportPath = [IO.Path]::GetFullPath($path)
    $lblReportDrop.Text = "Выбран файл: $([IO.Path]::GetFileName($path))"
    $lblReportDrop.BackColor = [Drawing.Color]::FromArgb(228, 245, 230)
    $reportFileTip.SetToolTip($lblReportDrop, $script:selectedReportPath)
    Invalidate-ReportPreview
    $tabs.SelectedTab = $tabReports
    $lblReportTotal.Text = "v$scriptVersion  |  Отчёт выбран. Проверьте режим и нажмите «Старт проверки»."
}
$btnReport.Add_Click({
    $dialog = New-Object Windows.Forms.OpenFileDialog -Property @{
        Filter = 'Отчёты Excel (*.xls;*.xlsx)|*.xls;*.xlsx'
        Title = 'Выберите отчёт по счётчикам'
        CheckFileExists = $true
        Multiselect = $false
        RestoreDirectory = $true
    }
    $initialFolder = if ($script:selectedReportPath) { [IO.Path]::GetDirectoryName($script:selectedReportPath) } else { 'C:\Migration\принтеры' }
    if ([IO.Directory]::Exists($initialFolder)) { $dialog.InitialDirectory = $initialFolder }
    try { if ($dialog.ShowDialog($form) -eq 'OK') { Select-Report $dialog.FileName } }
    finally { $dialog.Dispose() }
})
$lblReportDrop.Add_Click({ $btnReport.PerformClick() })
$btnPreview.Add_Click({
    if (-not $sync.Done) { return }
    if (-not [IO.File]::Exists($script:selectedReportPath)) {
        [void][Windows.Forms.MessageBox]::Show($form, 'Сначала выберите отчёт', 'Отчёт', 'OK', 'Warning'); return
    }
    if (($rbReportCustom.Checked -or $rbReportCombined.Checked) -and [string]::IsNullOrWhiteSpace($txtReportInput.Text)) {
        [void][Windows.Forms.MessageBox]::Show($form, 'Укажите IP или подсети для поиска во вкладке «Отчёты»', 'Отчёт', 'OK', 'Warning'); return
    }
    $script:previewSignature = ''
    Start-Worker 'report-preview' $script:selectedReportPath
})
$btnSaveReport.Add_Click({
    if (-not $sync.Done) { return }
    if (-not $script:previewSignature -or $script:previewSignature -ne (Get-ReportSettingsSignature) -or
        $null -eq $script:previewSnapshot -or $script:previewSnapshot.Rows.Count -eq 0) {
        [void][Windows.Forms.MessageBox]::Show($form, 'Настройки изменились. Повторите поиск и сопоставление.', 'Отчёт', 'OK', 'Warning')
        $btnSaveReport.Enabled = $false
        return
    }
    $savePreview = $script:previewSnapshot
    Start-Worker 'report-save' $script:selectedReportPath $savePreview
})
$dragEnter = {
    if ($_.Data.GetDataPresent([Windows.Forms.DataFormats]::FileDrop)) {
        $files = [string[]]$_.Data.GetData([Windows.Forms.DataFormats]::FileDrop)
        if ($files.Count -eq 1 -and [IO.Path]::GetExtension($files[0]).ToLowerInvariant() -in @('.xls','.xlsx')) {
            $_.Effect = [Windows.Forms.DragDropEffects]::Copy
        }
    }
}
$dragDrop = {
    $files = [string[]]$_.Data.GetData([Windows.Forms.DataFormats]::FileDrop)
    if ($files.Count -eq 1) { Select-Report $files[0] }
}
foreach ($dropTarget in @($form,$tabs,$tabScan,$tabReports,$tabSerial,$grid,$reportGrid,$serialGrid,
    $lblStatus,$lblTotal,$lblReportStatus,$lblReportTotal,$lblSerialStatus,$lblSerialTotal,
    $uiProgressBar,$reportProgressBar,$serialProgressBar,$reportGroup,$lblReportDrop,
    $btnReport,$btnPreview,$btnSaveReport,$reportSourcePanel,$reportInputPanel)) {
    $dropTarget.AllowDrop = $true
    $dropTarget.Add_DragEnter($dragEnter)
    $dropTarget.Add_DragDrop($dragDrop)
}

$btnClear.Add_Click({
        $dt.Clear(); $sync.Results.Clear(); $sync.LastSeen = 0
        $sync.PrinterCount = 0; $sync.MissingSerialCount = 0; $sync.UnavailableCount = 0
        $script:uiPrinterCount = 0; $script:uiMissingSerialCount = 0; $script:uiUnavailableCount = 0
        $uiProgressBar.Style = 'Continuous'; $uiProgressBar.MarqueeAnimationSpeed = 0
        $lblStatus.Text = ''; $lblTotal.Text = "v$scriptVersion  |  Готов к поиску"
    })

$btnCsv.Add_Click({
        if ($dt.Rows.Count -eq 0) { [void][Windows.Forms.MessageBox]::Show($form, 'Нет данных для экспорта', 'Экспорт', 'OK', 'Information'); return }
        $sfd = New-Object Windows.Forms.SaveFileDialog -Property @{ Filter = 'CSV|*.csv'; FileName = "printers_$(Get-Date -Format yyyyMMdd_HHmm).csv" }
        if ($sfd.ShowDialog() -eq 'OK') {
            $sb = New-Object System.Text.StringBuilder
            $sb.AppendLine('IP;Тип;Сетевое имя;Модель;Серийник;Счётчик;Источник;Статус') | Out-Null
            foreach ($r in $dt.Rows) { $sb.AppendLine(("$($r.ItemArray | ForEach-Object { '"' + ($_ -replace '"', '""') + '"' })" -join ';')) | Out-Null }
            [System.IO.File]::WriteAllText($sfd.FileName, $sb.ToString(), [System.Text.Encoding]::UTF8)
            [void][Windows.Forms.MessageBox]::Show($form, "Сохранено: $($sfd.FileName)", 'Экспорт', 'OK', 'Information')
        }
    })

$btnSerialStart.Add_Click({
    if (-not $sync.Done) { return }
    if ([string]::IsNullOrWhiteSpace($txtSerialList.Text)) {
        [void][Windows.Forms.MessageBox]::Show($form, 'Введите хотя бы один серийный номер', 'Внимание', 'OK', 'Warning'); return
    }
    if ([string]::IsNullOrWhiteSpace($txtSerialInput.Text)) {
        [void][Windows.Forms.MessageBox]::Show($form, 'Введите подсеть или IP', 'Внимание', 'OK', 'Warning'); return
    }
    Start-Worker 'serial-search'
})
$btnSerialClear.Add_Click({
    $serialDt.Clear(); $sync.Results.Clear(); $sync.LastSeen = 0
    $sync.MissingSerialCount = 0; $sync.UnavailableCount = 0
    $serialProgressBar.Style = 'Continuous'; $serialProgressBar.MarqueeAnimationSpeed = 0
    $lblSerialStatus.Text = ''
    $lblSerialTotal.Text = "v$scriptVersion  |  Введите серийные номера и нажмите «Найти»"
})
$btnSerialCsv.Add_Click({
    if ($serialDt.Rows.Count -eq 0) { [void][Windows.Forms.MessageBox]::Show($form, 'Нет данных для экспорта', 'Экспорт', 'OK', 'Information'); return }
    $sfd = New-Object Windows.Forms.SaveFileDialog -Property @{ Filter = 'CSV|*.csv'; FileName = "serial_search_$(Get-Date -Format yyyyMMdd_HHmm).csv" }
    if ($sfd.ShowDialog() -eq 'OK') {
        $sb = New-Object System.Text.StringBuilder
        $sb.AppendLine('IP;Сетевое имя;Модель;Серийник;Счётчик;Совпадение') | Out-Null
        foreach ($r in $serialDt.Rows) { $sb.AppendLine(("$($r.ItemArray | ForEach-Object { '"' + ($_ -replace '"', '""') + '"' })" -join ';')) | Out-Null }
        [System.IO.File]::WriteAllText($sfd.FileName, $sb.ToString(), [System.Text.Encoding]::UTF8)
        [void][Windows.Forms.MessageBox]::Show($form, "Сохранено: $($sfd.FileName)", 'Экспорт', 'OK', 'Information')
    }
})

function Refresh-ReportPreview {
    $reportDt.Clear()
    $rows = if ($sync.Mode -eq 'report-save' -and $script:previewSnapshot) {
        $script:previewSnapshot.Rows
    } else { $sync.ReportRows }
    foreach ($record in $rows) {
        $row = $reportDt.NewRow()
        $row['Лист'] = $record.Sheet; $row['Строка'] = "$($record.Row)"
        $row['Серийник'] = $record.Serial; $row['IP в отчёте'] = $record.IP
        $row['Найденный IP'] = $record.FoundIP
        $row['IP в новом отчёте'] = $record.IPAfter; $row['Изменение G'] = $record.IPResult
        $row['Найден через'] = $record.MatchSource
        $row['Тип счётчика'] = switch ($record.Mode) { 'Mono' { 'Ч/б' } 'Color' { 'Цвет' } 'Total' { 'Общий' } default { '-' } }
        $row['Конец пред. месяца (H)'] = if ($null -ne $record.Previous) { "$($record.Previous)" } else { '' }
        $row['Было в I'] = $record.ExistingText
        $row['Новое показание'] = $record.Value; $row['Время'] = $record.ReadAt
        $row['Источник'] = $record.Source
        $row['Результат'] = if ($record.Status -eq 'Готово') { 'Можно заполнить' } else { $record.Status }
        $row['Примечание'] = if ($record.Reason) { $record.Reason } else { $record.Note }
        $reportDt.Rows.Add($row)
    }
}

$timer.Add_Tick({
    try {
        # append new rows since LastSeen
        if ($sync.Mode -like 'report-*') {
            $sync.LastSeen = $sync.Results.Count
        } elseif ($sync.Mode -eq 'serial-search') {
            while ($sync.LastSeen -lt $sync.Results.Count) {
                $r = $sync.Results[$sync.LastSeen]
                $newRow = $serialDt.NewRow()
                $newRow['IP']          = $r.IP
                $newRow['Сетевое имя'] = $r.NetworkName
                $newRow['Модель']      = $r.Model
                $newRow['Серийник']    = $r.Serial
                $newRow['Счётчик']     = $r.Count
                $newRow['Совпадение']  = if ($r.Match) { '✓ Найдено' } else { $r.Status }
                $serialDt.Rows.Add($newRow)
                $sync.LastSeen++
            }
        } else {
            while ($sync.LastSeen -lt $sync.Results.Count) {
                $r = $sync.Results[$sync.LastSeen]
                $newRow = $dt.NewRow()
                $newRow['IP'] = $r.IP; $newRow['Тип'] = $r.Type; $newRow['Сетевое имя'] = $r.NetworkName; $newRow['Модель'] = $r.Model
                $newRow['Серийник'] = $r.Serial; $newRow['Счётчик'] = $r.Count; $newRow['Источник'] = $r.Source; $newRow['Статус'] = $r.Error
                $dt.Rows.Add($newRow)
                $rowType = "$($r.Type)"; $rowCount = "$($r.Count)"
                if ($rowType -like 'Принтер*' -or ($rowCount -match '^\d+$' -and [long]$rowCount -gt 0)) {
                    $script:uiPrinterCount++
                }
                if ("$($r.Serial)" -eq '-')          { $script:uiMissingSerialCount++ }
                if ("$($r.Error)" -eq 'недоступен')  { $script:uiUnavailableCount++ }
                $sync.LastSeen++
            }
        }
        if ($sync.Mode -like 'report-*') { $lblReportStatus.Text = $sync.Status }
        elseif ($sync.Mode -eq 'serial-search') { $lblSerialStatus.Text = $sync.Status }
        else { $lblStatus.Text = $sync.Status }
        
        if ($sync.Done) {
            $finalPrinterCount = 0; $finalMissingSerialCount = 0; $finalUnavailableCount = 0
            for ($resultIndex = 0; $resultIndex -lt $sync.Results.Count; $resultIndex++) {
                $resultRow = $sync.Results[$resultIndex]
                $resultType = "$($resultRow.Type)"
                $resultCount = "$($resultRow.Count)"
                if ($resultType -like 'Принтер*' -or ($resultCount -match '^\d+$' -and [long]$resultCount -gt 0)) {
                    $finalPrinterCount++
                }
                if ("$($resultRow.Serial)" -eq '-') { $finalMissingSerialCount++ }
                if ("$($resultRow.Error)" -eq 'недоступен') { $finalUnavailableCount++ }
            }
            if ($sync.Mode -eq 'report-preview') {
                if ($sync.ReportError) {
                    $lblReportTotal.Text = "v$scriptVersion  |  Ошибка сопоставления: $($sync.ReportError)"
                    $script:previewSignature = ''
                    $script:previewSnapshot = $null
                } else {
                    Refresh-ReportPreview
                    $script:previewSnapshot = $sync.ReportPreview
                    $script:previewSignature = Get-ReportSettingsSignature
                    $wideText = if ($sync.ReportWideSearchUsed) { 'Широкий поиск выполнен' } else { 'Широкий поиск не потребовался' }
                    $lblReportTotal.Text = "v$scriptVersion  |  Счётчики: $($sync.ReportReady)  |  IP в G: $($sync.ReportIPReady)  |  Пропущено: $($sync.ReportSkipped)  |  $wideText"
                }
            } elseif ($sync.Mode -eq 'report-save') {
                Refresh-ReportPreview
                $lblReportTotal.Text = if ($sync.ReportError) { "v$scriptVersion  |  Ошибка сохранения: $($sync.ReportError)" } else {
                    "v$scriptVersion  |  Счётчики: $($sync.ReportFilled)  |  IP в G: $($sync.ReportIPsUpdated)  |  Пропущено: $($sync.ReportSkipped)  |  $($sync.ReportOutput)"
                }
                $script:previewSignature = ''
            } elseif ($sync.Mode -eq 'serial-search') {
                $lblSerialTotal.Text = "v$scriptVersion  |  $($sync.Status)"
            } else {
                $lblTotal.Text = "v$scriptVersion  |  Устройств: $($dt.Rows.Count)  |  Принтеров/МФУ: $finalPrinterCount  |  Без серийника: $finalMissingSerialCount  |  Недоступно: $finalUnavailableCount"
            }
            $activeProgressBar = if ($sync.Mode -like 'report-*') { $reportProgressBar } elseif ($sync.Mode -eq 'serial-search') { $serialProgressBar } else { $uiProgressBar }
            $activeProgressBar.Style = 'Continuous'; $activeProgressBar.MarqueeAnimationSpeed = 0
            $timer.Stop()
            $script:updatingReportControls = $true
            $btnStart.Enabled = $true; $btnReport.Enabled = $true; $btnPreview.Enabled = $true
            $btnSaveReport.Enabled = ($sync.Mode -eq 'report-preview' -and -not $sync.ReportError -and
                $null -ne $script:previewSnapshot -and
                ($sync.ReportReady -gt 0 -or $sync.ReportIPReady -gt 0))
            $btnClear.Enabled = $true; $btnCsv.Enabled = $true
            $btnSerialStart.Enabled = $true; $btnSerialClear.Enabled = $true; $btnSerialCsv.Enabled = $true
            $txtInput.Enabled = $true; $rbScan.Enabled = $true; $rbManual.Enabled = $true
            $txtComm.Enabled = $true; $numTimeout.Enabled = $true
            $rbReportFile.Enabled = $true; $rbReportCustom.Enabled = $true; $rbReportCombined.Enabled = $true
            $rbReportScan.Enabled = $true; $rbReportManual.Enabled = $true
            $txtReportInput.Enabled = -not $rbReportFile.Checked
            $txtReportComm.Enabled = $true; $numReportTimeout.Enabled = $true
            $txtSerialList.Enabled = $true; $rbSerialScan.Enabled = $true; $rbSerialManual.Enabled = $true
            $txtSerialInput.Enabled = $true; $txtSerialComm.Enabled = $true; $numSerialTimeout.Enabled = $true
            $script:updatingReportControls = $false
            if ($sync.Mode -eq 'report-save') {
                $message = if ($sync.ReportError) { "Ошибка: $($sync.ReportError)" } else {
                    "Счётчиков заполнено: $($sync.ReportFilled)`nIP обновлено в G: $($sync.ReportIPsUpdated)`nСтрок без нового счётчика: $($sync.ReportSkipped)`n`nФайл отчёта: $($sync.ReportOutput)"
                }
                [void][Windows.Forms.MessageBox]::Show($form, $message, 'Отчёт по счётчикам', 'OK', $(if ($sync.ReportError) { 'Error' } else { 'Information' }))
            } elseif ($sync.Mode -eq 'report-preview' -and $sync.ReportError) {
                [void][Windows.Forms.MessageBox]::Show($form, $sync.ReportError, 'Сопоставление отчёта', 'OK', 'Error')
            }
        }
    }
    catch {
        $script:updatingReportControls = $true
        $uiError = "{0:o} | {1}`r`n{2}`r`n`r`n" -f (Get-Date), $_.Exception.Message, $_.ScriptStackTrace
        try {
            [System.IO.File]::AppendAllText((Join-Path $PSScriptRoot 'Get-PrinterCountersGui.error.log'), $uiError, [System.Text.UTF8Encoding]::new($false))
        }
        catch {}
        try { $timer.Stop() } catch {}
        if ($sync.Mode -like 'report-*') {
            $lblReportStatus.Text = 'Ошибка отображения результата. Подробности в Get-PrinterCountersGui.error.log'
        } elseif ($sync.Mode -eq 'serial-search') {
            $lblSerialStatus.Text = 'Ошибка отображения результата. Подробности в Get-PrinterCountersGui.error.log'
        } else {
            $lblStatus.Text = 'Ошибка отображения результата. Подробности в Get-PrinterCountersGui.error.log'
        }
        $btnStart.Enabled = $true; $btnReport.Enabled = $true; $btnPreview.Enabled = $true
        $btnSaveReport.Enabled = $false; $btnClear.Enabled = $true; $btnCsv.Enabled = $true
        $btnSerialStart.Enabled = $true; $btnSerialClear.Enabled = $true; $btnSerialCsv.Enabled = $true
        $txtInput.Enabled = $true; $rbScan.Enabled = $true; $rbManual.Enabled = $true
        $txtComm.Enabled = $true; $numTimeout.Enabled = $true
        $rbReportFile.Enabled = $true; $rbReportCustom.Enabled = $true; $rbReportCombined.Enabled = $true
        $rbReportScan.Enabled = $true; $rbReportManual.Enabled = $true
        $txtReportInput.Enabled = -not $rbReportFile.Checked
        $txtReportComm.Enabled = $true; $numReportTimeout.Enabled = $true
        $txtSerialList.Enabled = $true; $rbSerialScan.Enabled = $true; $rbSerialManual.Enabled = $true
        $txtSerialInput.Enabled = $true; $txtSerialComm.Enabled = $true; $numSerialTimeout.Enabled = $true
        $script:updatingReportControls = $false
    }
})

Update-InputHint
Update-ReportScope
[void]$form.ShowDialog()
$form.Dispose()