#requires -Version 7.2
# Verify the bootstrap itself out of band before first use.
[CmdletBinding()]
param(
    [ValidateSet('Probe','Prepare','Start','Rehearse')][string]$Action='Probe',
    [string]$Package=(Join-Path $PSScriptRoot 'FronchGuard-D5-LAN.zip'),
    [string]$Installed=(Join-Path $env:LOCALAPPDATA 'FronchGuard/Dynamic031f2e3b')
)
$ErrorActionPreference='Stop'
$expected='be9b0e293938985beff7efc9ff740156fa1cf29676bba9156f173ee6ffc6b41c'
$scriptHash='630bdae517274d33071346a515cd7c11d16db2336998c0100675aad39440c18a'
$file=Get-Item -LiteralPath $Package -Force
if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked archive'}
$handle=[IO.File]::Open($file.FullName,'Open','Read','Read')
try {
    if($handle.Length -gt 16MB -or (Get-FileHash -InputStream $handle -Algorithm SHA256).Hash -ne $expected){
        throw 'D6 rejected archive before extraction'
    }
    $handle.Position=0
    $root=Join-Path $PSScriptRoot ('d6-check-'+[guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $root -ItemType Directory)
    [IO.Compression.ZipFile]::ExtractToDirectory($handle,$root)
} finally { $handle.Dispose() }
$entry=Join-Path $root D5.ps1
$lock=[IO.File]::Open($entry,'Open','Read','Read')
try {
    if((Get-FileHash -InputStream $lock -Algorithm SHA256).Hash -ne $scriptHash){throw 'Bootstrap mismatch'}
    if($Action -ne 'Probe'){
        & $entry -Action $Action -Installed $Installed
        return
    }
    # Only retain enumerated diagnostic fields. Never read provisioning data.
    $rows=[ordered]@{}
    $ready=$false
    $verified=$false
    $failed=$false
    try {
        & $entry -Action Probe | ForEach-Object {
            if($_ -cmatch '^FG-K17/1 (UEFI|BOOT|TPM|VBS|HVCI|KMCI|DRIVERS|UPDATES) ([A-Z0-9_]{1,40})$'){
                if($rows.Contains($Matches[1])){throw 'Duplicate reading'}
                $rows[$Matches[1]]=$Matches[2]
            } elseif($_ -ceq 'FG D3 PACKAGE VERIFIED'){ $verified=$true }
            elseif($_ -ceq 'FG D3 WINDOWS READY'){ $ready=$true }
        }
    } catch {
        if(!$verified){throw}
        $failed=$true
    }
    $pass=($verified -and $ready -and !$failed -and $rows.Count -eq 8)
    $report=[ordered]@{
        format='FG-D6-1'
        utc=[DateTime]::UtcNow.ToString('o')
        build=[Environment]::OSVersion.Version.ToString()
        package=$expected
        verified=$verified
        ready=$pass
        readings=$rows
    }
    $path=Join-Path $root 'compatibility.json'
    $report | ConvertTo-Json | Set-Content -LiteralPath $path -Encoding utf8NoBOM
    Get-Content -LiteralPath $path
    Write-Output $path
    if(!$pass){throw 'D6 incomplete or negative diagnostic'}
} finally { $lock.Dispose() }
