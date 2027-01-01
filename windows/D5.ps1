#requires -Version 7.2
# Bootstrap from an independently authenticated copy of this script.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Probe','Prepare','Start','Rehearse')][string]$Action,
    [string]$Package=(Join-Path $PSScriptRoot 'FronchGuard-D4-Validation.zip'),
    [string]$Installed=(Join-Path $env:LOCALAPPDATA 'FronchGuard/Dynamic031f2e3b')
)
$ErrorActionPreference='Stop'
$pin='1e80c059b6eda411b0332a7e7e14394455a58547cd23daa7d8e4169cafc0fd78'
$helper='5a9287431996ad5f515721f472b568556ad8efe41744d7122c0182baea5bd492'
$files='fg-release.tsv','fg-release.sig','FronchGuardGuiRecoveryLab.exe','FronchGuardLauncherWorker.exe'
$zip=Get-Item -LiteralPath $Package
if($zip.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked package rejected'}
$inputFile=[IO.File]::Open($zip.FullName,'Open','Read','Read')
try {
    if($inputFile.Length -gt 16MB -or (Get-FileHash -InputStream $inputFile -Algorithm SHA256).Hash -ne $pin){
        throw 'D5 package rejected before extraction'
    }
    $inputFile.Position=0
    $root=Join-Path $PSScriptRoot ('d5-verified-'+[guid]::NewGuid().ToString('N'))
    [void](New-Item -Path $root -ItemType Directory)
    [IO.Compression.ZipFile]::ExtractToDirectory($inputFile,$root)
} finally { $inputFile.Dispose() }
$src=Join-Path $root 'D3-RC3'
$scriptFile=Join-Path $root 'D4.ps1'
$lock=[IO.File]::Open($scriptFile,'Open','Read','Read')
try {
    if((Get-FileHash -InputStream $lock -Algorithm SHA256).Hash -ne $helper){throw 'Helper rejected'}
    if($Action -ne 'Rehearse'){
        & $scriptFile -Action $Action -Source $src -Installed $Installed
        return
    }
    # No credentials or shared game data in this copy.
    $base=Join-Path $root 'sandbox'
    [void](New-Item -Path $base -ItemType Directory)
    foreach($name in $files){
        Copy-Item -LiteralPath (Join-Path $Installed $name) -Destination $base
    }
    & $scriptFile -Action Prepare -Source $src -Installed $base
    $side=(Get-Item "$base\release-*").FullName
    $held=Join-Path $root 'held-v9'
    [IO.Directory]::Move($side,$held)
    foreach($name in $files){
        if((Get-FileHash -LiteralPath (Join-Path $base $name)).Hash -ne
           (Get-FileHash -LiteralPath (Join-Path $Installed $name)).Hash){throw 'Rollback failed'}
    }
    if(Test-Path -LiteralPath $side){throw 'Unexpected active v9'}
    & $scriptFile -Action Prepare -Source $src -Installed $base
    foreach($name in $files){
        if((Get-FileHash -LiteralPath (Join-Path $side $name)).Hash -ne
           (Get-FileHash -LiteralPath (Join-Path $held $name)).Hash){throw 'Restage failed'}
    }
    'D5 isolated signed file transition v8/v9/v8/v9 verified'
} finally { $lock.Dispose() }
