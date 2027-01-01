#requires -Version 7.2
# Offline transition. Only the reviewed v8 base and the signed RC3 v9 pair.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Probe','Prepare','Start')][string]$Action,
    [Parameter(Mandatory)][string]$Source,
    [string]$Installed
)
$ErrorActionPreference='Stop'
$worker='FronchGuardLauncherWorker.exe'
$gui='FronchGuardGuiRecoveryLab.exe'
$digest='369383c92b164a878999d7d1630747961e3ccd4d54f7e24d61df23250877c849'
$rc3=@{
    $worker='d72326fbe8dffab8847d517f05cec40830c081838b6994712dc29a1482fbde44'
    $gui='b481be412f0dfc4d21353c19859f02a8d5d8f356bf3ebcf063995c9cc2fa44c1'
    'fg-release.tsv'=$digest
    'fg-release.sig'='d944b5909ebf288ee871b7d7cff4f0b94006d310d55440951aae23cc6f3d3805'
}
$base=@{
    $worker='050ce1130ebc9669570deee34205e9bdc5c082e12d70e92562ae62823519f573'
    $gui='6bb8aa4e14303a170903d04612fa49a7294bbce596b03e7a461a5403d394cdf5'
    'fg-release.tsv'='79ae2ce841459415d252b406443aaefbe44ee716d3ae2036049259fd507517b7'
    'fg-release.sig'='25a056945f09c3a99df63c0c03d207c2e06a5f39e5f95680e6151456991cbebb'
}
function Resolve-FgDirectory([string]$Path) {
    $item=Get-Item -LiteralPath $Path -Force
    if(!$item.PSIsContainer -or $item.FullName -notmatch '^[a-z]:\\'){throw 'Local directory required'}
    for($p=$item;$null -ne $p;$p=$p.Parent){
        if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked directory rejected'}
    }
    $item.FullName
}
$locks=[Collections.Generic.List[IO.FileStream]]::new()
function Lock-FgPair($Path,$Pins) {
    foreach($name in $Pins.Keys){
        $file=Get-Item -Force -LiteralPath (Join-Path $Path $name)
        if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked file rejected'}
        $handle=[IO.File]::Open($file.FullName,'Open','Read','Read')
        $locks.Add($handle)
        if($handle.Length -gt 128MB -or (Get-FileHash -InputStream $handle -Algorithm SHA256).Hash -ne $Pins[$name]){
            throw [IO.InvalidDataException]::new("Unexpected digest for $name")
        }
    }
}
function Confirm-FgPair($Path) {
    & (Join-Path $Path $worker) --fg-verify-package
    if($LASTEXITCODE -ne 0){throw 'Signed pair rejected'}
}
try {
    $Source=Resolve-FgDirectory $Source
    Lock-FgPair $Source $rc3
    Confirm-FgPair $Source
    if($Action -eq 'Probe'){
        & (Join-Path $Source $worker) --fg-d3-check
        if($LASTEXITCODE -ne 0){throw 'Windows evidence incomplete or negative'}
        return
    }
    if(!$Installed){throw 'Installed directory required'}
    $Installed=Resolve-FgDirectory $Installed
    Lock-FgPair $Installed $base
    $dest=Join-Path $Installed "release-$digest"
    if($Source.StartsWith("$dest\",[StringComparison]::OrdinalIgnoreCase) -or $Source -eq $dest){
        throw 'Independent recovery source required'
    }
    if(Get-Process -Name hl,FronchGuardGuiRecoveryLab,FronchGuardLauncherWorker -ErrorAction SilentlyContinue |
        Where-Object { $_.ProcessName -eq 'hl' -or !$_.Path -or $_.Path.StartsWith("$Installed\",[StringComparison]::OrdinalIgnoreCase) }){
        throw 'Close the game and installed launcher before changing versions'
    }
    if(Test-Path -LiteralPath $dest){
        $dest=Resolve-FgDirectory $dest
        $mark=$locks.Count
        try { Lock-FgPair $dest $rc3 }
        catch [IO.InvalidDataException],[System.Management.Automation.ItemNotFoundException] {
            while($locks.Count -gt $mark){$locks[$mark].Dispose();$locks.RemoveAt($mark)}
            $quarantine=Join-Path $Installed ("damaged-"+[guid]::NewGuid().ToString('N'))
            [IO.Directory]::Move($dest,$quarantine)
            Write-Warning "Damaged pair retained in $quarantine"
        }
    }
    if(!(Test-Path -LiteralPath $dest)){
        & (Join-Path $Source $worker) --fg-stage-verified $Source $Installed $digest
        if($LASTEXITCODE -ne 0){throw 'Staging failed. No fallback to v8.'}
        $dest=Resolve-FgDirectory $dest
        Lock-FgPair $dest $rc3
    }
    Confirm-FgPair $dest
    if($Action -eq 'Start'){
        Start-Process -FilePath (Join-Path $dest $gui) -WorkingDirectory $dest -WindowStyle Normal
    }
} finally {
    foreach($handle in $locks){$handle.Dispose()}
}
