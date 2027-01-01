# Local build only. Takes public material, never handles signing credentials.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ReleasePublic,
    [Parameter(Mandatory)][string]$ReferencePublic,
    [Parameter(Mandatory)][string]$GoldPublic,
    [Parameter(Mandatory)][string]$Installed,
    [ValidatePattern('^(A10|D3)-RC[0-9]+$')][string]$Name='A10-RC1'
)
$ErrorActionPreference='Stop'
function Read-FgPublicHex([string]$Path) {
    $hex=(Get-Content -LiteralPath $Path -Raw).Trim()
    if($hex -notmatch '^[0-9a-f]{64}$'){throw 'Invalid public key format'}
    return $hex
}
function Invoke-FgCargo([string[]]$Arguments) {
    & cargo @Arguments
    if($LASTEXITCODE -ne 0){throw 'Cargo failed'}
}
$prior=@{}
foreach($var in 'FG_RELEASE_PUB_HEX','FG_REFERENCE_PUB_HEX','FG_GOLDCLIENT_LAB_PUB_HEX','FG_A10_INSTALLED','FG_A10_CANDIDATE','CARGO_TARGET_DIR'){
    $prior[$var]=[Environment]::GetEnvironmentVariable($var,'Process')
}
Push-Location $PSScriptRoot
try {
    $out=Join-Path $PSScriptRoot $Name
    if(Test-Path -LiteralPath $out){throw 'Candidate already exists. Use a new number.'}
    $env:FG_RELEASE_PUB_HEX=Read-FgPublicHex $ReleasePublic
    $env:FG_REFERENCE_PUB_HEX=Read-FgPublicHex $ReferencePublic
    $env:FG_GOLDCLIENT_LAB_PUB_HEX=Read-FgPublicHex $GoldPublic
    $env:FG_A10_INSTALLED=(Resolve-Path -LiteralPath $Installed).Path
    $env:FG_A10_CANDIDATE=$out
    $env:CARGO_TARGET_DIR=Join-Path $PSScriptRoot 'target'
    $features=if($Name.StartsWith('D3-')){'gui,d3'}else{'gui'}
    $options=@('--locked','--offline','--release','--no-default-features','--features',$features,'--target','x86_64-pc-windows-msvc')
    Invoke-FgCargo (@('build')+$options+@('--bin','fronchguard-client','--bin','fronchguard-gui'))
    $bin=Join-Path $env:CARGO_TARGET_DIR 'x86_64-pc-windows-msvc\release'
    $null=New-Item -ItemType Directory -Path $out
    $files=[ordered]@{'FronchGuardGuiRecoveryLab.exe'='fronchguard-gui.exe';'FronchGuardLauncherWorker.exe'='fronchguard-client.exe'}
    $manifest="FG-CLIENT-RELEASE-1`tLAB10-B`n"
    foreach($filename in $files.Keys){
        $dst=Join-Path $out $filename
        Copy-Item -LiteralPath (Join-Path $bin $files[$filename]) -Destination $dst
        $hash=(Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLowerInvariant()
        $manifest+="$filename`t$((Get-Item -LiteralPath $dst).Length)`t$hash`n"
    }
    [IO.File]::WriteAllText((Join-Path $out 'fg-release.tsv'),$manifest,[Text.UTF8Encoding]::new($false))
    Invoke-FgCargo (@('test')+$options+@('--bin','fronchguard-gui','a10_candidate','--','--ignored','--nocapture'))
    if($features -eq 'gui,d3'){
        Invoke-FgCargo (@('test')+$options+@('--bin','fronchguard-client','d3_registry','--','--ignored','--nocapture'))
        if(!(Test-Path -LiteralPath (Join-Path $out 'approved-integrity.tsv'))){throw 'Profile validation missing'}
    }
    & (Join-Path $bin 'fronchguard-client.exe') --fg-native-protection-check
    if($LASTEXITCODE -ne 0){throw 'Worker health check failed'}
    Write-Output "UNSIGNED LOCAL CANDIDATE $out"
} finally {
    foreach($var in $prior.Keys){[Environment]::SetEnvironmentVariable($var,$prior[$var],'Process')}
    Pop-Location
}
