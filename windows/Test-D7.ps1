#requires -Version 7.2
# Development check, never included in the client package.
[CmdletBinding()]
param(
    [string]$Archive=(Join-Path $PSScriptRoot 'FronchGuard-D3-RC3-Windows-SIGNED.zip'),
    [string]$Base=(Join-Path $env:LOCALAPPDATA 'FronchGuard/Dynamic031f2e3b')
)
$ErrorActionPreference='Stop'
$manifest='369383c92b164a878999d7d1630747961e3ccd4d54f7e24d61df23250877c849'
$worker='FronchGuardLauncherWorker.exe'
$gui='FronchGuardGuiRecoveryLab.exe'
$names=@('fg-release.sig','fg-release.tsv',$worker,$gui)
$lab=Join-Path $PSScriptRoot ('d7-qa-'+[Guid]::NewGuid().ToString('N'))
$source=Join-Path $lab 'source'
$trusted=Join-Path $lab 'trusted'
$target=Join-Path $lab 'staged'
$prior=Join-Path $lab 'prior'
$zip=[IO.File]::Open((Resolve-Path -LiteralPath $Archive).Path,'Open','Read','Read')
try {
    if((Get-FileHash -InputStream $zip -Algorithm SHA256).Hash -ne '0ed3955f5a36ccdb3013a552409962df3dbf4f3542c53ed2d5405762222fbc04'){
        throw 'Transport digest mismatch'
    }
    $zip.Position=0
    [IO.Compression.ZipFile]::ExtractToDirectory($zip,$trusted)
} finally {$zip.Dispose()}
if(Compare-Object $names @(Get-ChildItem -LiteralPath $trusted -Force -Name)){throw 'Unexpected files'}
$tool=Join-Path $trusted $worker
if((Get-FileHash -LiteralPath $tool).Hash -ne 'd72326fbe8dffab8847d517f05cec40830c081838b6994712dc29a1482fbde44'){throw 'Unexpected worker'}
& $tool --fg-verify-package
if($LASTEXITCODE -ne 0){throw 'Signed installer rejected'}
foreach($dir in $target,$source,$prior){[void](New-Item -Type Directory -Path $dir)}
foreach($name in $names){
    Copy-Item -LiteralPath (Join-Path $trusted $name) -Destination $source
    Copy-Item -LiteralPath (Join-Path $Base $name) -Destination $prior
}
function Test-FgStageRejected([string]$From,[string]$Digest) {
    $result=& $tool --fg-stage-verified $From $target $Digest 2>&1
    if($LASTEXITCODE -ne 4 -or @(Get-ChildItem -LiteralPath $target -Force).Count -ne 0){
        throw "Staging rejection or cleanup failed: $result"
    }
}
foreach($name in $names){
    $path=Join-Path $source $name
    $bytes=[IO.File]::ReadAllBytes($path)
    $bytes[-1]=$bytes[-1] -bxor 1
    [IO.File]::WriteAllBytes($path,$bytes)
    Test-FgStageRejected $source $manifest
    Copy-Item -LiteralPath (Join-Path $trusted $name) -Destination $source -Force
}
Test-FgStageRejected $source ('0'*64)
Test-FgStageRejected $prior $manifest
[IO.File]::WriteAllText((Join-Path $source 'unexpected.txt'),'excluded')
& $tool --fg-stage-verified $source $target $manifest
if($LASTEXITCODE -ne 0){throw 'Clean pair rejected'}
$dest=Join-Path $target "release-$manifest"
if(Compare-Object $names @(Get-ChildItem -LiteralPath $dest -Force -Name)){throw 'Unexpected staged file'}
$repeat=& $tool --fg-stage-verified $source $target $manifest 2>&1
if($LASTEXITCODE -ne 4){throw 'Existing destination replaced'}
foreach($name in $names){
    if((Get-FileHash (Join-Path $dest $name)).Hash -ne (Get-FileHash (Join-Path $trusted $name)).Hash){throw 'File mismatch'}
}
& (Join-Path $dest $worker) --fg-verify-package
if($LASTEXITCODE -ne 0){throw 'Invalid staged pair'}
'D7 verified four tamper cases, wrong digest, signed v8 rejection, extra file exclusion and no overwrite'
