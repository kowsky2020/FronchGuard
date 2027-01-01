#requires -Version 7.2
param([Parameter(Mandatory)][string]$Installed)
$ErrorActionPreference='Stop'
$root=Join-Path $PSScriptRoot ("d4-test-"+[guid]::NewGuid().ToString('N'))
$source=Join-Path $root 'source'
$base=Join-Path $root 'base'
$files='FronchGuardGuiRecoveryLab.exe','FronchGuardLauncherWorker.exe','fg-release.sig','fg-release.tsv'
foreach($dir in $source,$base){ [void][IO.Directory]::CreateDirectory($dir) }
foreach($name in $files){
    Copy-Item -LiteralPath (Join-Path $Installed $name) -Destination $base
    Copy-Item -LiteralPath (Join-Path "$PSScriptRoot\D3-RC3" $name) -Destination $source
}
function Invoke-FgPrepare { & "$PSScriptRoot\D4.ps1" -Action Prepare -Source $source -Installed $base }
function Assert-FgRejected {
    try { Invoke-FgPrepare } catch [IO.InvalidDataException] {return}
    throw 'Unexpected acceptance'
}
Invoke-FgPrepare
$dest=(Get-Item "$base\release-*").FullName
Invoke-FgPrepare
[IO.File]::WriteAllBytes("$source\fg-release.sig",[byte[]]::new(64))
Assert-FgRejected
Copy-Item -LiteralPath "$PSScriptRoot\D3-RC3\fg-release.sig" -Destination $source -Force
[IO.File]::WriteAllBytes("$dest\fg-release.sig",[byte[]]::new(63))
Invoke-FgPrepare
[IO.File]::Move("$dest\fg-release.tsv","$root\missing.tsv")
Invoke-FgPrepare
[IO.File]::AppendAllText("$dest\FronchGuardLauncherWorker.exe","test")
Invoke-FgPrepare
if(@(Get-ChildItem $base -Directory -Filter 'damaged-*').Count -ne 3){throw 'Recovery count'}
foreach($name in $files){
    if((Get-FileHash "$dest\$name").Hash -ne (Get-FileHash "$source\$name").Hash){throw 'Recovery mismatch'}
    if((Get-FileHash "$base\$name").Hash -ne (Get-FileHash "$Installed\$name").Hash){throw 'Base changed'}
}
Copy-Item -LiteralPath "$base\fg-release.tsv" -Destination $source -Force
Assert-FgRejected
Write-Output 'D4 signed migration, repeat, repair and incompatible manifest checks passed'
