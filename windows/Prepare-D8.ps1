#requires -Version 7.4
param([string]$PublicRoot="$env:LOCALAPPDATA/FronchGuard/Dynamic031f2e3b",
      [string]$ClientCA="$PSScriptRoot/D8-public/client-ca.crt")
$ErrorActionPreference='Stop'
$zip=Join-Path $PSScriptRoot 'FronchGuard-D3-RC3-Windows-SIGNED.zip'
if((Get-FileHash -LiteralPath $zip).Hash -ne '0ED3955F5A36CCDB3013A552409962DF3DBF4F3542C53ED2D5405762222FBC04'){throw 'RC3 incorrecto'}
$temp=Join-Path $PSScriptRoot ('D8-build-'+[guid]::NewGuid().ToString('N'))
$kit="$temp/kit"
$payload="$kit/payload"
Expand-Archive -LiteralPath $zip -DestinationPath $payload
$script=Get-Content -Raw -LiteralPath "$PSScriptRoot/D8.ps1"
$script=$script.Replace('__D8_SOURCE__',(Get-Content -Raw -LiteralPath "$PSScriptRoot/D8.cs"))
[IO.File]::WriteAllText("$kit/D8.ps1",$script)
Copy-Item -LiteralPath "$PSScriptRoot/BETA.md" -Destination $kit
Copy-Item -LiteralPath $ClientCA -Destination "$payload/client-ca.crt"
$names=@('pki/client/server-ca.crt','pki/client/transport-ca.crt','pki/client/updates.pub','pki/client/delivery.addr','pki/client/accepted-server.bundle','rti02-reference/candidate-steam-verified.json','rti02-reference/candidate-steam-verified.sig','rti02-reference/rti-reference.pub')
foreach($profile in 'steam','goldclient'){
    $names+=@("resources/$profile.resources.observed.tsv","integrity/$profile.reference.sig","integrity/$profile.reference.tsv")
}
foreach($name in $names){
    $dest=Join-Path $payload $name
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))|Out-Null
    [IO.File]::Copy((Join-Path $PublicRoot $name),$dest,$false)
}
& "$kit/D8.ps1" Check
$bundle="$temp/FronchGuard-D8-Beta-LAN.zip"
[IO.Compression.ZipFile]::CreateFromDirectory($kit,$bundle)
Write-Output $bundle
(Get-FileHash $bundle).Hash
