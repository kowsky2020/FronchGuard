#requires -Version 7.4
param([Parameter(Mandatory,Position=0)]
    [ValidateSet('Check','Install','Request','Review','Activate','Start')] [string]$Action,
    [string]$Certificate)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$files=@{
    'fg-release.sig' = 'D944B5909EBF288EE871B7D7CFF4F0B94006D310D55440951AAE23CC6F3D3805'
    'fg-release.tsv' = '369383C92B164A878999D7D1630747961E3CCD4D54F7E24D61DF23250877C849'
    'FronchGuardGuiRecoveryLab.exe' = 'B481BE412F0DFC4D21353C19859F02A8D5D8F356BF3EBCF063995C9CC2FA44C1'
    'FronchGuardLauncherWorker.exe' = 'D72326FBE8DFFAB8847D517F05CEC40830C081838B6994712DC29A1482FBDE44'
    'client-ca.crt' = '703CC29888066B0E7DF129FED71E194851BFC60F0D5C8FA1FDECA45A302A0029'
    'pki/client/server-ca.crt' = '6783F912DF66EC7D56294711AF748E4B69885A861201C085B61233EA2F0182FA'
    'pki/client/transport-ca.crt' = 'A039B8894A6971A4FDEE521013182CB7066AAA91F8F5EDCACA2D0C817280804A'
    'pki/client/updates.pub' = '97034A171FA0B79C6BC7A4091CC1E63E0A4CC871E2D2F55C6F446ADB39C60AEE'
    'pki/client/delivery.addr' = 'D4C3114C3C7814070D9508ECAFA9A87044B3650B29E69F96A9CEFADEDB9AADAF'
    'pki/client/accepted-server.bundle' = '02166CE6791460ADF9EA19AF7001AB1849072145E6380839EEFB220F4B539CF9'
    'rti02-reference/candidate-steam-verified.json' = '14491C1B61172824108F54481E09277BA3BAE766B70D504FE2F23F8D3251CEF2'
    'rti02-reference/candidate-steam-verified.sig' = 'FB8D1F6F4C189F110865990037100E0C3D99311F6F1BFBE5C47905DF4AE88ED4'
    'rti02-reference/rti-reference.pub' = 'A6F0AA1B8B4F9EDF0B8EB6321E0604031D18751DD5EC5DFA2FBE7FE981BC77D7'
    'resources/steam.resources.observed.tsv' = '91686B262F27D21D86E857555E1F206E295C7091786628B24037A434D791C1E9'
    'integrity/steam.reference.sig' = '4AA1C199DC58285798615323074E2731958A3E82106B636852FA47ECE9E869E1'
    'integrity/steam.reference.tsv' = '4BAA71FCC9F1D6A52F41531CB39ACB966AF8DB018CD8E1CA5D0B317DC38FF436'
    'resources/goldclient.resources.observed.tsv' = '30BA19B2B4013F81E7469615028BA0C4FBAD4F3F65935FE25C2C7630A7C78236'
    'integrity/goldclient.reference.sig' = '0A23BFEEEE84FDB6136DBB8551907B08175D62AA43B8B00DEC7AC8E0A90D667F'
    'integrity/goldclient.reference.tsv' = '71F3BF703CCC5A9A2D46947D61C3984715AFC82510E7A4943D969DAC2A6181F5'
}
function Assert-PlainPath([string]$Path) {
    $entry=Get-Item -Force -LiteralPath $Path
    if($entry.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Enlace rechazado en $Path"}
}
function Test-Payload([string]$Dir, [bool]$Installed) {
    foreach($name in $files.Keys){
        if($Installed -and $name -eq 'pki/client/accepted-server.bundle'){continue} # Worker verifies updated signed floor
        $path=Join-Path $Dir $name
        Assert-PlainPath $path
        if((Get-FileHash -LiteralPath $path).Hash -ne $files[$name]){throw "Archivo inesperado o alterado en $name"}
    }
    & "$Dir/FronchGuardLauncherWorker.exe" --fg-verify-package
    if($LASTEXITCODE -ne 0){throw 'Falló la verificación de RC3'}
}
$source=Join-Path $PSScriptRoot 'payload'
if($Action -in 'Check','Install'){
    Test-Payload $source $false
    if($Action -eq 'Check'){return}
}
$parent=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'FronchGuard'
$root=Join-Path $parent 'BetaD8'
$pki=Join-Path $root 'pki/client'
$csr=Join-Path $root 'client.csr'
$crt=Join-Path $pki 'client.crt'
$me=[Security.Principal.WindowsIdentity]::GetCurrent().User
if($Action -eq 'Install'){
    [IO.Directory]::CreateDirectory($parent) | Out-Null
    Assert-PlainPath $parent
    if(Test-Path -LiteralPath $root){throw 'BetaD8 ya existe. Conservá la instalación y usá Review o Start.'}
    $stage=Join-Path $parent ([guid]::NewGuid().ToString('N'))
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($me)
    foreach($sid in $me,[Security.Principal.SecurityIdentifier]::new('S-1-5-18')){
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($stage),$acl)
    foreach($name in $files.Keys){
        $out=Join-Path $stage $name
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($out)) | Out-Null
        [IO.File]::Copy((Join-Path $source $name),$out,$false)
    }
    Test-Payload $stage $false
    [IO.Directory]::Move($stage,$root)
    Write-Output "Instalado en $root"
}
foreach($dir in $parent,$root,"$root/pki",$pki){Assert-PlainPath $dir}
foreach($dir in $root,"$root/pki",$pki){
    $acl=Get-Acl -LiteralPath $dir
    if($dir -eq $root -and !$acl.AreAccessRulesProtected){throw 'Falta protección del directorio'}
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.IdentityReference.Value -notin $me.Value,'S-1-5-18'){throw 'Permisos inesperados en BetaD8'}
    }
}
Test-Payload $root $true
if($Action -in 'Install','Request'){
    & "$root/FronchGuardLauncherWorker.exe" --fg-d3-check
    if($LASTEXITCODE -ne 0){throw 'Revisá el diagnóstico D3 antes de solicitar el alta'}
    if($Action -eq 'Install'){return}
}
# Embedded at packaging time, covered by the independently authenticated ZIP digest.
Add-Type -TypeDefinition @'
__D8_SOURCE__
'@
if($Action -eq 'Request'){
    foreach($f in $csr,$crt,"$pki/client.key"){
        if(Test-Path -LiteralPath $f){throw 'Ya existe una identidad o solicitud. Usá Review.'}
    }
    [BetaD8]::Request($pki,$csr)
}
if($Action -in 'Request','Review'){
    Write-Output "Compartí únicamente $csr y confirmá por otro canal estos dos valores"
    [BetaD8]::Review($csr)
    return
}
Assert-PlainPath "$pki/client.key"
if($Action -eq 'Activate'){
    if(!$Certificate -or [IO.Path]::GetExtension($Certificate) -ne '.crt'){throw 'Indicá -Certificate con el archivo .crt público'}
    [BetaD8]::Verify($csr,"$root/client-ca.crt",(Resolve-Path -LiteralPath $Certificate).ProviderPath,$crt)
    Write-Output 'Certificado instalado. Auth verificará la revocación al conectar.'
    return
}
[BetaD8]::Verify($csr,"$root/client-ca.crt",$crt,'')
Start-Process -FilePath "$root/FronchGuardGuiRecoveryLab.exe" -WorkingDirectory $root
