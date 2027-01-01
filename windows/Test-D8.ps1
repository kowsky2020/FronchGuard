#requires -Version 7.4
param([string]$Public="$PSScriptRoot/D8-public")
$ErrorActionPreference='Stop'
Add-Type -Path "$PSScriptRoot/D8.cs"
function Deny([scriptblock]$Operation){
    try { & $Operation } catch { Write-Output "Rechazado $($_.Exception.GetBaseException().Message)";return }
    throw 'Se aceptó una entrada inválida'
}
$csr="$Public/1.csr"
$ca="$Public/client-ca.crt"
$cert="$Public/1.crt"
if(([BetaD8]::Review($csr) -split "\n")[1] -ne 'b6eade0d0ffbd89a0b0eb94bc1b484acefd3efcad5db7f23fb54e69a2f9eb32a'){throw 'Desacuerdo con el emisor'}
$dir="$Public/test-$([guid]::NewGuid().ToString('N'))"
[IO.Directory]::CreateDirectory($dir)|Out-Null
$out="$dir/saved.crt"
[BetaD8]::Verify($csr,$ca,$cert,$out)
[BetaD8]::Verify($csr,$ca,$out,'')
Deny { [BetaD8]::Verify($csr,$ca,$cert,$out) }
Deny { [BetaD8]::Verify($csr,$ca,"$Public/0.crt",'') }
Deny { [BetaD8]::Verify($csr,$cert,$cert,'') }
[IO.File]::WriteAllText("$dir/double.crt",([IO.File]::ReadAllText($cert) * 2))
Deny { [BetaD8]::Verify($csr,$ca,"$dir/double.crt",'') }
foreach($file in $csr,$cert){
    $lines=[IO.File]::ReadAllLines($file)
    $der=[Convert]::FromBase64String(($lines[1..($lines.Length-2)] -join ''))
    $der[-1]=$der[-1] -bxor 1
    $bad="$dir/bad.pem"
    [IO.File]::WriteAllLines($bad,[string[]]@($lines[0],[Convert]::ToBase64String($der),$lines[-1]))
    if($file -eq $csr){Deny { [BetaD8]::Review($bad) }}
    else { Deny { [BetaD8]::Verify($csr,$ca,$bad,'') }}
}
Write-Output 'D8 public tests OK'
