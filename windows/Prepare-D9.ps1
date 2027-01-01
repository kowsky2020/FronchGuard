#requires -Version 7.4
$ErrorActionPreference='Stop'
$zip=Join-Path $PSScriptRoot 'FronchGuard-D8-Beta-LAN.zip'
if((Get-FileHash $zip).Hash -ne 'DCCE26845D0D0B30F286EBDFDF3DDE0DAEA2ECC52EF7BF1349422A58626F590E'){throw 'Origen D8 inesperado'}
$out=Join-Path $PSScriptRoot ('D9-build-'+[guid]::NewGuid().ToString('N'))
Expand-Archive -LiteralPath $zip -DestinationPath "$out/input"
$prior=$env:FG_D9_PAYLOAD
try {
    $env:FG_D9_PAYLOAD="$out/input/payload"
    $manifest="$PSScriptRoot/d9/Cargo.toml"
    cargo test --release --locked --offline --manifest-path $manifest
    if($LASTEXITCODE){throw 'Pruebas D9 fallidas'}
    cargo build --release --locked --offline --manifest-path $manifest
    if($LASTEXITCODE){throw 'Compilación D9 fallida'}
    [IO.Directory]::CreateDirectory("$out/kit")|Out-Null
    Copy-Item -LiteralPath "$PSScriptRoot/d9/target/release/fronchguard-beta.exe" -Destination "$out/kit/FronchGuard-D9.exe"
    Copy-Item -LiteralPath "$PSScriptRoot/D9_JUGADORES.md" -Destination "$out/kit"
    [IO.Compression.ZipFile]::CreateFromDirectory("$out/kit","$out/FronchGuard-D9-Beta.zip")
    $out
    (Get-FileHash "$out/FronchGuard-D9-Beta.zip").Hash
} finally {
    $env:FG_D9_PAYLOAD=$prior
}
