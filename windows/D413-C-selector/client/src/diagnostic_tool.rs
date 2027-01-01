//! Local diagnostic tools. Fixed system paths and arguments only.
use std::{
    ffi::OsString,
    io::Read,
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use windows_sys::Win32::System::{
    SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
};
pub const LIMIT: u64 = 4096;
pub enum Probe {
    Tpm,
    DeviceGuard,
    DriverPolicy,
    Validation,
}
// Project only the fields needed for the current boot. Do not export the log.
const VALIDATION: &str = r#"
$ErrorActionPreference='Stop'
function Get-ProbeFailure($record) {
 $ex=$record.Exception
 if($ex -is [UnauthorizedAccessException] -or $ex.NativeErrorCode -eq 'AccessDenied' -or $record.CategoryInfo.Category -eq 'PermissionDenied'){return 'DENIED'}
 if($ex -is [TimeoutException] -or $record.CategoryInfo.Category -eq 'OperationTimeout'){return 'TIMEOUT'}
 if($ex.NativeErrorCode -in @('InvalidClass','InvalidNamespace','NotSupported') -or $ex -is [System.Diagnostics.Eventing.Reader.EventLogNotFoundException]){return 'UNAVAILABLE'}
 return 'ERROR'
}
$g='!INVALID'
$p='!BOOT_INVALID'
try {
 $rows=@(Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -Property VirtualizationBasedSecurityStatus,SecurityServicesConfigured,SecurityServicesRunning,CodeIntegrityPolicyEnforcementStatus -OperationTimeoutSec 2)
 if($rows.Count -eq 1){
  $r=$rows[0]
  $g='{0}|{1}|{2}|{3}' -f $r.VirtualizationBasedSecurityStatus,($r.SecurityServicesConfigured -join ','),($r.SecurityServicesRunning -join ','),$r.CodeIntegrityPolicyEnforcementStatus
 }elseif($rows.Count -eq 0){$g='!ABSENT'}
}catch{$g='!'+(Get-ProbeFailure $_)}
$stage='BOOT_'
try {
 $boot=(Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime -OperationTimeoutSec 2).LastBootUpTime
 if($boot -is [datetime] -and $boot -le (Get-Date)){
  $stage=''
  $p='!ABSENT'
  $events=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational';Id=3099,3100,3101,3102,3105;StartTime=$boot} -MaxEvents 64
  foreach($e in $events){
   if($e.ProviderName -ne 'Microsoft-Windows-CodeIntegrity' -or $e.TimeCreated -lt $boot -or $e.TimeCreated -gt (Get-Date)){continue}
   if($e.Id -ne 3099){$p='!INVALID'; break}
   $fields=@{}
   foreach($x in ([xml]$e.ToXml()).Event.EventData.Data){$fields.Add($x.Name,$x.'#text')}
   if($fields.PolicyGUID -ne '{d2bda982-ccf6-4344-ac5b-0b44427b6816}'){continue}
   $p='{0}|{1}|{2}|{3}|{4}' -f $fields.PolicyGUID,$fields.PolicyIdBuffer,$fields.Status,$fields.Options,$fields.OptionsV2
   if($fields.PolicyHashSize -in @('32','0x20') -and $fields.PolicyHash -match '^[0-9a-fA-F]{64}$'){$p+='@'+$fields.PolicyHash}
   break
  }
 }
}catch{
 if($stage -eq '' -and $_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*'){$p='!ABSENT'}
 else{$p='!'+$stage+(Get-ProbeFailure $_)}
}
[Console]::WriteLine($g+';'+$p)
"#;
// Filter locally. Never print unrelated policies or accept a display name as identity.
const DRIVER_POLICY: &str = r#"
$ErrorActionPreference='Stop'
try {
 $tool=[IO.Path]::Combine([Environment]::SystemDirectory,'CiTool.exe')
 if (![IO.File]::Exists($tool)) { 'UNAVAILABLE'; exit 0 }
 $raw=& $tool -lp -json
 if ($LASTEXITCODE -in @(-2147024891,5)) { 'DENIED'; exit 0 }
 if ($LASTEXITCODE -ne 0) { 'FAILED'; exit 0 }
 $r=ConvertFrom-Json -InputObject ($raw -join "`n")
 if ($null -eq $r.OperationResult -or $r.OperationResult -ne 0 -or $r.Policies -isnot [array]) { 'INVALID'; exit 0 }
 $id=[guid]'d2bda982-ccf6-4344-ac5b-0b44427b6816'
 $rows=@($r.Policies | Where-Object { [guid]$_.PolicyID -eq $id })
 if ($rows.Count -eq 0) { 'ABSENT'; exit 0 }
 if ($rows.Count -ne 1) { 'DUPLICATE'; exit 0 }
 $p=$rows[0]
 if ([guid]$p.BasePolicyID -ne $id -or $p.IsSystemPolicy -isnot [bool] -or !$p.IsSystemPolicy -or $p.IsSignedPolicy -isnot [bool] -or !$p.IsSignedPolicy -or $p.IsEnforced -isnot [bool] -or $p.IsAuthorized -isnot [bool] -or $null -eq $p.Status -or $p.Status -ne 0) { 'INVALID'; exit 0 }
 if (!$p.IsEnforced) { 'INACTIVE'; exit 0 }
 if (!$p.IsAuthorized) { 'INVALID'; exit 0 }
 [Console]::WriteLine(('ACTIVE|{0}' -f $p.Version))
} catch { 'FAILED' }
"#;
const CIM: &str = r#"
$ErrorActionPreference='Stop'
try {
 $d=@(Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -Property VirtualizationBasedSecurityStatus,SecurityServicesConfigured,SecurityServicesRunning,CodeIntegrityPolicyEnforcementStatus -OperationTimeoutSec 2)
 if ($d.Count -ne 1) { exit 3 }
 $r=$d[0]
 [Console]::WriteLine(('{0}|{1}|{2}|{3}' -f $r.VirtualizationBasedSecurityStatus,($r.SecurityServicesConfigured -join ','),($r.SecurityServicesRunning -join ','),$r.CodeIntegrityPolicyEnforcementStatus))
} catch { exit 4 }
"#;
pub fn device_guard() -> Result<(String, String), &'static str> {
    let data = run(Probe::DeviceGuard)?;
    split_guard(&data)
}
fn split_guard(data: &[u8]) -> Result<(String, String), &'static str> {
    let row = std::str::from_utf8(data).map_err(|_| "FORMATO")?.trim();
    if row.lines().count() != 1 || row.matches('|').count() != 3 {
        return Err("FORMATO");
    }
    let (vbs, ci) = row.rsplit_once('|').ok_or("FORMATO")?;
    Ok((vbs.to_owned(), ci.to_owned()))
}
#[test]
fn guard_row() {
    assert_eq!(
        split_guard(b"2|1,2|2|1\r\n"),
        Ok(("2|1,2|2".into(), "1".into()))
    );
    assert_eq!(split_guard(b"0|0|0|"), Ok(("0|0|0".into(), "".into())));
    for row in ["2|2|2", "2|2|2|0|1", "2|2|2|2\n0"] {
        assert!(split_guard(row.as_bytes()).is_err());
    }
}
pub fn run(probe: Probe) -> Result<Vec<u8>, &'static str> {
    run_bounded(probe, Duration::from_secs(3))
}
pub fn system_dir() -> Result<PathBuf, &'static str> {
    let mut buf = [0u16; 32768];
    // SAFETY: pass the full buffer length in UTF-16 code units.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return Err("DIRECTORIO_SISTEMA");
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..n])))
}
pub fn run_bounded(probe: Probe, limit: Duration) -> Result<Vec<u8>, &'static str> {
    let dir = system_dir()?;
    let mut command = match probe {
        Probe::Tpm => {
            let mut c = Command::new(dir.join("tpmtool.exe"));
            c.arg("getdeviceinformation");
            c
        }
        Probe::DeviceGuard | Probe::DriverPolicy | Probe::Validation => {
            let mut c = Command::new(dir.join(r"WindowsPowerShell\v1.0\powershell.exe"));
            let script = if matches!(probe, Probe::Validation) {
                VALIDATION
            } else if matches!(probe, Probe::DriverPolicy) {
                DRIVER_POLICY
            } else {
                CIM
            };
            c.args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ]);
            c
        }
    };
    let mut child = command
        .current_dir(dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "HERRAMIENTA_INACCESIBLE")?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return Err("CONSULTA_FALLIDA"),
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(20)),
            other => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(if other.is_err() {
                    "ERROR_PROCESO"
                } else {
                    "TIEMPO_AGOTADO"
                });
            }
        }
    }
    let mut data = Vec::new();
    child
        .stdout
        .take()
        .ok_or("SIN_SALIDA")?
        .take(LIMIT + 1)
        .read_to_end(&mut data)
        .map_err(|_| "LECTURA")?;
    if data.len() as u64 > LIMIT {
        return Err("FORMATO");
    }
    Ok(data)
}
