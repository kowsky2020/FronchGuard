//! Candidate H9D: independent installed updater. One authorized signed
//! transition, fixed HTTPS origin; no arbitrary file/URL/command parameters.
//! No startup service, elevation of the player, forced reboot or process kills.
mod baseline;
mod acl_policy;
mod native;
mod acl_native;
mod stage;
mod transport;
mod msi_db;
mod cabinet;
mod processes;
mod transaction;
use std::process::ExitCode;
fn main()->ExitCode{
    let args=std::env::args().skip(1).collect::<Vec<_>>();
    if args.len()==1 && args[0]=="--audit"{
        return match transaction::audit(){Ok(())=>ExitCode::SUCCESS,Err(e)=>{eprintln!("{e}");ExitCode::FAILURE}}
    }
    if args.len()!=2||args[0]!="--install"{
        eprintln!("Uso: --audit o --install <SHA-256 del manifiesto oficial>");
        return ExitCode::FAILURE;
    }
    let r=transaction::install(&args[1]);
    match r{
        Ok(())=>{transaction::notice("Actualización verificada. Abrí FronchGuard desde tu acceso directo.");ExitCode::SUCCESS}
        Err(e)=>{eprintln!("H9D: {e}");transaction::notice(&format!("No se confirmó la actualización.\n{e}\nNo se reinició el equipo. Si el problema continúa, contactá con soporte."));ExitCode::FAILURE}
    }
}
