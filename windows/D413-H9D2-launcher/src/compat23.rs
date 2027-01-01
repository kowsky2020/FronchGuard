#![windows_subsystem = "windows"]
mod private;
use anyhow::{Context, Result, ensure};
use eframe::egui::{self, Color32, RichText};
use ring::{digest, signature};
use std::{
    fs,
    io::{Read, Write},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    process::Command,
    sync::mpsc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
const WORKER: &[u8] = include_bytes!("../../D16-RC5/FronchGuardLauncherWorker.exe");
const MANIFEST: &[u8] = include_bytes!("../../D16-RC5/fg-release.tsv");
const SIG: &[u8] = include_bytes!("../../D16-RC5/fg-release.sig");
const IDS: [&str; 8] = [
    "UEFI", "BOOT", "TPM", "VBS", "HVCI", "KMCI", "DRIVERS", "UPDATES",
];
const LABELS: [&str; 8] = [
    "Firmware UEFI",
    "Arranque seguro",
    "TPM 2.0 listo",
    "VBS en ejecución",
    "Integridad de memoria (HVCI)",
    "Integridad del kernel",
    "Bloqueo de controladores vulnerables",
    "Actualizaciones de seguridad",
];
const GREEN: Color32 = Color32::from_rgb(88, 225, 192);

fn verify(bytes: &[u8]) -> Result<()> {
    let hex = "74e391af77ab1561cff355539d237383ed2c1ee6d290296aef55595142e9068c";
    let key = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()?;
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(MANIFEST, SIG)
        .map_err(|_| anyhow::anyhow!("Firma inválida"))?;
    let sha = digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect::<String>();
    ensure!(sha == "98eab95e5a615c1fe42b221ea6773dee6b08bdb5fc2a203c35447cd5bd15ad85");
    ensure!(
        std::str::from_utf8(MANIFEST)?.lines().last()
            == Some(format!("FronchGuardLauncherWorker.exe\t{}\t{sha}", bytes.len()).as_str())
    );
    Ok(())
}
struct Report {
    ready: bool,
    rows: [&'static str; 8],
}
fn parse(output: &str, exit: Option<i32>) -> Result<Report> {
    let mut rows = ["Sin confirmar"; 8];
    let mut lines = output.lines().filter_map(|l| l.strip_prefix("FG-K17/1 "));
    ensure!(lines.next() == Some("BEGIN 8"));
    for (i, id) in IDS.iter().enumerate() {
        let (name, value) = lines
            .next()
            .and_then(|l| l.split_once(' '))
            .context("Incompleto")?;
        ensure!(*id == name);
        rows[i] = match (name, value) {
            ("UEFI" | "BOOT" | "VBS" | "HVCI" | "KMCI", "ON")
            | ("BOOT", "MEASURED_ON")
            | ("TPM", "STORAGE")
            | ("KMCI", "NATIVE_CI")
            | ("DRIVERS", "HVCI_BLOCKLIST" | "FILE_ACTIVE")
            | ("UPDATES", "SECURITY" | "MONTHLY") => "Cumple",
            (
                _,
                "OFF" | "STOPPED" | "MEASURED_OFF" | "NOT_READY" | "INCOMPATIBLE" | "BELOW"
                | "UNSUPPORTED",
            ) => "No cumple",
            (_, "EXPIRED") => "Referencia vencida",
            _ => "Sin confirmar",
        };
    }
    ensure!(lines.next() == Some("END 8") && lines.next().is_none());
    let mut result = output.lines().filter(|l| l.starts_with("FG D3 "));
    let status = result.next().context("Sin resultado")?;
    ensure!(result.next().is_none());
    let ready =
        exit == Some(0) && status == "FG D3 WINDOWS READY" && rows.iter().all(|x| *x == "Cumple");
    if !ready {
        ensure!(exit == Some(3));
        let missing = status
            .strip_prefix("FG D3 DENIED Windows ")
            .context("Sin evidencia")?;
        for (i, id) in IDS.iter().enumerate() {
            if rows[i] == "Cumple"
                && (missing == "EVIDENCE" || missing.split(',').any(|s| s == *id))
            {
                rows[i] = "Sin confirmar";
            }
        }
    }
    Ok(Report { ready, rows })
}
fn scan() -> Result<Report> {
    ensure!(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() < 1799712000);
    verify(WORKER)?;
    let dir = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").context("Perfil")?)
        .join("FronchGuard-Compat23");
    if !dir.try_exists()? {
        private::private_dir(&dir)?;
    }
    ensure!(fs::symlink_metadata(&dir)?.file_attributes() & 0x400 == 0);
    let exe = dir.join("FronchGuardLauncherWorker.exe");
    if !exe.try_exists()? {
        let mut file = fs::File::create_new(&exe)?;
        file.write_all(WORKER)?;
        file.sync_all()?;
    }
    ensure!(fs::symlink_metadata(&exe)?.file_attributes() & 0x400 == 0);
    let mut lock = fs::OpenOptions::new().read(true).share_mode(1).open(&exe)?;
    ensure!(lock.metadata()?.len() == WORKER.len() as u64);
    let mut buf = Vec::new();
    lock.read_to_end(&mut buf)?;
    verify(&buf)?;
    let out = Command::new(&exe)
        .current_dir(&dir)
        .arg("--fg-d3-check")
        .creation_flags(0x08000000)
        .output()?;
    parse(&String::from_utf8_lossy(&out.stdout), out.status.code())
}
#[derive(Default)]
struct App {
    rx: Option<mpsc::Receiver<Result<Report>>>,
    report: Option<Result<Report>>,
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if let Some(rx) = &self.rx {
            match rx.try_recv() {
                Ok(r) => {
                    self.report = Some(r);
                    self.rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(125))
                }
                Err(_) => {
                    self.report = Some(Err(anyhow::anyhow!("Interrumpido")));
                    self.rx = None;
                }
            }
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(Color32::from_rgb(11,22,33)).inner_margin(24)).show(ctx,|ui|{
        egui::ScrollArea::vertical().show(ui,|ui|{
            ui.label(RichText::new("FRONCHGUARD    /    BETA PARA WINDOWS").color(GREEN).strong());
            ui.add_space(10.);
            ui.heading("Compatibilidad de tu PC");
            ui.label("Prueba local para Steam y GoldClient. El alta y el acceso al juego por Internet siguen pendientes.");
            ui.add_space(15.);
            ui.label("La prueba guarda un registro local. No envía resultados ni cambia la configuración de Windows.");
            ui.add_space(15.);
            let expired=SystemTime::now().duration_since(UNIX_EPOCH).map_or(true,|v|v.as_secs()>=1799712000);
            if expired {ui.label("Esta versión venció. Buscá la actualización en FronchGuard Central.");return;}
            if self.rx.is_some(){ui.spinner();ui.label("Comprobando Windows…");return;}
            if ui.add(egui::Button::new(RichText::new("Comprobar Windows").color(Color32::BLACK).strong()).fill(GREEN).min_size(egui::vec2(190.,38.))).clicked(){
                let (tx,rx)=mpsc::channel();self.rx=Some(rx);self.report=None;
                std::thread::spawn(move||{let _=tx.send(scan());});
                ctx.request_repaint();return;
            }
            ui.add_space(12.);
            egui::Grid::new("windows").spacing([28.,9.]).striped(true).show(ui,|ui|{
                for (i,name) in LABELS.iter().enumerate(){
                    ui.label(*name);
                    let value=self.report.as_ref().and_then(|r|r.as_ref().ok()).map_or("Pendiente",|r|r.rows[i]);
                    ui.colored_label(match value{"Cumple"=>GREEN,"Pendiente"=>Color32::GRAY,_=>Color32::GOLD},value);ui.end_row();
                }
            });
            ui.add_space(15.);
            match &self.report{
                Some(Ok(r)) if r.ready=>{ui.colored_label(GREEN,"Los ocho requisitos de Windows se comprobaron correctamente.");}
                Some(Ok(_))=>{ui.label("Hay requisitos pendientes de confirmar. Esto no genera sanciones.");}
                Some(Err(_))=>{ui.label("No se pudo verificar la prueba. Revisá que el archivo sea el original y que tu perfil permita ejecutar el Worker.");}
                None=>{ui.label("Vigente hasta el 12 de enero de 2027 a las 00:00 UTC.");}
            }
        });
    });
    }
}
fn main() -> eframe::Result {
    std::hint::black_box("FG-COMPAT-23|RC5|1799712000|END");
    if std::env::args_os().nth(1).is_some_and(|s| s == "--verify") {
        std::process::exit(if verify(WORKER).is_ok() { 0 } else { 1 })
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([550., 520.])
            .with_min_inner_size([430., 360.]),
        ..Default::default()
    };
    eframe::run_native(
        "FronchGuard · Compatibilidad",
        options,
        Box::new(|_| Ok(Box::new(App::default()))),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authentic() {
        verify(WORKER).unwrap();
        assert!(verify(b"changed").is_err());
    }
    #[test]
    fn strict() {
        let mut s = "FG-K17/1 BEGIN 8\n".to_owned();
        for (id, code) in IDS.iter().zip([
            "ON",
            "MEASURED_ON",
            "STORAGE",
            "ON",
            "ON",
            "NATIVE_CI",
            "HVCI_BLOCKLIST",
            "SECURITY",
        ]) {
            s += &format!("FG-K17/1 {id} {code}\n");
        }
        s += "FG-K17/1 END 8\nFG D3 WINDOWS READY";
        assert!(parse(&s, Some(0)).unwrap().ready);
        assert!(parse(&s.replace("UEFI", "BOOT"), Some(0)).is_err());
        assert!(parse(&s.replace("ON", "UNKNOWN"), Some(0)).is_err());
        assert!(parse(&s, Some(3)).is_err());
        let denied = s.replace("WINDOWS READY", "DENIED Windows BOOT,KMCI");
        assert_eq!(parse(&denied, Some(3)).unwrap().rows[5], "Sin confirmar");
    }
    #[test]
    #[ignore = "controlled real Windows diagnostic"]
    fn local() {
        assert!(scan().unwrap().ready);
    }
}
