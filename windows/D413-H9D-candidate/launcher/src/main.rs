#![cfg_attr(all(not(test), not(feature = "rotate-lab")), windows_subsystem = "windows")]
#[cfg(feature = "d16-tpm")]
#[path = "../../client/src/d16_tpm.rs"]
mod d16_tpm;
#[cfg(feature = "network-d16")]
mod global;
mod identity;
#[cfg(all(feature = "d16-tpm", not(feature = "https-d17")))]
mod lab16;
mod network;
#[cfg(any(feature = "rotate-lab", feature = "auto-d17"))]
mod rotate;
#[cfg(feature = "central-d25")]
mod route25;
#[cfg(feature="central-d25")]
mod remember_h7;
#[cfg(feature="central-d25")]
mod update_h8;
#[cfg(feature="central-d25")]
mod update_install_h9;
#[cfg(feature="central-d25")]
mod baseline;
#[cfg(feature="central-d25")]
mod native;
#[cfg(feature="central-d25")]
mod acl_native;
#[cfg(feature="central-d25")]
mod acl_policy;
#[cfg(feature="central-d25")]
mod update_export_h8;
use anyhow::{Context, Result, ensure};
use eframe::egui;
use identity::hash;
use std::{
    fs,
    io::Write,
    os::windows::{fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc,
};
include!(concat!(env!("OUT_DIR"), "/payload.rs"));
const WORKER: &str = "FronchGuardLauncherWorker.exe";
const GUI: &str = "FronchGuardGuiRecoveryLab.exe";
const PUBLIC: bool = cfg!(feature = "public-d15");

fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::File::create_new(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn plain(p: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(p)?.file_attributes() & 0x400 == 0,
        "Enlace no permitido"
    );
    Ok(())
}
mod private;
use private::private_dir;
fn root() -> Result<PathBuf> {
    let p = PathBuf::from(std::env::var_os("LOCALAPPDATA").context("Falta perfil local")?)
        .join("FronchGuard");
    fs::create_dir_all(&p)?;
    plain(&p)?;
    let base = p.join(if cfg!(feature = "lab-d22") {
        "D22-LAN"
    } else if cfg!(feature = "lan-d19") {
        "D19-LAN"
    } else if cfg!(feature = "central-d25") {
        "Central-D413"
    } else if cfg!(feature = "open-d21") {
        "Central"
    } else if cfg!(feature = "d16-tpm") {
        "BetaD16TPM"
    } else if cfg!(feature = "network-d16") {
        "BetaD16"
    } else if PUBLIC {
        "BetaD15"
    } else {
        "BetaD9"
    });
    if !base.try_exists()? {
        private_dir(&base)?
    }
    plain(&base)?;
    Ok(base)
}
fn active(base: &Path) -> Result<PathBuf> {
    let s = fs::read_to_string(base.join("active")).context("Aún no hay certificado activo")?;
    ensure!(s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let p = base.join(s);
    plain(&p)?;
    Ok(p)
}
fn worker(p: &Path, flag: &str) -> Result<()> {
    let out = Command::new(p.join(WORKER))
        .current_dir(p)
        .creation_flags(0x08000000)
        .arg(flag)
        .output()?;
    if !out.status.success() {
        let lines = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.starts_with("FG D3") || l.starts_with("FG-K17/1"))
            .collect::<Vec<_>>()
            .join("\n");
        anyhow::bail!("El Worker rechazó la comprobación.\n{lines}");
    }
    Ok(())
}
fn check(p: &Path) -> Result<()> {
    for d in [
        "",
        "pki",
        "pki/client",
        "integrity",
        "resources",
        "rti02-reference",
    ] {
        plain(&p.join(d))?
    }
    for &(name, pin, _) in FILES {
        let file = p.join(name);
        plain(&file)?;
        #[cfg(feature = "central-d25")]
        if name == "pki/client/delivery.addr" {
            route25::stored(p)?;
            continue;
        }
        if name != "pki/client/accepted-server.bundle" {
            ensure!(hash(&fs::read(file)?) == pin, "Archivo modificado: {name}")
        }
    }
    worker(p, "--fg-verify-package")
}
fn install(p: &Path) -> Result<()> {
    private_dir(p)?;
    for &(name, pin, data) in FILES {
        ensure!(hash(data) == pin, "Contenido inválido: {name}");
        let path = p.join(name);
        fs::create_dir_all(path.parent().unwrap())?;
        save(&path, data)?;
    }
    check(p)
}
#[cfg(not(feature = "network-d16"))]
fn enroll(base: &Path, code: &str) -> Result<String> {
    let (_, token) = network::invite(code)?;
    if PUBLIC {
        network::route()?;
    }
    let label = hash(token.as_bytes());
    let p = base.join(&label);
    if !p.try_exists()? {
        install(&p)?
    }
    check(&p)?;
    if (PUBLIC || token.starts_with("d11-")) && !p.join("central-v1").try_exists()? {
        save(&p.join("central-v1"), b"D11")?;
    }
    worker(&p, "--fg-d3-check")?;
    let csr = p.join("client.csr");
    let crt = p.join("pki/client/client.crt");
    if !csr.try_exists()? {
        ensure!(
            !p.join("pki/client/client.key").try_exists()? && !crt.try_exists()?,
            "Alta incompleta. Pedí una invitación nueva."
        );
        identity::request(&p)?;
    }
    plain(&csr)?;
    let body = fs::read(csr)?;
    let (id, proof, _) = identity::review(&body)?;
    if !crt.try_exists()? {
        match network::enroll(code, &body)? {
            None => {
                return Ok(format!(
                    "Pendiente de aprobación. Confirmá estos datos con el operador y volvé a consultar.\n{id}\n{proof}"
                ));
            }
            Some(bytes) => {
                identity::verify(&body, &fs::read(p.join("client-ca.crt"))?, &bytes)?;
                save(&crt, &bytes)?;
            }
        }
    }
    plain(&crt)?;
    let until = identity::installed(&p)?;
    let pointer = base.join("active");
    if pointer.try_exists()?
        && active(base)? != p
        && fs::metadata(&crt)?.created()? < fs::metadata(&pointer)?.created()?
    {
        anyhow::bail!("Esta invitación corresponde a una instalación anterior.")
    }
    let temp = base.join(format!("active-{}.tmp", std::process::id()));
    save(&temp, label.as_bytes())?;
    fs::rename(temp, pointer)?;
    if PUBLIC {
        return Ok(format!(
            "Identidad activada hasta {until}. Elegí Preparar RC4 para verificar el cliente firmado."
        ));
    }
    Ok(format!(
        "Identidad activada hasta {until}. Ya podés abrir FronchGuard."
    ))
}
#[cfg(not(feature = "d16-tpm"))]
const RELEASE: &str = "584356c2806fa42e846617f0bbcdd8408802f8affb405cc40ed4becb88666f40";
#[cfg(feature = "d16-tpm")]
const RELEASE: &str = env!("FG24_RELEASE");
fn stage(p: &Path, fetch: impl Fn(&str) -> Result<Vec<u8>>) -> Result<PathBuf> {
    let root = p.canonicalize().context("Ruta de instalación")?;
    let p = root.as_path();
    let id = String::from_utf8(fetch("version")?)?;
    let names = ["fg-release.tsv", "fg-release.sig", GUI, WORKER];
    let pin = |name: &str| match (id.as_str(), name) {
        (RELEASE, "fg-release.tsv") => RELEASE,
        #[cfg(feature = "d16-tpm")]
        (RELEASE, WORKER) => env!("FG24_WORKER"),
        #[cfg(feature = "d16-tpm")]
        (RELEASE, "fg-release.sig") => {
            env!("FG24_SIG")
        }
        #[cfg(not(feature = "d16-tpm"))]
        (RELEASE, "fg-release.sig") => {
            "84ed9a6bd2702811d0c41f6f5271ae4727c1fd01a07f7d2319714c9bfbf39a47"
        }
        #[cfg(feature = "d16-tpm")]
        (RELEASE, GUI) => env!("FG24_GUI"),
        #[cfg(not(feature = "d16-tpm"))]
        (RELEASE, GUI) => "0f8db06b56463aeeadbf4324de0b25a8775107807ee2a985cc5491a3e5b7f064",
        _ => FILES.iter().find(|f| f.0 == name).unwrap().1,
    };
    ensure!(
        id == pin(names[0]),
        "Versión no autorizada por este instalador."
    );
    let dest = p.join(format!("release-{id}"));
    if !dest.try_exists()? {
        let tmp = p.join(format!(
            ".download-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        private_dir(&tmp)?;
        let result = (|| -> Result<()> {
            for name in names {
                let bytes = fetch(name)?;
                ensure!(hash(&bytes) == pin(name), "Descarga inválida");
                save(&tmp.join(name), &bytes)?;
            }
            ensure!(
                Command::new(p.join(WORKER))
                    .current_dir(p)
                    .creation_flags(0x08000000)
                    .arg("--fg-stage-verified")
                    .arg(&tmp)
                    .arg(p)
                    .arg(&id)
                    .output()?
                    .status
                    .success(),
                "El Worker rechazó la publicación."
            );
            Ok(())
        })();
        for name in names {
            let _ = fs::remove_file(tmp.join(name));
        }
        let _ = fs::remove_dir(tmp);
        result?;
    }
    plain(&dest).context("Directorio verificado")?;
    for name in names {
        let path = dest.join(name);
        plain(&path)?;
        ensure!(
            hash(&fs::read(path)?) == pin(name),
            "Copia de inicio alterada"
        );
    }
    worker(&dest, "--fg-verify-package").context("Verificación de la copia de inicio")?;
    Ok(dest)
}
// Recovery is allowed only for exactly the manifest selected by Central.
// A missing or unsupported policy never selects a local fallback.
fn select_release(p: &Path, fetch: impl Fn(&str) -> Result<Vec<u8>>) -> Result<(PathBuf, bool)> {
    let policy = fetch("version")?;
    ensure!(
        policy == RELEASE.as_bytes(),
        "Central exige una versión diferente."
    );
    check(p)?;
    match stage(p, |name| {
        if name == "version" {
            Ok(policy.clone())
        } else {
            fetch(name)
        }
    }) {
        Ok(dir) => Ok((dir, false)),
        Err(original) => {
            // Retry with exactly the same approved pair.
            let path = stage(p, |name| match name {
                "version" => Ok(policy.clone()),
                #[cfg(feature = "d16-tpm")]
                WORKER => network::get(WORKER),
                #[cfg(not(feature = "d16-tpm"))]
                WORKER => Ok(fs::read(p.join(WORKER))?),
                _ => fetch(name),
            })
            .map_err(|_| original)?;
            Ok((path, true))
        }
    }
}
#[cfg(not(feature = "network-d16"))]
fn run(action: u8, code: &str) -> Result<String> {
    let base = root()?;
    match action {
        0 => {
            network::route()?;
            if PUBLIC {
                return Ok("Central HTTPS y política RC4 disponibles. La prueba de juego y mTLS requiere el servidor externo.".into());
            }
            Ok(
                "Auth y renovación accesibles por TCP. El juego y mTLS se validan al entrar."
                    .into(),
            )
        }
        1 => enroll(&base, code),
        2 => {
            let p = active(&base)?;
            check(&p)?;
            let until = identity::installed(&p)?;
            let (launch, recovered) = if PUBLIC || p.join("central-v1").try_exists()? {
                select_release(&p, network::get)?
            } else {
                (p.clone(), false)
            };
            if PUBLIC {
                return Ok(format!(
                    "Cliente RC4 verificado. Certificado vigente hasta {until}. El servidor de juego público aún no está habilitado."
                ));
            }
            Command::new(launch.join(GUI))
                .current_dir(&launch)
                .spawn()?;
            let status = if recovered {
                "Se recuperó la versión firmada en el segundo intento."
            } else {
                "Launcher abierto."
            };
            Ok(format!("{status} Certificado vigente hasta {until}."))
        }
        _ => {
            let p = active(&base)?;
            let until = identity::installed(&p)?;
            Ok(format!(
                "Certificado vigente hasta {until}. En Central, elegí Identidades y Renovar antes del vencimiento. En D9, solicitá otra invitación."
            ))
        }
    }
}
#[cfg(not(feature = "network-d16"))]
#[derive(Default)]
struct App {
    code: String,
    message: String,
    pending: Option<mpsc::Receiver<String>>,
}
#[cfg(not(feature = "network-d16"))]
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if let Some(rx) = &self.pending {
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
            match rx.try_recv() {
                Ok(msg) => {
                    self.message = msg;
                    self.pending = None
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.message = "Operación interrumpida".into();
                    self.pending = None
                }
                _ => {}
            }
        }
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(12.);
            ui.horizontal(|ui| {
                ui.heading("FronchGuard");
                ui.colored_label(
                    egui::Color32::from_rgb(90, 210, 190),
                    if PUBLIC {
                        "BETA POR INVITACIÓN   /   D15"
                    } else {
                        "BETA PRIVADA   /   D12"
                    },
                );
            });
            ui.add_space(12.);
            ui.hyperlink_to(
                "Mi panel de Central",
                if PUBLIC {
                    "https://fg-beta.example.invalid:8443/central/"
                } else {
                    "https://fg-beta.example.invalid/central/"
                },
            );
            ui.label(if PUBLIC {
                "Cerrá el juego. En Central elegí Identidades y Vincular equipo."
            } else {
                "Conectate a Tailscale y cerrá el juego antes de instalar o renovar."
            });
            ui.label("La clave se genera en este perfil. Compartí solo la huella de aprobación.");
            ui.add_space(10.);
            ui.add(
                egui::TextEdit::singleline(&mut self.code)
                    .password(true)
                    .hint_text("Pegá la invitación privada")
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(10.);
            ui.add_enabled_ui(self.pending.is_none(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    for (i, label) in [
                        "Probar red",
                        "Instalar / consultar alta",
                        if PUBLIC {
                            "Preparar RC4"
                        } else {
                            "Abrir Launcher"
                        },
                        "Vigencia",
                    ]
                    .iter()
                    .enumerate()
                    {
                        if ui.button(*label).clicked() {
                            let (tx, rx) = mpsc::channel();
                            self.pending = Some(rx);
                            let code = zeroize::Zeroizing::new(if i == 1 {
                                self.code.clone()
                            } else {
                                String::new()
                            });
                            self.message = "Comprobando…".into();
                            std::thread::spawn(move || {
                                let _ = tx
                                    .send(run(i as u8, &code).unwrap_or_else(|e| format!("{e:#}")));
                            });
                        }
                    }
                });
            });
            ui.separator();
            if PUBLIC {
                ui.label("Alta pública disponible. El juego externo espera la activación del VPS.");
            } else {
                ui.label("En la consola del juego");
                ui.monospace("connect 192.0.2.10:27018");
            }
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add(
                    egui::Label::new(egui::RichText::new(&self.message).monospace())
                        .selectable(true)
                        .wrap(),
                );
                if self.message.starts_with("Pendiente")
                    && ui.button("Copiar ID y huella").clicked()
                {
                    ctx.copy_text(self.message.lines().skip(1).collect::<Vec<_>>().join("\n"));
                }
            });
        });
    }
}
fn main() -> eframe::Result {
    #[cfg(feature = "central-d25")]
    if std::env::args().nth(1).as_deref() == Some("--check-install") {
        std::process::exit(if route25::setup().is_ok() { 0 } else { 2 });
    }
    std::hint::black_box(env!("FG_PROFILE22"));
    #[cfg(feature = "lan-d19")]
    if std::env::args().nth(1).as_deref() == Some("--check-https") {
        std::process::exit(if network::route().is_ok() { 0 } else { 2 });
    }
    #[cfg(feature = "rotate-lab")]
    {
        if std::env::args().nth(1).as_deref() == Some("--rotate") {
            if let Err(e) = rotate::run() {
                eprintln!("D16 detenido en {}", e);
                std::process::exit(1);
            }
            return Ok(());
        }
    }
    let mut options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([
                if cfg!(feature="central-d25") { 1000. } else { 630. },
                if cfg!(feature = "central-d25") {
                    632.
                } else {
                    435.
                },
            ])
            .with_min_inner_size(if cfg!(feature="central-d25") {[390., 460.]} else {[500., 390.]}),
        ..Default::default()
    };
    #[cfg(feature="central-d25")]
    {
        let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/fg1-blue.png"))
            .expect("Vector 01");
        options.viewport = options.viewport.with_icon(icon);
    }
    eframe::run_native(
        if cfg!(feature="central-d25") { "FronchGuard" } else { "FronchGuard · Beta" },
        options,
        #[cfg(feature = "network-d16")]
        Box::new(|cc| {
            #[cfg(feature="central-d25")]
            global::login::theme(&cc.egui_ctx);
            #[cfg(feature="central-d25")]
            return Ok(Box::new(global::Launcher::with_saved_account()));
            #[cfg(not(feature="central-d25"))]
            Ok(Box::new(global::Launcher::default()))
        }),
        #[cfg(not(feature = "network-d16"))]
        Box::new(|_| Ok(Box::new(App::default()))),
    )
}

#[cfg(test)]
mod tests;
