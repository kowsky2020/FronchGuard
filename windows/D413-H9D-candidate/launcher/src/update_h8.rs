//! H9D: notification, manual verified MSI export, and explicit handoff to
//! the separately registered updater. No direct installation in the launcher.
use eframe::egui;
use fronchguard_discovery_h8 as discovery;
use crate::update_export_h8::{self, Saved};
use std::{sync::mpsc, time::Duration};

const PORTAL: &str = "https://play.fronchguard.net.ar/#download";

#[derive(Default)]
pub(crate) enum State {
    #[default]
    Idle,
    Inactive,
    Checking(mpsc::Receiver<discovery::Result<discovery::Check>>),
    NoCompatible,
    Available(discovery::Candidate),
    InstallUnavailable(discovery::Candidate),
    Downloading(mpsc::Receiver<Result<Saved, ()>>),
    Saved(Saved),
    Failed,
    DownloadFailed,
}

impl State {
    pub(crate) fn start(&mut self) {
        if matches!(self, Self::Checking(_) | Self::Downloading(_)) { return; }
        if !discovery::enabled() {
            *self = Self::Inactive;
            return;
        }
        let (tx, rx) = mpsc::channel();
        *self = Self::Checking(rx);
        // Never delay sign-in, OTP, session refresh or gameplay on DNS/TLS.
        std::thread::spawn(move || {
            let _ = tx.send(discovery::check());
        });
    }
    fn result(value: discovery::Result<discovery::Check>) -> Self {
        match value {
            Ok(discovery::Check::Inactive) => Self::Inactive,
            Ok(discovery::Check::NoCompatible | discovery::Check::NotAnnounced) => Self::NoCompatible,
            Ok(discovery::Check::Available(candidate)) => Self::Available(candidate),
            Err(_) => Self::Failed,
        }
    }
    fn start_download(&mut self) {
        if !matches!(self, Self::Available(_) | Self::InstallUnavailable(_)) { return; }
        let candidate = match std::mem::take(self) {Self::Available(c)|Self::InstallUnavailable(c)=>c,_=>unreachable!()};
        let (tx, rx) = mpsc::channel();
        *self = Self::Downloading(rx);
        std::thread::spawn(move || {
            // Signature, applicability, validity and both artifact hashes
            // are checked again by the library before any file export.
            let saved = discovery::download(candidate).map_err(|_| ())
                .and_then(|d| update_export_h8::save(d).map_err(|_| ()));
            let _ = tx.send(saved);
        });
    }
    pub(crate) fn poll(&mut self, ctx: &egui::Context) {
        let next = match self {
            Self::Checking(rx) => match rx.try_recv() {
                Ok(value) => Some(Self::result(value)),
                Err(mpsc::TryRecvError::Empty) => { ctx.request_repaint_after(Duration::from_millis(250)); None }
                Err(mpsc::TryRecvError::Disconnected) => Some(Self::Failed),
            },
            Self::Downloading(rx) => match rx.try_recv() {
                Ok(Ok(saved)) => Some(Self::Saved(saved)),
                Ok(Err(())) | Err(mpsc::TryRecvError::Disconnected) => Some(Self::DownloadFailed),
                Err(mpsc::TryRecvError::Empty) => { ctx.request_repaint_after(Duration::from_millis(250)); None }
            },
            _ => None,
        };
        if let Some(next) = next { *self = next; }
    }
    pub(crate) fn view(&mut self, ui: &mut egui::Ui, can_install: bool) {
        let mut retry = false;
        let mut download = false;
        let mut install = false;
        let unavailable = matches!(self, Self::InstallUnavailable(_));
        match self {
            Self::Idle | Self::Inactive => {}
            Self::Checking(_) => { ui.small("Buscando actualizaciones…"); }
            Self::Available(candidate) | Self::InstallUnavailable(candidate) => {
                ui.separator();
                ui.strong("Actualización de FronchGuard disponible");
                let size = candidate.download_bytes();
                ui.small(format!("Publicación firmada compatible · {:.1} MiB de descarga", size as f64 / 1_048_576.));
                if unavailable {ui.small("No se pudo abrir el actualizador instalado o Windows no lo autorizó. Podés reintentar o descargar manualmente.");}
                install = ui.add_enabled(can_install, egui::Button::new("Actualizar ahora")).clicked();
                if !can_install {ui.small("Cerrá el juego y el selector, y esperá que finalice la conexión.");}
                ui.small("Windows solicitará autorización. El actualizador verificará nuevamente la publicación y cerrará FronchGuard para instalar.");
                download = ui.link("Descargar instalador manualmente").clicked();
                retry = ui.link("Comprobar nuevamente").clicked();
            }
            Self::Downloading(_) => {
                ui.spinner();
                ui.small("Descargando y verificando la actualización…");
            }
            Self::Saved(saved) => {
                ui.separator();
                ui.strong("Instalador descargado y verificado");
                ui.small("Se guardó en Descargas. Cerrá el juego y FronchGuard, y verificá el archivo antes de instalar. Windows solicitará los permisos que correspondan.");
                let path = saved.path.to_string_lossy();
                ui.small(path.to_string());
                if ui.link("Copiar ubicación").clicked() { ui.ctx().copy_text(path.into_owned()); }
                if ui.link("Copiar SHA-256 verificado").clicked() { ui.ctx().copy_text(saved.sha256.clone()); }
                ui.small("La instalación aún no se realizó.");
                retry = ui.link("Buscar otra vez").clicked();
            }
            Self::NoCompatible => {
                ui.small("No hay una actualización compatible anunciada.");
                retry = ui.link("Buscar actualizaciones").clicked();
            }
            Self::Failed => {
                ui.small("No pudimos comprobar las actualizaciones. Podés continuar con tu versión.");
                retry = ui.link("Reintentar búsqueda").clicked();
            }
            Self::DownloadFailed => {
                ui.small("No se pudo verificar o guardar la actualización. No se inició ninguna instalación.");
                retry = ui.link("Volver a comprobar").clicked();
                ui.hyperlink_to("Portal oficial", PORTAL);
            }
        }
        if install {
            let candidate=match std::mem::take(self) {Self::Available(c)|Self::InstallUnavailable(c)=>c,_=>unreachable!()};
            if crate::update_install_h9::start(candidate.manifest_sha256()).is_ok() {
                // Do not log out or clear the saved session. The independent
                // helper checks that the launcher/selector/game actually exited.
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                *self=Self::Inactive;
            } else { *self=Self::InstallUnavailable(candidate); }
        } else if download { self.start_download(); }
        else if retry { self.start(); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_download_without_signed_candidate() {
        let mut s = State::default();
        s.start_download();
        assert!(matches!(s, State::Idle));
        let mut s = State::NoCompatible;
        s.start_download();
        assert!(matches!(s, State::NoCompatible));
    }
    #[test]
    fn failure_is_advisory() {
        assert!(matches!(State::result(Err(discovery::Error::Transport)), State::Failed));
        assert!(matches!(State::result(Ok(discovery::Check::NoCompatible)), State::NoCompatible));
    }
}
