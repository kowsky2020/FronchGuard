use super::*;
use zeroize::{Zeroize, Zeroizing};
type Secret = Zeroizing<String>;
type Reply = Result<Step>;
const NONE: &str = "0000000000000000000000000000000000000000000000000000000000000000";

enum Step {
    #[cfg(feature="central-d25")]
    Game(std::process::Child),
    #[cfg(feature="central-d25")]
    Remembered(std::process::Child, Option<Secret>),
    #[cfg(feature="central-d25")]
    Resumed(Secret, String, Secret, bool),
    Ticket(Secret),
    Account(Secret, String, Secret),
    Message(String),
}

fn request(op: &str, session: &str, body: &str) -> Result<Secret> {
    let bytes = network::native(op, session, body.as_bytes())?.context("Operación pendiente")?;
    Ok(Zeroizing::new(
        String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("Respuesta inválida"))?,
    ))
}
fn valid(value: &str, n: usize) -> bool {
    value.len() == n
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn account(raw: &str) -> Reply {
    let fields: Vec<_> = raw.split('\n').collect();
    ensure!(
        fields.len() == 3
            && valid(fields[0], 64)
            && fields[1]
                .strip_prefix("FG-")
                .is_some_and(|id| valid(id, 32))
            && (fields[2].is_empty() || valid(fields[2], 64)),
        "Respuesta inválida"
    );
    Ok(Step::Account(
        Zeroizing::new(fields[0].into()),
        fields[1].into(),
        Zeroizing::new(fields[2].into()),
    ))
}
fn prepare(session: &str, gid: &str) -> Reply {
    #[cfg(feature="central-d25")]
    ensure!(valid(session,64) && gid.strip_prefix("FG-").is_some_and(|id|valid(id,32)),
        "Iniciá sesión para preparar el equipo.");
    #[cfg(feature = "central-d25")]
    let route = crate::route25::fetch()?;
    network::route()?;
    let base = root()?;
    let label = if session.is_empty() {
        String::new()
    } else {
        hash(gid.as_bytes())
    };
    let p = if session.is_empty() {
        active(&base)?
    } else {
        base.join(&label)
    };
    if !p.try_exists()? {
        #[cfg(feature = "central-d25")]
        {
            // A matching RC8 identity must migrate successfully or fail closed.
            // Only absence of that profile allows the older Central path.
            let parent = base.parent().context("Perfil")?;
            crate::route25::import_previous(
                &parent.join("Central-RC8"), &p, &route, crate::route25::Prior::Rc8,
            )?;
            if !p.try_exists()? {
                crate::route25::import_previous(
                    &parent.join("Central"), &p, &route, crate::route25::Prior::Legacy,
                )?;
            }
        }
    }
    if !p.try_exists()? {
        install(&p)?;
    }
    check(&p)?;
    #[cfg(feature = "auto-d17")]
    let _profile_lock = {
        use std::os::windows::fs::OpenOptionsExt;
        let path = p.join("prepare.lock");
        if path.try_exists()? {
            plain(&path)?;
        }
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(path)
            .context("Otra ventana está preparando este equipo")?
    };
    #[cfg(feature = "central-d25")]
    crate::route25::activate(&p, &route)?;
    worker(&p, "--fg-d3-check")?;
    let csr = p.join("client.csr");
    let crt = p.join("pki/client/client.crt");
    #[cfg(feature = "auto-d17")]
    if p.join("renew.pending").try_exists()? {
        crate::rotate::resume(&p)?;
    }
    if !csr.try_exists()? {
        ensure!(
            !session.is_empty()
                && !crt.try_exists()?
                && !p.join("pki/client/client.key").try_exists()?,
            "Alta incompleta"
        );
        let name = request("assign", session, "-")?;
        identity::request_named(&p, &name)?;
    }
    plain(&csr)?;
    let body = fs::read(&csr)?;
    identity::review(&body)?;
    #[cfg(feature = "d16-tpm")]
    {
        let (_, _, spki) = identity::review(&body)?;
        let marker = p.join("pki/client/client.tpm");
        plain(&marker)?;
        ensure!(!p.join("pki/client/client.key").try_exists()?);
        ensure!(
            crate::d16_tpm::Device::open(&fs::read_to_string(marker)?, false)?.spki() == spki,
            "El TPM no coincide con esta instalación"
        );
    }
    let receipt_path = p.join("receipt16");
    if !session.is_empty() {
        let dev =
            Zeroizing::new(network::native("device", session, &body)?.context("Equipo pendiente")?);
        ensure!(valid(std::str::from_utf8(&dev)?, 64));
        let tmp = p.join(format!("receipt-{}.tmp", std::process::id()));
        save(&tmp, &dev)?;
        fs::rename(&tmp, &receipt_path)?;
    }
    plain(&receipt_path)?;
    let receipt = Zeroizing::new(fs::read_to_string(&receipt_path)?);
    ensure!(valid(&receipt, 64));
    for i in 0..7 {
        if let Some(cert) = network::native("certificate", &receipt, &body)? {
            identity::verify(&body, &fs::read(p.join("client-ca.crt"))?, &cert)?;
            if crt.try_exists()? {
                plain(&crt)?;
            }
            if fs::read(&crt).ok().as_ref() != Some(&cert) {
                let tmp = crt.with_extension(format!("{}.tmp", std::process::id()));
                save(&tmp, &cert)?;
                fs::rename(tmp, &crt)?;
            }
            #[cfg(feature = "auto-d17")]
            crate::rotate::automatic(&p, &receipt, &body)?;
            let until = identity::installed(&p)?;
            let (_dest, _) = select_release(&p, network::get)?;
            #[cfg(feature = "central-d25")]
            crate::route25::activate(&p, &route)?;
            if !session.is_empty() {
                let tmp = base.join(format!("active-{}.tmp", std::process::id()));
                save(&tmp, label.as_bytes())?;
                fs::rename(tmp, base.join("active"))?;
            }
            #[cfg(feature = "lan-d19")]
            return Ok(Step::Message(format!(
                "{} verificado por HTTPS. TPM vigente hasta {until}. RC5 verificado. Esta identidad de ensayo no permite entrar al servidor de juego.",
                if cfg!(feature = "lab-d22") {
                    "D22"
                } else {
                    "D19"
                }
            )));
            #[cfg(all(feature = "d16-tpm", not(feature = "lan-d19")))]
            {
                #[cfg(feature="central-d25")]
                let selector=Command::new(_dest.join(GUI)).current_dir(&_dest).spawn()?;
                #[cfg(not(feature="central-d25"))]
                Command::new(_dest.join(GUI)).current_dir(&_dest).spawn()?;
                #[cfg(feature="central-d25")]
                let _ = until;
                #[cfg(not(feature="central-d25"))]
                let msg=format!("Paquete verificado. Identidad TPM vigente hasta {until}. Launcher abierto.");
                #[cfg(feature="central-d25")]
                return Ok(Step::Game(selector));
                #[cfg(not(feature="central-d25"))]
                return Ok(Step::Message(msg));
            }
            #[cfg(not(feature = "d16-tpm"))]
            return Ok(Step::Message(format!(
                "Equipo verificado hasta {until}. RC4 preparado. El juego externo espera al VPS."
            )));
        }
        if i < 6 {
            std::thread::sleep(std::time::Duration::from_secs(6));
        }
    }
    Ok(Step::Message(
        "Emisión pendiente. Reintentá la preparación en unos minutos.".into(),
    ))
}

#[derive(Default)]
pub struct Launcher {
    #[cfg(feature="central-d25")]
    scene: Option<egui::TextureHandle>,
    #[cfg(feature="central-d25")]
    update_h8: crate::update_h8::State,
    #[cfg(feature="central-d25")]
    game_ready: bool,
    #[cfg(feature="central-d25")]
    selector: Option<std::process::Child>,
    mode: usize,
    email: String,
    password: Secret,
    code: Secret,
    recovery: Secret,
    ticket: Secret,
    session: Secret,
    gid: String,
    reference: String,
    appeal: String,
    message: String,
    #[cfg(feature="central-d25")]
    message_error: bool,
    pending: Option<mpsc::Receiver<Reply>>,
    #[cfg(feature="central-d25")]
    store: Option<crate::remember_h7::Store>,
    #[cfg(feature="central-d25")]
    remember_account: bool,
    #[cfg(feature="central-d25")]
    keep_session: bool,
    #[cfg(feature="central-d25")]
    fresh_h7: bool,
    #[cfg(feature="central-d25")]
    saved_gid: String,
    #[cfg(feature="central-d25")]
    saved_refresh: Secret,
    #[cfg(feature="central-d25")]
    refresh_at: Option<std::time::Instant>,
    #[cfg(feature="central-d25")]
    remember_notice: String,
}
impl Launcher {
    fn start(&mut self, f: impl FnOnce() -> Reply + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        self.message.clear();
        #[cfg(feature="central-d25")]
        { self.message_error = false; }
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
    }
    fn login(&mut self) {
        #[cfg(feature="central-d25")]
        if self.pending.is_some() || !matches!(self.mode,0|2) || !self.ticket.is_empty() || !self.session.is_empty() {
            return;
        }
        let mode = ["login", "new", "recover", "web"][self.mode];
        let email = self.email.trim().to_ascii_lowercase();
        let password = std::mem::take(&mut self.password);
        let backup = std::mem::take(&mut self.recovery);
        self.start(move || {
            ensure!(
                (15..=128).contains(&password.chars().count()),
                "Usá entre 15 y 128 caracteres."
            );
            ensure!(
                !email.contains(['\r', '\n'])
                    && !password.contains(['\r', '\n'])
                    && !backup.contains(['\r', '\n'])
            );
            if mode == "web" {
                ensure!(
                    valid(&backup, 64),
                    "Pegá el código temporal de tu cuenta web."
                );
            }
            let body = Zeroizing::new(format!(
                "{email}\n{mode}\n{}\n{}",
                password.as_str(),
                backup.as_str()
            ));
            #[cfg(feature = "central-d25")]
            crate::route25::fetch()?;
            let ticket = request("begin", NONE, &body)?;
            ensure!(valid(&ticket, 64));
            Ok(Step::Ticket(ticket))
        });
    }
    fn poll(&mut self) {
        let Some(rx) = &self.pending else { return };
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(_) => Err(anyhow::anyhow!("Operación interrumpida")),
        };
        self.pending = None;
        match result {
            Err(e) => {
                self.message = e.to_string();
                #[cfg(feature="central-d25")]
                { self.message_error = true; }
            },
            Ok(Step::Ticket(t)) => {
                self.ticket = t;
                #[cfg(feature="central-d25")]
                self.message.clear();
                #[cfg(not(feature="central-d25"))]
                { self.message =
                    "Si los datos son válidos recibirás un código. Vence en 5 minutos.".into(); }
            }
            #[cfg(feature="central-d25")]
            Ok(Step::Resumed(session,gid,refresh,prepare_next)) => {
                self.session=session;
                self.gid=gid;
                self.saved_gid=self.gid.clone();
                self.saved_refresh=refresh;
                self.fresh_h7=false;
                self.refresh_at=Some(std::time::Instant::now()+std::time::Duration::from_secs(720));
                self.save_preferences();
                if prepare_next { self.prepare_account(); }
            }
            #[cfg(feature="central-d25")]
            Ok(Step::Remembered(selector,refresh)) => {
                self.selector=Some(selector);
                self.game_ready=true;
                self.message.clear();
                self.fresh_h7=false;
                if let Some(refresh)=refresh {
                    self.saved_gid=self.gid.clone();
                    self.saved_refresh=refresh;
                    self.refresh_at=Some(std::time::Instant::now()+std::time::Duration::from_secs(720));
                    self.save_preferences();
                } else {
                    self.remember_notice="Se inició sesión, pero no pudimos guardar el acceso automático. La próxima vez ingresá con tu contraseña y código.".into();
                }
            }
            Ok(Step::Account(session, gid, backup)) => {
                self.ticket.zeroize();
                self.session = session.clone();
                self.gid = gid.clone();
                self.recovery = backup;
                #[cfg(feature="central-d25")]
                {
                    self.save_preferences();
                    if self.recovery.is_empty() { self.prepare_account(); }
                }
                #[cfg(not(feature="central-d25"))]
                if !cfg!(feature = "auto-d17") || self.recovery.is_empty() {
                    self.start(move || prepare(&session, &gid));
                }
            }
            Ok(Step::Message(s)) => {
                self.message = s;
                #[cfg(feature="central-d25")]
                { self.message_error = false; }
            },
            #[cfg(feature="central-d25")]
            Ok(Step::Game(selector)) => {
                self.selector=Some(selector);
                self.message.clear();
                self.game_ready = true;
            }
        }
    }
}
#[cfg(feature="central-d25")]
impl Launcher {
    pub(crate) fn with_saved_account() -> Self {
        use crate::remember_h7::Store;
        let mut app=Self::default();
        match Store::open() {
            Ok(store) => {
                match store.load() {
                    Ok(Some(r)) => {
                        app.email=r.login;
                        app.remember_account=true;
                        app.keep_session=!r.refresh.is_empty();
                        app.saved_gid=r.gid;
                        app.saved_refresh=r.refresh;
                    }
                    Ok(None) => {}
                    Err(_) => {
                        app.remember_notice="No pudimos leer la cuenta guardada. Ingresá nuevamente.".into();
                        if store.clear().is_err() { app.remember_notice="No pudimos borrar las preferencias anteriores. Revisá el perfil de Windows.".into(); }
                    }
                }
                app.store=Some(store);
            }
            Err(_) => {
                app.remember_notice="Las preferencias de cuenta no están disponibles. Cerrá las otras ventanas y volvé a abrir FronchGuard para usar el inicio automático.".into();
            }
        }
        if !app.saved_refresh.is_empty() { app.resume_saved(true); }
        app.update_h8.start();
        app
    }
    fn save_preferences(&mut self) {
        use crate::remember_h7::Record;
        let Some(store)=&self.store else {return};
        let result=if self.remember_account {
            let r=Record{login:self.email.trim().to_ascii_lowercase(),
                gid:self.saved_gid.clone(),refresh:self.saved_refresh.clone()};
            store.write(&r)
        } else { store.clear() };
        if result.is_err() {
            self.remember_notice="No pudimos guardar las preferencias en Windows. Puede que necesites ingresar nuevamente.".into();
            // The server may already have rotated the credential; never leave a
            // stale record deliberately if it can be removed.
            if store.clear().is_err() {
                self.remember_notice="No pudimos actualizar ni borrar las preferencias en Windows.".into();
            }
        } else {
            self.remember_notice.clear();
        }
    }
    fn resume_saved(&mut self,prepare_next:bool) {
        if self.pending.is_some() || self.saved_refresh.is_empty() {return}
        let (gid,refresh)=(self.saved_gid.clone(),self.saved_refresh.clone());
        self.refresh_at=None;
        self.start(move || {
            crate::route25::fetch()?;
            network::route()?;
            let signature=crate::remember_h7::sign(&gid,"RESUME",&refresh)?;
            let raw=request("h7resume",&refresh,&signature)?;
            let fields:Vec<_>=raw.split('\n').collect();
            ensure!(fields.len()==3 && valid(fields[0],64) &&
                fields[1]==gid.as_str() && valid(fields[2],64) && fields[0]!=NONE && fields[2]!=NONE &&
                fields[2]!=refresh.as_str(),"Respuesta inválida");
            Ok(Step::Resumed(Zeroizing::new(fields[0].into()),gid,Zeroizing::new(fields[2].into()),prepare_next))
        });
    }
    fn prepare_account(&mut self) {
        let (s,g)=(self.session.clone(),self.gid.clone());
        let enable=self.fresh_h7 && self.keep_session && self.store.is_some();
        self.start(move || {
            match prepare(&s,&g)? {
                Step::Game(selector) if enable => {
                    let refresh=(|| -> Result<Secret> {
                        let signature=crate::remember_h7::sign(&g,"ISSUE",&s)?;
                        let token=request("h7remember",&s,&signature)?;
                        ensure!(valid(&token,64) && token.as_str()!=NONE,"Respuesta inválida");
                        Ok(token)
                    })().ok();
                    Ok(Step::Remembered(selector,refresh))
                }
                result => Ok(result)
            }
        });
    }
    // Used for abandoning the form without dropping the exclusive preferences lock.
    fn reset_form(&mut self) {
        let store=self.store.take();
        let remember_account=self.remember_account;
        let email=if remember_account {self.email.clone()} else {String::new()};
        let keep_session=self.keep_session;
        let notice=std::mem::take(&mut self.remember_notice);
        *self=Self::default();
        self.store=store;
        self.email=email;
        self.remember_account=remember_account;
        self.keep_session=keep_session;
        self.remember_notice=notice;
    }
    fn forget_account(&mut self,change_account:bool) {
        if self.pending.is_some() {return}
        // Do not mix accounts while the selector launched by this window is open.
        if let Some(child)=self.selector.as_mut() {
            if !matches!(child.try_wait(),Ok(Some(_))) {
                self.remember_notice="Cerrá primero el juego y el selector de FronchGuard para cambiar o cerrar la cuenta.".into();
                return;
            }
        }
        let refresh=std::mem::take(&mut self.saved_refresh);
        let access=std::mem::take(&mut self.session);
        self.reset_form();
        self.keep_session=false;
        if change_account {
            self.email.clear();
            self.remember_account=false;
        }
        self.save_preferences();
        if !refresh.is_empty() || !access.is_empty() {
            self.start(move || {
                // Forget uses the rotating credential (even if the 15-minute access
                // session expired). The normal logout is also attempted.
                let failed_forget=!refresh.is_empty() && request("h7forget",&refresh,"-").map(|v|v.as_str()!="OK").unwrap_or(true);
                let failed_logout=!access.is_empty() && request("logout",&access,"-").map(|v|v.as_str()!="OK").unwrap_or(true);
                if failed_forget || (refresh.is_empty() && failed_logout) {
                    return Ok(Step::Message("Se cerró el acceso local. No pudimos confirmar el cierre en Central. Si es necesario, pedí revocar la sesión.".into()));
                }
                Ok(Step::Message("Sesión cerrada.".into()))
            });
        }
    }
    fn tick_saved(&mut self,ctx:&egui::Context) {
        if let Some(when)=self.refresh_at {
            let left=when.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() && self.pending.is_none() && !self.session.is_empty() && self.recovery.is_empty() {
                self.resume_saved(false);
            } else if !left.is_zero() {
                ctx.request_repaint_after(left);
            }
        }
    }
}
#[cfg(feature="central-d25")]
#[path="login.rs"]
pub(crate) mod login;

#[cfg(not(feature="central-d25"))]
impl eframe::App for Launcher {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.poll();
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading(if cfg!(feature="lan-d19"){"FronchGuard Central · Laboratorio"}else if cfg!(feature="open-d21") {"FronchGuard Central"}else if cfg!(feature="auto-d17") {"FronchGuard Central · D17"}else{"FronchGuard   /   D16"});
            if env!("FG_PUBLIC22") == "true" {
                ui.label("Iniciá FronchGuard antes de abrir Counter-Strike.");
            } else {
                ui.label("Laboratorio · El juego por Internet todavía no está habilitado.");
            }
            ui.separator();
            if !self.session.is_empty() {
                ui.monospace(&self.gid);
                if !self.recovery.is_empty() {
                    ui.label("Guardá este código de recuperación en tu gestor de contraseñas.");
                    ui.monospace(self.recovery.as_str());
                    if ui.button("Ya lo guardé").clicked() {
                        self.recovery.zeroize();
                        #[cfg(feature="auto-d17")]
                        {
                            let (s,g)=(self.session.clone(),self.gid.clone());
                            self.start(move ||prepare(&s,&g));
                        }
                    }
                    #[cfg(feature="auto-d17")]
                    return;
                }
            }
            if self.pending.is_some() {
                ui.spinner();
                ui.label("Comprobando con Central…");
                ctx.request_repaint_after(std::time::Duration::from_millis(150));
                return;
            }
            if !self.session.is_empty() {
                ui.horizontal(|ui| {
                    if ui.button("Preparar equipo").clicked() {
                        let (s, g) = (self.session.clone(), self.gid.clone());
                        self.start(move || prepare(&s, &g));
                    } else if ui.button("Mis sanciones").clicked() {
                        let s = self.session.clone();
                        self.start(move || {
                            Ok(Step::Message(request("cases", &s, "-")?.to_string()))
                        });
                    } else if ui.button("Salir de la cuenta").clicked() {
                        let s = self.session.clone();
                        *self = Self::default();
                        self.start(move || {
                            request("logout", &s, "-")?;
                            Ok(Step::Message("Sesión cerrada".into()))
                        });
                    }
                });
                ui.collapsing("Apelar una sanción", |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.reference).hint_text("ID del caso"),
                    );
                    ui.add(egui::TextEdit::singleline(&mut self.appeal).hint_text("Fundamento"));
                    if ui.button("Enviar apelación").clicked() {
                        let s = self.session.clone();
                        let body = format!("{}\n{}", self.reference, self.appeal);
                        self.start(move || {
                            request("appeal", &s, &body)?;
                            Ok(Step::Message("Apelación recibida".into()))
                        });
                    }
                });
            } else if !self.ticket.is_empty() {
                ui.add(
                    egui::TextEdit::singleline(&mut *self.code)
                        .password(true)
                        .hint_text("8 dígitos del correo"),
                );
                if ui.button("Verificar y preparar equipo").clicked() {
                    let code = std::mem::take(&mut self.code);
                    let t = self.ticket.clone();
                    self.start(move || account(&request("finish", &t, &code)?));
                }
                if ui.button("Volver").clicked() {
                    *self = Self::default();
                }
            } else {
                if ui.button(if cfg!(feature="lan-d19"){"Verificar este equipo"}else{"Jugar con este equipo"}).clicked() {
                    self.start(|| prepare("", ""));
                }
                if cfg!(feature="lan-d19") {
                    ui.label("Usá únicamente la cuenta de ensayo. Este perfil no vincula cuentas web.");
                } else if cfg!(feature="open-d21") {
                    ui.label("Si creaste tu cuenta con contraseña en la web, elegí Ingresar. Las cuentas anteriores con llave de acceso usan Vincular cuenta anterior.");
                }
                ui.horizontal_wrapped(|ui| {
                    for (i, label) in ["Ingresar", "Crear cuenta", "Recuperar", "Vincular cuenta anterior"].iter().enumerate() {
                        if i == 3 && (!cfg!(feature="open-d21") || cfg!(feature="lan-d19")) { continue; }
                        if ui.selectable_value(&mut self.mode, i, *label).clicked() {
                            self.password.zeroize();
                            self.recovery.zeroize();
                        }
                    }
                });
                ui.add(egui::TextEdit::singleline(&mut self.email).hint_text(if self.mode == 0 && cfg!(feature="open-d21") && !cfg!(feature="lan-d19") {"Usuario o correo electrónico"}else{"Correo electrónico"}));
                ui.add(
                    egui::TextEdit::singleline(&mut *self.password)
                        .password(true)
                        .hint_text(if self.mode == 2 || self.mode == 3 {
                            "Nueva contraseña"
                        } else {
                            "Contraseña · mínimo 15 caracteres"
                        }),
                );
                if self.mode == 3 {
                    ui.label("Solo la primera vez. En Central, ingresá con tu llave de acceso y elegí Vincular con el instalador. Pegá el código acá. Elegí una contraseña de al menos 15 caracteres.");
                    ui.add(egui::TextEdit::singleline(&mut *self.recovery).password(true).hint_text("Código de tu cuenta web"));
                } else if self.mode == 2 {
                    ui.label("Recuperá la contraseña en el equipo registrado. Necesitás el correo y el código de recuperación. El TPM sigue vinculado.");
                    ui.add(
                        egui::TextEdit::singleline(&mut *self.recovery)
                            .password(true)
                            .hint_text("Código de recuperación"),
                    );
                }
                if ui.button("Verificar por correo").clicked() {
                    self.login();
                }
            }
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.label(&self.message);
            });
        });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_boundaries() {
        assert!(account(&format!("{NONE}\nFG-{}\n", &NONE[..32])).is_ok());
        assert!(account(&format!("{NONE}\nFG-../\n")).is_err());
        assert!(network::native("begin", "bad\r\n", b"-").is_err());
        assert!(network::native("../", NONE, b"-").is_err());
        assert!(network::native("device", NONE, &[0; 4097]).is_err());
    }
}
