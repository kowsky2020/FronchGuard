#![cfg_attr(windows, windows_subsystem = "windows")]
#[cfg(not(windows))]
fn main() { println!("Windows only"); }
#[cfg(windows)]
#[path = "../release_integrity.rs"]
mod release_integrity;
#[cfg(windows)]
#[path = "../simulation.rs"]
mod simulation;
#[cfg(all(windows,feature="d3"))]
#[path="../admission.rs"]
mod admission;
#[cfg(windows)]
mod win {
    use eframe::egui::{self, Color32, RichText, Vec2};
    use std::{io::{BufRead, BufReader, Write}, os::windows::process::CommandExt, path::{Path,PathBuf}, process::{Child, Command, Stdio}, sync::mpsc::{self,Receiver}, thread, time::Duration};
    const STEAM:&str=r"D:\SteamLibrary\steamapps\common\Half-Life\hl.exe";
    const GOLD:&str=r"D:\Games\CS 1.6 GoldClient\hl.exe";
    const NO_WINDOW:u32=0x08000000;
    // Read-only inspection. The worker still owns all restoration and locking.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Backup { Clear, Pending, Auto, Unavailable, Unsafe }
    fn backup_status(path:&str)->Backup {
        let p=Path::new(path.trim());
        if !p.is_absolute() {return Backup::Unavailable;}
        let Ok(exe)=p.canonicalize() else{return Backup::Unavailable};
        if !exe.is_file() || !exe.file_name().is_some_and(|n|n.to_string_lossy().eq_ignore_ascii_case("hl.exe")){return Backup::Unavailable;}
        let Some(root)=exe.parent() else{return Backup::Unavailable};
        use std::os::windows::fs::MetadataExt;
        match std::fs::symlink_metadata(root.join(".fronchguard-log-session")) {
            Ok(m) if m.is_dir() && m.file_attributes() & 0x400 == 0=>{
                let marker=root.join(".fronchguard-log-session/supervised");
                match std::fs::symlink_metadata(&marker){Ok(m) if m.is_file() && m.file_attributes() & 0x400==0 && m.len()==1 && std::fs::read(marker).ok().as_deref()==Some(&b"1"[..])=>Backup::Auto,_=>Backup::Pending}
            },
            Ok(_)=>Backup::Unsafe,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Backup::Clear,
            Err(_)=>Backup::Unsafe,
        }
    }
    mod security { use super::*; include!("../security_panel.rs"); }
    struct Worker { child:Child, rx:Receiver<String>, stopping:bool, recovering:bool }
    impl Worker {
        fn start(root:&Path, steam:bool, path:&str)->std::io::Result<Self> {
            Self::spawn(root,&["--gui-session", if steam {"steam"} else {"nosteam"},path],false)
        }
        fn recover(root:&Path,path:&str)->std::io::Result<Self>{
            let mut w=Self::spawn(root,&["--recover-path",path],true)?;
            // Only called after the operator has explicitly confirmed no pending launch.
            // Close stdin afterward: the worker's error prompt must never hang the GUI.
            if let Some(mut pipe)=w.child.stdin.take(){let _=pipe.write_all(b"RECOVER\n");}
            Ok(w)
        }
        fn spawn(root:&Path,args:&[&str],recovering:bool)->std::io::Result<Self>{
            let _verified_files=super::release_integrity::verify_release(root)?;
            let mut child=Command::new(root.join("FronchGuardLauncherWorker.exe"))
                .current_dir(root).args(args)
                .creation_flags(NO_WINDOW).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
            let (tx,rx)=mpsc::channel();
            // Read both streams concurrently, never display challenge data or raw console text.
            let out=child.stdout.take().expect("piped stdout");
            let err=child.stderr.take().expect("piped stderr");
            let t=tx.clone();
            thread::spawn(move || { for l in BufReader::new(out).lines().map_while(Result::ok) { if t.send(l).is_err(){break;} } });
            thread::spawn(move || { for l in BufReader::new(err).lines().map_while(Result::ok) { if tx.send(l).is_err(){break;} } });
            Ok(Self{child,rx,stopping:false,recovering})
        }
        fn stop(&mut self) {
            if self.recovering{return;}
            self.stopping=true;
            if let Some(mut pipe)=self.child.stdin.take(){let _=pipe.write_all(b"STOP\n");}
        }
    }
    impl Drop for Worker { fn drop(&mut self){ self.stop(); } }
    struct Gui { security:security::Panel, root:PathBuf, steam:Option<bool>, paths:[String;2], worker:Option<Worker>, supervision:bool, tls:bool, paired:bool, beat:Option<std::time::Instant>, audit:bool, restored:bool, note:String, confirm_stop:bool, close_after:bool, settings:bool, fault:bool, recovery:bool, was_active:bool, backups:[Backup;2], confirm_recovery:bool, recovery_confirmed:bool }
    impl Gui {
        fn new(root:PathBuf)->Self { Self{security:Default::default(),root,steam:None,paths:[STEAM.into(),GOLD.into()],worker:None,supervision:false,tls:false,paired:false,beat:None,audit:false,restored:false,note:String::new(),confirm_stop:false,close_after:false,settings:false,fault:false,recovery:false,was_active:false,backups:[Backup::Unavailable;2],confirm_recovery:false,recovery_confirmed:false} }
        fn selected_backup(&self)->Option<Backup>{self.steam.map(|v|self.backups[if v{0}else{1}])}
        fn refresh_backups(&mut self){
            if self.worker.is_some(){return;}
            self.backups=[backup_status(&self.paths[0]),backup_status(&self.paths[1])];
            self.recovery=self.selected_backup()==Some(Backup::Pending) || (self.fault && self.selected_backup()==Some(Backup::Auto));
        }
        fn recover(&mut self){
            if self.worker.is_some() || !self.confirm_recovery || !self.recovery_confirmed{return;}
            self.refresh_backups();
            let Some(steam)=self.steam else{return;};
            if !matches!(self.selected_backup(),Some(Backup::Pending|Backup::Auto)){
                self.confirm_recovery=false;self.recovery_confirmed=false;
                self.note="No hay un resguardo recuperable para esta instalación.".into();return;
            }
            let path=self.paths[if steam{0}else{1}].trim();
            self.confirm_recovery=false;self.recovery_confirmed=false;
            match Worker::recover(&self.root,path){
                Ok(w)=>{self.worker=Some(w);self.fault=false;self.restored=false;self.note.clear();self.settings=false;},
                Err(_)=>{self.fault=true;self.note="No se pudo iniciar la recuperación. Revisá la instalación de FronchGuard; la interfaz no modificó los archivos.".into();},
            }
        }
        fn line(&mut self,l:&str){
            if l.starts_with("AUTHENTICATED (") || l.starts_with("AUTH lost:") ||
                l.starts_with("TLS session released") || l.starts_with("New challenge;") ||
                l.starts_with("GAME SUPERVISION ENDED") || l.starts_with("SUPERVISION LOST") {
                self.tls=false;self.paired=false;self.beat=None;self.audit=false;
            }
            if l=="FG A2 IDENTITY UNAVAILABLE" || l.starts_with("SUPERVISION LOST") {
                self.fault=true;
                self.supervision=false;
                self.tls=false;
                self.paired=false;
                self.beat=None;
                self.was_active=false;
                self.note="No se pudo verificar la ejecución de Counter-Strike. Cerrá el juego, esperá a que terminen las actualizaciones y volvé a intentar. No es una sanción.".into();
            }
            if l.starts_with("FG-K17/") || l.starts_with("FG-K19/") || l.starts_with("FG-K19C/") { self.security.line(l); return; }
            if l.starts_with("GAME SUPERVISED:"){self.supervision=true;}
            if l.starts_with("AUTHENTICATED ("){self.tls=true;}
            if l.starts_with("FG D3 PENDING"){self.note="Verificando la integridad del juego con el servidor…".into();}
            if let Some(reason)=l.strip_prefix("FG D3 DENIED "){
                self.fault=true;self.paired=false;self.beat=None;
                let detail=match reason.split_whitespace().next().unwrap_or(""){
                    "Windows"=>format!("seguridad de Windows ({}). Revisá el panel de requisitos.",reason.strip_prefix("Windows ").unwrap_or("evidencia incompleta")),
                    "Release"=>"firma del paquete de FronchGuard. Recuperá la versión firmada.".into(),
                    "Worker"=>"protección del cliente. Reiniciá FronchGuard.".into(),
                    "Profile"|"Loaded"|"Module"=>"integridad de los módulos. Revisá la versión y los complementos.".into(),
                    "Memory"=>"integridad de la memoria del juego. Reiniciá el cliente.".into(),
                    _=>"continuidad de la sesión. Volvé a intentar.".into()
                };
                self.note=format!("No se pudo verificar la {detail} No es una sanción.");
            }
            if l.starts_with("GAME PAIR accepted"){
                self.paired=true;
                if self.note.starts_with("Verificando la integridad del juego"){self.note.clear();}
            }
            if l.starts_with("HEARTBEAT ACK"){
                self.beat=Some(std::time::Instant::now());
                if self.supervision && self.tls && self.paired {self.was_active=true;}
            }
            if l.starts_with("MODULE SIGNATURES sample="){self.audit=true;}
            if l.starts_with("SUPERVISION LOST: Worker policy") {
                self.note="No se pudo confirmar la protección de FronchGuard. Volvé a iniciar el cliente. No es una sanción.".into();
            }
            if l.starts_with("TLS session released") {self.was_active=false;}
            if l.starts_with("FG LAB10-C PREFLIGHT FAILED;"){self.fault=true;self.note="No se pudo verificar la instalación de Counter-Strike con la referencia firmada. Revisá los archivos y la versión; no es una sanción.".into();}
            if l.starts_with("LOG AUTO RECOVERY START"){self.note="Restaurando registros anteriores automáticamente.".into();}
            if l.starts_with("MODULE LAB ENDED"){self.audit=false;}
            if l.starts_with("LOG SESSION RESTORED"){self.restored=true;self.recovery=false;}
            if l.starts_with("LOG BACKUP PRESERVED") || l.contains("pending log backup") {self.recovery=true;self.fault=true;}
            if l.starts_with("GAME SUPERVISION ENDED"){self.supervision=false;}
            if l.starts_with("SUPERVISION LOST") || l.starts_with("LOG NOT READY") || l.starts_with("SESSION error:") || l.starts_with("LAUNCH SESSION FAILED") {self.fault=true;}
        }
        // Advisory client status only: never a final game authorization verdict.
        fn status(&self)->(&'static str,&'static str,Color32){
            if self.worker.as_ref().is_some_and(|w|w.recovering){return ("Recuperando sesión","Restaurando los registros originales.",Color32::from_rgb(234,180,89));}
            self.status_for(self.worker.is_some(),self.worker.as_ref().is_some_and(|w|w.stopping))
        }
        fn status_for(&self,busy:bool,stopping:bool)->(&'static str,&'static str,Color32){
            let muted=Color32::from_rgb(193,206,222);
            let amber=Color32::from_rgb(234,180,89);
            let red=Color32::from_rgb(240,123,123);
            if stopping {return ("Finalizando sesión","Esperá a que termine el cierre.",amber);}
            if self.recovery {return ("Recuperación pendiente","Recuperá la sesión anterior antes de iniciar.",red);}
            if !busy && self.selected_backup()==Some(Backup::Unsafe){return ("Error de recuperación","No se pudo comprobar el resguardo. Consultá soporte.",red);}
            if !busy && self.steam.is_none() && self.backups.contains(&Backup::Pending){return ("Recuperación pendiente","Elegí la versión que necesita recuperación.",amber);}
            if !busy && self.selected_backup()==Some(Backup::Unavailable){return ("Instalación no disponible","Revisá la ruta en Configuración.",red);}
            if self.fault {return ("Error de funcionamiento","Cerrá Counter-Strike si sigue abierto y volvé a intentar.",red);}
            if !busy {return (if self.steam.is_some(){"Listo para iniciar"}else{"Elegí tu versión"},if self.steam.is_some(){"Abrí Counter-Strike para comenzar las comprobaciones."}else{"Seleccioná Steam o GoldClient para continuar."},muted);}
            if !self.supervision {return ("Iniciando Counter-Strike","Preparando el juego y las comprobaciones de seguridad.",amber);}
            let fresh=self.beat.is_some_and(|t|t.elapsed()<Duration::from_secs(15));
            if self.tls && self.paired && fresh {return ("FronchGuard activo","Conexión del cliente activa. El servidor valida el acceso.",Color32::from_rgb(88,211,153));}
            if self.was_active {return ("Conexión interrumpida","Comprobando la conexión.",red);}
            ("Conectando","Conectate a un servidor protegido por FronchGuard.",amber)
        }
        fn poll(&mut self){
            self.security.poll();
            let Some(w)=self.worker.as_mut() else{return};
            let recovering=w.recovering;
            let lines:Vec<_>=w.rx.try_iter().take(512).collect();
            let exit=w.child.try_wait();
            for l in lines {self.line(&l);}
            match exit {
                Ok(Some(s))=>{self.worker=None;self.supervision=false;self.tls=false;self.paired=false;self.beat=None;self.audit=false;
                    self.security.finish_session();
                    self.confirm_stop=false;
                    self.refresh_backups();
                    if recovering {
                        self.finish_recovery(s.success());
                    } else {
                        self.fault |= !s.success();
                        self.note=if self.recovery {"Recuperá la sesión anterior desde esta ventana.".into()} else if self.fault && self.note.starts_with("No se pudo verificar la ") {self.note.clone()} else if self.fault {"No se completó la sesión. Consultá soporte si vuelve a ocurrir.".into()} else {"Sesión finalizada. Podés jugar nuevamente.".into()};
                    }
                },
                Err(_)=>{self.fault=true;self.note="No se pudo consultar la sesión.".into();},
                Ok(None)=>{},
            }
        }
        fn finish_recovery(&mut self,success:bool){
            // Exit status and actual absence of the pending directory are both required.
            if success && self.selected_backup()==Some(Backup::Clear){
                self.recovery=false;self.fault=false;self.restored=true;
                self.note="Sesión recuperada. Podés jugar nuevamente.".into();
            }else{
                self.fault=true;self.restored=false;
                self.note="No se completó la recuperación. Cerrá el juego y cancelá cualquier inicio pendiente de Steam; si persiste, consultá soporte.".into();
            }
        }
        fn start(&mut self){
            if self.worker.is_some() || self.confirm_recovery{return;}
            self.refresh_backups();
            if !matches!(self.selected_backup(),Some(Backup::Clear|Backup::Auto)){return;}
            let Some(steam)=self.steam else {self.note="Elegí Steam o GoldClient.".into();return;};
            let path=self.paths[if steam{0}else{1}].trim();
            if !Path::new(path).is_file(){self.fault=true;self.note="No se encontró el juego. Revisá Configuración.".into();return;}
            match Worker::start(&self.root,steam,path){
                Ok(w)=>{self.security.new_session();self.worker=Some(w);self.supervision=false;self.tls=false;self.paired=false;self.beat=None;self.audit=false;self.restored=false;self.fault=false;self.recovery=false;self.was_active=false;self.settings=false;self.note=String::new();},
                Err(_)=>{self.fault=true;self.note="No se pudo iniciar la sesión protegida. Revisá que FronchGuard esté instalado correctamente.".into();},
            }
        }
    }
    // Presentation helpers only. No authorization or integrity decisions.
    const UI_BG: Color32 = Color32::from_rgb(8,12,19);
    const UI_CARD: Color32 = Color32::from_rgb(16,24,36);
    const UI_BORDER: Color32 = Color32::from_rgb(40,56,75);
    const UI_TEXT: Color32 = Color32::from_rgb(241,245,251);
    const UI_MUTED: Color32 = Color32::from_rgb(193,206,222);
    const UI_BLUE: Color32 = Color32::from_rgb(101,175,255);
    const UI_GREEN: Color32 = Color32::from_rgb(88,211,153);
    const UI_PRIMARY: Color32 = Color32::from_rgb(23,100,215);
    fn ui_bold(text: impl Into<String>, size: f32) -> RichText {
        RichText::new(text).font(egui::FontId::new(size,egui::FontFamily::Name("InterBold".into())))
    }
    // Anchor each line to the actual card rectangle, regardless of text width.
    fn platform_text(painter:&egui::Painter, rect:egui::Rect, title:&str, subtitle:&str, selected:bool) -> (egui::Rect,egui::Rect) {
        let painter=painter.with_clip_rect(rect.shrink(3.0));
        let center=rect.center();
        let (title_color,subtitle_color)=if selected {
            (UI_BG,Color32::from_rgb(20,41,65))
        } else {(UI_TEXT,UI_MUTED)};
        let heading=painter.text(
            center+Vec2::new(0.0,-9.0),egui::Align2::CENTER_CENTER,title,
            egui::FontId::new(16.0,egui::FontFamily::Name("InterBold".into())),title_color);
        let caption=painter.text(
            center+Vec2::new(0.0,10.0),egui::Align2::CENTER_CENTER,subtitle,
            egui::FontId::proportional(12.0),subtitle_color);
        (heading,caption)
    }
    fn platform_button(ui:&mut egui::Ui,width:f32,title:&str,subtitle:&str,selected:bool)->egui::Response {
        let fill=if selected {UI_BLUE} else {UI_CARD};
        let stroke=egui::Stroke::new(if selected {1.5_f32} else {1.0},if selected {UI_BLUE} else {UI_BORDER});
        // Keep the ordinary button's hit area, keyboard interaction and semantic label.
        // Paint the visible text independently to avoid multiline LayoutJob offsets.
        let response=ui.add_sized([width,78.0],egui::Button::new(
            RichText::new(title).color(Color32::TRANSPARENT)
        ).fill(fill).stroke(stroke));
        platform_text(ui.painter(),response.rect,title,subtitle,selected);
        response
    }
    fn ui_card() -> egui::Frame {
        egui::Frame::default().fill(UI_CARD).stroke(egui::Stroke::new(1.0_f32, UI_BORDER))
            .corner_radius(12).inner_margin(egui::Margin::same(14))
    }
    fn ui_mark(ui: &mut egui::Ui) {
        let (r, _) = ui.allocate_exact_size(Vec2::new(40., 37.), egui::Sense::hover());
        let point = |x: f32, y: f32| r.min + Vec2::new(x, y) * 0.59;
        for path in [
            vec![
                point(19., 6.),
                point(66., 6.),
                point(55., 18.),
                point(10., 18.),
            ],
            vec![
                point(10., 24.),
                point(48., 24.),
                point(37., 36.),
                point(7., 36.),
            ],
            vec![
                point(7., 36.),
                point(22., 36.),
                point(14., 56.),
                point(0., 56.),
            ],
        ] {
            ui.painter()
                .add(egui::Shape::convex_polygon(path, UI_BLUE, egui::Stroke::NONE));
        }
    }
    fn ui_signal(ui:&mut egui::Ui,label:&str,value:&str,color:Color32) {
        // Two independent wrapping columns keep long security labels readable at narrow widths.
        ui.columns(2, |columns| {
            columns[0].horizontal_top(|ui| {
                let (r,_)=ui.allocate_exact_size(Vec2::new(12.0,16.0),egui::Sense::hover());
                ui.painter().circle_filled(r.center(),3.5,color);
                ui.add(egui::Label::new(RichText::new(label).size(14.0).color(UI_TEXT)).wrap());
            });
            columns[1].with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                ui.add(egui::Label::new(RichText::new(value).size(13.0).color(color)).wrap());
            });
        });
    }
    fn ui_theme(ctx:&egui::Context) {
        let mut fonts=egui::FontDefinitions::default();
        fonts.font_data.insert("barlow".into(),egui::FontData::from_static(include_bytes!("../../../assets/BarlowCondensed-ExtraBold.ttf")).into());
        fonts.families.insert(egui::FontFamily::Name("Barlow".into()),vec!["barlow".into()]);
        fonts.font_data.insert("inter".into(),egui::FontData::from_static(include_bytes!("../../../assets/Inter-Regular.ttf")).into());
        fonts.font_data.insert("inter-bold".into(),egui::FontData::from_static(include_bytes!("../../../assets/Inter-Bold.ttf")).into());
        // Keep egui fallbacks for symbols outside the font's coverage.
        fonts.families.entry(egui::FontFamily::Proportional).or_default().insert(0,"inter".into());
        let mut bold_fallback=fonts.families[&egui::FontFamily::Proportional].clone();
        bold_fallback.insert(0,"inter-bold".into());
        fonts.families.insert(egui::FontFamily::Name("InterBold".into()),bold_fallback);
        ctx.set_fonts(fonts);
        let mut style=(*ctx.style()).clone();
        for (kind,size) in [(egui::TextStyle::Body,14.0),(egui::TextStyle::Button,14.0),(egui::TextStyle::Small,12.0)] {
            style.text_styles.insert(kind,egui::FontId::proportional(size));
        }
        style.text_styles.insert(egui::TextStyle::Heading,egui::FontId::new(24.0,egui::FontFamily::Name("InterBold".into())));
        ctx.set_style(style);
        let mut v=egui::Visuals::dark();
        v.panel_fill=UI_BG; v.window_fill=UI_BG;
        v.extreme_bg_color=Color32::from_rgb(9,14,23);
        v.faint_bg_color=UI_CARD;
        v.selection.bg_fill=Color32::from_rgb(36,85,143);
        v.selection.stroke=egui::Stroke::new(1.0_f32,UI_TEXT);
        for w in [&mut v.widgets.inactive,&mut v.widgets.hovered,&mut v.widgets.active,&mut v.widgets.noninteractive,&mut v.widgets.open] {
            w.corner_radius=egui::CornerRadius::same(8);
        }
        v.widgets.inactive.bg_fill=UI_CARD;
        v.widgets.inactive.weak_bg_fill=UI_CARD;
        v.widgets.inactive.bg_stroke=egui::Stroke::new(1.0_f32,UI_BORDER);
        v.widgets.inactive.fg_stroke.color=UI_TEXT;
        v.widgets.noninteractive.fg_stroke.color=UI_TEXT;
        v.widgets.hovered.fg_stroke.color=UI_TEXT;
        v.widgets.active.fg_stroke.color=UI_TEXT;
        v.widgets.hovered.bg_fill=Color32::from_rgb(35,51,73);
        v.widgets.hovered.weak_bg_fill=v.widgets.hovered.bg_fill;
        v.widgets.hovered.bg_stroke=egui::Stroke::new(1.0_f32,UI_BLUE);
        ctx.set_visuals(v);
    }
    impl eframe::App for Gui {
        fn update(&mut self,ctx:&egui::Context,_:&mut eframe::Frame){
            self.render(ctx);
        }
    }
    impl Gui {
        fn render(&mut self,ctx:&egui::Context){
            self.poll();
            self.refresh_backups();
            let busy=self.worker.is_some();
            let recovering=self.worker.as_ref().is_some_and(|w|w.recovering);
            if ctx.input(|i|i.viewport().close_requested()) && busy {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                if !recovering {self.confirm_stop=true;self.close_after=true;}
            }
            if self.close_after && !busy {ctx.send_viewport_cmd(egui::ViewportCommand::Close);}
            ctx.request_repaint_after(Duration::from_millis(150));
            egui::CentralPanel::default().frame(egui::Frame::default().fill(UI_BG).inner_margin(egui::Margin::same(22))).show(ctx,|ui|{
              egui::ScrollArea::vertical().show(ui,|ui|{
                ui.spacing_mut().item_spacing=Vec2::new(8.0,8.0);
                if self.confirm_stop || self.confirm_recovery { self.security.open=false; }
                if self.security.open {
                    self.security.show(ui,&self.root,busy);
                    return;
                }
                ui.add_space(4.0);
                ui.horizontal(|ui|{
                    ui_mark(ui);
                    ui.vertical(|ui|{
                        ui.set_max_width(ui.available_width());
                        ui.horizontal(|ui|{
                            ui.spacing_mut().item_spacing.x=0.0;
                            ui.label(RichText::new("FRONCHGUARD").font(egui::FontId::new(34.,egui::FontFamily::Name("Barlow".into()))).italics().color(UI_TEXT));
                            
                        });
                        ui.label(RichText::new("Counter-Strike 1.6  ·  Anti-cheat").size(12.0).color(UI_MUTED));
                    });
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui|{
                        ui.spacing_mut().button_padding=Vec2::new(14.0,8.0);
                        ui.spacing_mut().interact_size.y=40.0;
                        if ui.add_enabled(!self.confirm_recovery && !self.confirm_stop,
                            egui::Button::new(ui_bold("Seguridad de Windows",14.0).color(UI_TEXT)).min_size(Vec2::new(185.0,40.0))).clicked(){
                            self.security.open=true;
                        }
                        #[cfg(feature="d3")]
                        ui.menu_button(ui_bold("Mi cuenta",14.0).color(UI_TEXT), |ui| {
                            #[cfg(not(feature="central-d17"))]
                            {
                            const PANEL: &str = "https://fg-beta.example.invalid/central/";
                            ui.set_max_width(285.0);
                            ui.strong("FronchGuard Central");
                            ui.label("Conectate a la red privada para consultar tus permisos y renovar tu identidad.");
                            ui.hyperlink_to("Abrir mi cuenta", PANEL);
                            if ui.button("Copiar enlace del panel").clicked() {
                                ui.ctx().copy_text(PANEL.to_owned());
                            }
                            ui.separator();
                            ui.label("Servidor de acceso · 192.0.2.10");
                            }
                            #[cfg(feature="central-d17")]
                            {
                                ui.set_max_width(285.0);
                                ui.strong("FronchGuard Central");
                                ui.label("Para recuperar tu cuenta o consultar tus sanciones, abrí la aplicación de acceso de FronchGuard.");
                                #[cfg(not(feature="central-d25"))]
                                ui.label(concat!("Servidor · ",env!("FG_D17_IP")));
                                #[cfg(feature="central-d25")]
                                {
                                    ui.label("Elegí un servidor adherido desde el navegador del juego o usá el comando que te dio su administrador.");
                                    ui.hyperlink_to("Abrir portal de jugadores","https://play.fronchguard.net.ar/central/");
                                }
                            }
                            #[cfg(not(feature="central-d25"))]
                            if ui.button("Copiar comando de conexión").clicked() {
                                #[cfg(feature="central-d17")]
                                ui.ctx().copy_text(concat!("connect ",env!("FG_D17_IP"),":27018").to_owned());
                                #[cfg(not(feature="central-d17"))]
                                ui.ctx().copy_text("connect 192.0.2.10:27018".to_owned());
                            }
                            ui.label("Iniciá Counter-Strike desde FronchGuard. El servidor verifica tu autorización al entrar.");
                        });
                });
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(5.0);
                ui.label(ui_bold("Elegí tu plataforma",22.0).color(UI_TEXT));
                ui.add_enabled_ui(!busy && !self.confirm_recovery,|ui|{
                    ui.horizontal(|ui|{
                        let width=(ui.available_width()-ui.spacing().item_spacing.x)/2.0;
                        for (value,label) in [(true,"STEAM"),(false,"GOLDCLIENT")] {
                            let selected=self.steam==Some(value);
                            let subtitle=match self.backups[if value{0}else{1}] {
                                Backup::Pending=>"Recuperación pendiente",
                                Backup::Unavailable=>"No se encontró el juego",
                                Backup::Unsafe=>"Requiere revisión",
                                _ if value=>"Counter-Strike 1.6",
                                _=>"Counter-Strike 1.6 · No-Steam",
                            };
                            if platform_button(ui,width,label,subtitle,selected).clicked(){self.steam=Some(value);self.fault=false;self.note.clear();self.refresh_backups();}
                        }
                    });
                });
                ui.add_space(10.0);
                ui.label(ui_bold("Estado de sesión",22.0).color(UI_TEXT));
                let (title,detail,color)=self.status();
                ui_card().show(ui,|ui|{
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui|{
                        let (r,_)=ui.allocate_exact_size(Vec2::new(34.0,34.0),egui::Sense::hover());
                        ui.painter().circle_filled(r.center(),15.0,color.gamma_multiply(0.18));
                        ui.painter().circle_filled(r.center(),5.0,color);
                        ui.vertical(|ui|{
                            ui.label(ui_bold(title,21.0).color(color));
                            ui.label(RichText::new(detail).size(14.0).color(UI_MUTED));
                        });
                    });
                    ui.add_space(7.0);ui.separator();ui.add_space(3.0);
                    let running=busy && !recovering && self.supervision;
                    let linked=running && self.tls && self.paired && self.beat.is_some_and(|t|t.elapsed()<Duration::from_secs(15));
                    let observed=running && self.audit;
                    ui_signal(ui,"Supervisión del juego",if running {"Activa"} else if busy && !recovering {"Pendiente"} else {"Sin iniciar"},if running {UI_GREEN} else {UI_MUTED});
                    ui_signal(ui,"Conexión con el servidor",if linked {"Vinculada"} else if busy && !recovering {"Por confirmar"} else {"Sin conectar"},if linked {UI_GREEN} else {UI_MUTED});
                    ui_signal(ui,"Registro de módulos",if observed {"Observado"} else if busy && !recovering {"Pendiente"} else {"Sin iniciar"},if observed {UI_BLUE} else {UI_MUTED});
                    ui.add_space(4.0);
                    ui.label(RichText::new("El estado de esta sesión no reemplaza la autorización del servidor.").size(12.0).color(UI_MUTED));
                });
                ui.add_space(10.0);
                if !busy {
                    if self.selected_backup()==Some(Backup::Pending) || (self.fault && self.selected_backup()==Some(Backup::Auto)){
                        ui.add_enabled_ui(!self.confirm_recovery,|ui|{
                            if ui.add_sized([ui.available_width(),46.0],egui::Button::new(ui_bold("Recuperar sesión",15.0))).clicked(){self.confirm_recovery=true;self.recovery_confirmed=false;self.settings=false;}
                        });
                    } else {
                        ui.add_enabled_ui(matches!(self.selected_backup(),Some(Backup::Clear|Backup::Auto)) && !self.confirm_recovery,|ui|{
                            if ui.add_sized([ui.available_width(),50.0],egui::Button::new(ui_bold("Jugar Counter-Strike",16.0).color(Color32::WHITE)).fill(UI_PRIMARY)).clicked(){self.start();}
                        });
                    }
                } else if !recovering {
                    ui.add_enabled_ui(!self.worker.as_ref().is_some_and(|w|w.stopping),|ui|{
                        if ui.add_sized([ui.available_width(),46.0],egui::Button::new(ui_bold("Finalizar sesión",15.0))).clicked(){self.confirm_stop=true;}
                    });
                }
                if self.confirm_recovery && !busy {
                    ui.add_space(8.0);
                    ui.label("Se restaurarán los registros originales de la versión seleccionada. No se borrarán los nuevos registros.");
                    ui.checkbox(&mut self.recovery_confirmed,"Confirmo que cerré Counter-Strike y no hay un inicio pendiente de Steam.");
                    ui.horizontal(|ui|{
                        if ui.add_enabled(self.recovery_confirmed,egui::Button::new("Restaurar")).clicked(){self.recover();}
                        if ui.button("Cancelar").clicked(){self.confirm_recovery=false;self.recovery_confirmed=false;}
                    });
                }
                if self.confirm_stop && busy && !recovering {
                    ui.add_space(8.0);ui.label("Al finalizar la sesión se cerrará Counter-Strike. ¿Querés continuar?");
                    ui.horizontal(|ui|{
                        if ui.button("Confirmar").clicked(){if let Some(w)=self.worker.as_mut(){w.stop();}self.confirm_stop=false;self.note.clear();}
                        if ui.button("Cancelar").clicked(){self.confirm_stop=false;self.close_after=false;}
                    });
                }
                if !self.note.is_empty() && !busy {ui.add_space(8.0);ui.label(&self.note);}
                ui.add_space(12.0);
                ui.horizontal(|ui|{
                    ui.hyperlink_to("play.fronchguard.net.ar", "https://play.fronchguard.net.ar/");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{
                        if ui.add_enabled(!busy && !self.confirm_recovery,egui::Button::new(ui_bold(if self.settings {"Cerrar configuración"} else {"Configuración"},13.0)).min_size(Vec2::new(120.0,32.0))).clicked(){self.settings=!self.settings;}
                    });
                });
                if self.settings && !busy && !self.confirm_recovery {
                    ui.separator();ui.label(RichText::new("Instalaciones de Counter-Strike").strong().color(UI_TEXT));
                    ui.label(RichText::new("Las rutas se aplican a esta sesión.").size(12.0).color(UI_MUTED));
                    ui.label("Steam");ui.add(egui::TextEdit::singleline(&mut self.paths[0]).desired_width(f32::INFINITY));
                    ui.label("GoldClient (No-Steam)");ui.add(egui::TextEdit::singleline(&mut self.paths[1]).desired_width(f32::INFINITY));
                    if ui.button("Restablecer rutas predeterminadas").clicked(){self.paths=[STEAM.into(),GOLD.into()];}
                }
              });
            });
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test] fn platform_labels_centered_and_contained() {
            let ctx=egui::Context::default();
            ui_theme(&ctx);
            let _=ctx.run(egui::RawInput::default(),|ctx|{
                egui::CentralPanel::default().show(ctx,|ui|{
                    for width in [220.0,284.0] {
                        for (name,subtitle) in [("STEAM","Counter-Strike 1.6"),("GOLDCLIENT","Counter-Strike 1.6 · No-Steam")] {
                            for selected in [false,true] {
                                let card=egui::Rect::from_min_size(egui::pos2(100.0,100.0),Vec2::new(width,78.0));
                                let (title,caption)=platform_text(ui.painter(),card,name,subtitle,selected);
                                for text in [title,caption] {
                                    assert!((text.center().x-card.center().x).abs()<1.0);
                                    assert!(card.contains(text.min) && card.contains(text.max));
                                }
                                assert!(title.max.y<=caption.min.y+1.0);
                            }
                        }
                    }
                });
            });
        }
        #[test] fn no_profile_selected_at_start() { let g=Gui::new(PathBuf::from("."));assert!(g.steam.is_none());assert!(g.worker.is_none()); }
        #[test] fn d3_pending_is_not_authorized(){
            let mut g=Gui::new(PathBuf::from("."));
            for line in ["GAME SUPERVISED: pid=10","AUTHENTICATED (mTLS)","FG D3 PENDING"]{g.line(line);}
            assert!(!g.paired && !g.was_active);
            g.line("FG D3 DENIED Windows KMCI,DRIVERS");
            assert!(g.fault && !g.paired && g.note.contains("KMCI") && g.note.contains("DRIVERS"));
        }
        #[test] fn a6_new_tls_never_inherits_the_previous_binding(){
            let mut g=Gui::new(PathBuf::from("."));
            for msg in ["GAME SUPERVISED: pid=10","AUTHENTICATED (mTLS)","GAME PAIR accepted","HEARTBEAT ACK seq=1","MODULE SIGNATURES sample=1"] {g.line(msg);}
            assert!(g.paired && g.audit && g.beat.is_some());
            g.line("AUTHENTICATED (mTLS)");
            assert!(g.tls && !g.paired && !g.audit && g.beat.is_none());
            g.line("SUPERVISION LOST: Worker policy no longer confirmed");
            assert!(!g.tls && g.fault && g.note.contains("protección de FronchGuard"));
        }
        #[test] fn a2_lost_identity_clears_session_status(){
            for steam in [true,false] {
                for message in ["FG A2 IDENTITY UNAVAILABLE","SUPERVISION LOST: game unavailable"] {
                    let mut g=Gui::new(PathBuf::from("."));
                    g.steam=Some(steam);
                    for line in ["GAME SUPERVISED: pid=10","AUTHENTICATED (mTLS)","GAME PAIR accepted","HEARTBEAT ACK seq=1"] {g.line(line);}
                    assert!(g.was_active);
                    g.line(message);
                    assert!(g.fault && !g.tls && !g.paired && !g.was_active && !g.supervision && g.beat.is_none());
                    assert!(g.note.contains("No es una sanción"));
                }
            }
        }
        #[test] fn pair_is_not_tls_or_game_integrity() { let mut g=Gui::new(PathBuf::from("."));g.line("GAME PAIR accepted; wait for AMXX authorization");assert!(g.paired);assert!(!g.tls);assert!(!g.supervision); }
        #[test] fn auth_loss_resets_pair_and_heartbeat() { let mut g=Gui::new(PathBuf::from("."));g.line("AUTHENTICATED (mTLS; NOT game integrity)");g.line("GAME PAIR accepted; wait for AMXX authorization");g.line("HEARTBEAT ACK seq=1");g.line("AUTH lost: disconnected");assert!(!g.tls && !g.paired && g.beat.is_none()); }
        #[test] fn ordinary_cleanup_states() { let mut g=Gui::new(PathBuf::from("."));g.line("GAME SUPERVISED: pid=10");g.line("MODULE SIGNATURES sample=1");assert!(g.supervision && g.audit);g.line("MODULE LAB ENDED");g.line("LOG SESSION RESTORED; original console logs returned");g.line("GAME SUPERVISION ENDED; session released");assert!(!g.supervision && !g.audit && g.restored); }
        #[test] fn initial_status_is_ready() {let g=Gui::new(PathBuf::from("."));assert_eq!(g.status().0,"Elegí tu versión");assert!(!g.settings);}
        #[test] fn selected_ready_does_not_imply_server_authorization() {
            let mut g=Gui::new(PathBuf::from("."));
            g.steam=Some(true);g.backups[0]=Backup::Clear;
            assert_eq!(g.status().0,"Listo para iniciar");
            assert!(!g.tls && !g.paired && !g.was_active);
        }
        #[test] fn pair_alone_cannot_show_active() {let mut g=Gui::new(PathBuf::from("."));g.line("GAME PAIR accepted; wait for AMXX authorization");assert_ne!(g.status().0,"FronchGuard activo");assert!(!g.was_active);}
        #[test] fn recovery_survives_selection_state() {let mut g=Gui::new(PathBuf::from("."));g.line("LOG BACKUP PRESERVED; use --recover-logs");g.steam=Some(true);assert!(g.recovery && g.fault);assert_eq!(g.status().0,"Recuperación pendiente");}
        #[test] fn active_requires_recent_heartbeat_and_pair() {
            let mut g=Gui::new(PathBuf::from("."));
            g.line("GAME SUPERVISED: pid=10");g.line("AUTHENTICATED (mTLS; NOT game integrity)");g.line("HEARTBEAT ACK seq=1");
            assert_eq!(g.status_for(true,false).0,"Conectando");
            g.line("GAME PAIR accepted; wait for AMXX authorization");g.line("HEARTBEAT ACK seq=2");
            assert_eq!(g.status_for(true,false).0,"FronchGuard activo");
            g.beat=std::time::Instant::now().checked_sub(Duration::from_secs(16));
            assert_eq!(g.status_for(true,false).0,"Conexión interrumpida");
            g.line("AUTH lost: disconnected");assert_eq!(g.status_for(true,false).0,"Conexión interrumpida");
            assert_eq!(g.status_for(true,true).0,"Finalizando sesión");
        }
        #[test] fn successful_recovery_returns_to_ready(){
            let mut g=Gui::new(PathBuf::from("."));g.steam=Some(false);g.backups[1]=Backup::Clear;g.recovery=true;g.fault=true;
            g.finish_recovery(true);assert!(!g.fault && !g.recovery && g.restored);assert_eq!(g.status().0,"Listo para iniciar");
        }
        #[test] fn success_with_pending_backup_is_not_ready(){
            let mut g=Gui::new(PathBuf::from("."));g.steam=Some(false);g.backups[1]=Backup::Pending;g.recovery=true;
            g.finish_recovery(true);assert!(g.fault && !g.restored);assert_eq!(g.status().0,"Recuperación pendiente");
        }
        #[test] fn failed_recovery_does_not_clear_fault(){
            let mut g=Gui::new(PathBuf::from("."));g.steam=Some(true);g.backups[0]=Backup::Clear;
            g.finish_recovery(false);assert!(g.fault);assert_eq!(g.status().0,"Error de funcionamiento");
        }
        #[test] fn per_profile_pending_state(){
            let mut g=Gui::new(PathBuf::from("."));g.backups=[Backup::Clear,Backup::Pending];
            assert_eq!(g.status().0,"Recuperación pendiente");g.steam=Some(true);assert_eq!(g.selected_backup(),Some(Backup::Clear));
            g.steam=Some(false);assert_eq!(g.selected_backup(),Some(Backup::Pending));
        }
        #[test] fn recovery_without_confirmation_is_noop(){
            let mut g=Gui::new(PathBuf::from("."));g.steam=Some(false);g.confirm_recovery=true;g.recovery_confirmed=false;g.recover();assert!(g.worker.is_none());
        }
        #[test] fn inspect_pending_directory_and_refuse_wrong_type(){
            let p=std::env::temp_dir().join(format!("fg-gui-backup-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
            std::fs::create_dir(&p).unwrap();let exe=p.join("hl.exe");std::fs::write(&exe,b"fixture only").unwrap();let path=exe.to_str().unwrap();
            assert_eq!(backup_status(path),Backup::Clear);let pending=p.join(".fronchguard-log-session");std::fs::create_dir(&pending).unwrap();assert_eq!(backup_status(path),Backup::Pending);
            std::fs::remove_dir(&pending).unwrap();std::fs::write(&pending,b"fixture").unwrap();assert_eq!(backup_status(path),Backup::Unsafe);std::fs::remove_dir_all(&p).unwrap();
        }
        #[test] fn worker_failure_does_not_show_ready() {let mut g=Gui::new(PathBuf::from("."));g.line("SESSION error: private details");assert_eq!(g.status().0,"Error de funcionamiento");assert!(!g.note.contains("private details"));}
    }
    pub fn run()->eframe::Result<()> {
        let root=std::env::current_exe().ok().and_then(|p|p.parent().map(Path::to_path_buf)).unwrap_or_else(||PathBuf::from("."));
        let options=eframe::NativeOptions{viewport:egui::ViewportBuilder::default().with_icon(eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/fg1-blue.png")).expect("Vector 01")).with_inner_size(Vec2::new(620.0,720.0)).with_min_inner_size(Vec2::new(500.0,550.0)),..Default::default()};
        eframe::run_native("FronchGuard",options,Box::new(move |cc|{ui_theme(&cc.egui_ctx);Ok(Box::new(Gui::new(root)))}))
    }
}
#[cfg(windows)]
fn main()->eframe::Result<()> {win::run()}
