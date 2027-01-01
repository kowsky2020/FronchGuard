//! Player UI for the public build. The lab client has a separate entry point.
use super::*;
use egui::{Color32, RichText, Stroke, Ui, vec2};

const BG: Color32 = Color32::from_rgb(6, 10, 16);
const SURFACE: Color32 = Color32::from_rgb(11, 17, 28);
const LINE: Color32 = Color32::from_rgb(54, 76, 102);
const TEXT: Color32 = Color32::from_rgb(236, 244, 255);
const MUTED: Color32 = Color32::from_rgb(169, 191, 215);
const ACCENT: Color32 = Color32::from_rgb(91, 169, 255);
const BLUE: Color32 = Color32::from_rgb(26, 100, 213);
const READY: Color32 = Color32::from_rgb(86, 207, 157);
const NOTICE: Color32 = Color32::from_rgb(244, 190, 111);
const CARD: Color32 = Color32::from_rgb(16, 25, 39);
const PORTAL: &str = "https://play.fronchguard.net.ar/central/";

fn display(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Name("Barlow".into()))
}
pub(crate) fn theme(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "barlow".into(),
        egui::FontData::from_static(include_bytes!("../assets/BarlowCondensed-ExtraBold.ttf"))
            .into(),
    );
    let mut fallback = fonts.families[&egui::FontFamily::Proportional].clone();
    fallback.insert(0, "barlow".into());
    fonts.families.insert(display(16.).family, fallback);
    ctx.set_fonts(fonts);
    let mut v = egui::Visuals::dark();
    v.extreme_bg_color = BG;
    v.panel_fill = SURFACE;
    v.override_text_color = Some(TEXT);
    v.widgets.inactive.bg_fill = CARD;
    v.widgets.hovered.bg_fill = Color32::from_rgb(27, 43, 64);
    v.widgets.active.bg_fill = Color32::from_rgb(36, 61, 92);
    v.widgets.inactive.fg_stroke.color = TEXT;
    v.widgets.hovered.fg_stroke.color = TEXT;
    v.hyperlink_color = ACCENT;
    v.selection.bg_fill = Color32::from_rgb(36, 85, 143);
    v.selection.stroke = Stroke::new(1_f32, ACCENT);
    v.widgets.inactive.bg_stroke = Stroke::new(1_f32, LINE);
    v.widgets.hovered.bg_stroke = Stroke::new(1_f32, ACCENT);
    v.widgets.active.bg_stroke = Stroke::new(2_f32, ACCENT);
    ctx.set_visuals(v);
}

fn brand(ui: &mut Ui) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(vec2(40., 37.), egui::Sense::hover());
        let point = |x: f32, y: f32| r.min + vec2(x, y) * 0.59;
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
                .add(egui::Shape::convex_polygon(path, ACCENT, Stroke::NONE));
        }
        ui.label(
            RichText::new("FRONCHGUARD")
                .font(display(28.))
                .italics()
                .color(TEXT),
        );
    });
}
fn art(ctx: &egui::Context, scene: &mut Option<egui::TextureHandle>, width: f32) {
    let texture = scene.get_or_insert_with(|| {
        let image = image::load_from_memory(include_bytes!("../assets/hero.png"))
            .expect("D409 artwork")
            .into_rgba8();
        let color = egui::ColorImage::from_rgba_unmultiplied(
            [image.width() as usize, image.height() as usize],
            image.as_raw(),
        );
        ctx.load_texture("Vector409", color, egui::TextureOptions::LINEAR)
    });
    egui::SidePanel::left("vector409")
        .resizable(false)
        .exact_width(width)
        .frame(egui::Frame::new().fill(BG))
        .show(ctx, |ui| {
            let r = ui.max_rect();
            let ratio = r.aspect_ratio() / (texture.size_vec2().x / texture.size_vec2().y);
            let span = vec2(ratio.min(1.), (1. / ratio).min(1.));
            let uv = egui::Rect::from_min_size(
                egui::pos2((1. - span.x) * 0.82, (1. - span.y) * 0.3),
                span,
            );
            ui.painter().image(texture.id(), r, uv, Color32::WHITE);
            let mut mesh = egui::Mesh::default();
            for (y, alpha) in [(0., 192), (0.26, 0), (0.57, 0), (1., 248)] {
                for x in [0., 1.] {
                    mesh.colored_vertex(
                        r.lerp_inside(vec2(x, y)),
                        Color32::from_black_alpha(alpha),
                    );
                }
            }
            for i in [0, 2, 4] {
                mesh.add_triangle(i, i + 1, i + 2);
                mesh.add_triangle(i + 1, i + 3, i + 2);
            }
            ui.painter().add(mesh);
            ui.add_space(28.);
            ui.horizontal(|ui| {
                ui.add_space(24.);
                brand(ui);
            });
            ui.painter().text(
                r.left_bottom() + vec2(30., -30.),
                egui::Align2::LEFT_BOTTOM,
                "COUNTER-STRIKE 1.6",
                display(22.),
                TEXT,
            );
        });
}

fn field(ui: &mut Ui, label: &str, value: &mut String, secret: bool) -> egui::Response {
    if !label.is_empty() {
        ui.label(RichText::new(label).size(14.).color(TEXT));
    }
    ui.add(
        egui::TextEdit::singleline(value)
            .id_salt(if label.is_empty() { "password" } else { label })
            .password(secret)
            .desired_width(f32::INFINITY)
            .margin(egui::Margin::symmetric(12, 10))
            .font(egui::FontId::proportional(16.)),
    )
}

fn action(ui: &mut Ui, text: &str) -> bool {
    ui.add_sized(
        [ui.available_width(), 50.],
        egui::Button::new(RichText::new(text).strong().size(16.).color(Color32::WHITE))
            .fill(BLUE)
            .corner_radius(5),
    )
    .clicked()
}

fn title(ui: &mut Ui, name: &str) {
    ui.label(
        RichText::new(name)
            .font(display(if ui.available_width() < 350. {
                32.
            } else {
                40.
            }))
            .color(TEXT),
    );
    ui.add_space(7.);
}

fn note(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(14.).color(MUTED));
}

fn panel(ui: &mut Ui, heading: &str, text: &str, accent: Color32) {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1., LINE))
        .corner_radius(7)
        .inner_margin(egui::Margin::same(13))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(heading).size(16.).strong().color(accent));
            ui.label(RichText::new(text).size(14.).color(TEXT));
        });
}

// Only translate known errors for display. Authentication decisions and raw
// server replies remain unchanged. Do not expose request paths or secrets.
fn public_error(raw: &str, signed_in: bool, has_ticket: bool) -> (&'static str, &'static str) {
    if raw == "Solicitud rechazada. HTTP 403. Operacion: /central/d17/h7resume" {
        ("No se pudo renovar la sesión guardada", "Puede haber vencido o sido revocada. Iniciá sesión nuevamente con tu contraseña y código de verificación.")
    } else if raw.contains("HTTP 403") || raw.starts_with("Central rechazó") {
        if signed_in {
            ("Solicitud no autorizada", "Revisá la vinculación de este equipo con tu cuenta. Si el problema continúa, contactá con soporte.")
        } else if has_ticket {
            ("No pudimos confirmar el acceso", "Revisá el código y su vigencia o volvé a iniciar sesión.")
        } else {
            ("No pudimos iniciar sesión", "Revisá tus datos y la vinculación de este equipo. Si el problema continúa, contactá con soporte.")
        }
    } else if raw.starts_with("No pudimos confirmar el ingreso") {
        ("Código no válido", "Revisá los 8 dígitos y su vigencia. Si venció, volvé a iniciar sesión.")
    } else if raw.starts_with("Central no está disponible") || raw.starts_with("Servicio de altas no disponible") || raw.starts_with("Central está preparando") {
        ("Conexión no disponible", "Revisá tu conexión a Internet y volvé a intentar en unos minutos.")
    } else if raw.starts_with("Central todavía no habilitó el acceso") {
        ("Acceso al juego no disponible", "El acceso todavía no está habilitado. Volvé a intentar más tarde.")
    } else if raw.starts_with("Ruta vencida o reloj incorrecto") {
        ("Revisá la fecha y la hora", "Comprobá que Windows tenga la fecha y hora correctas. Si continúa, contactá con soporte.")
    } else if raw.starts_with("Firma de Central inválida") || raw.starts_with("Archivo modificado") || raw.starts_with("Descarga inválida") || raw.starts_with("Paquete anterior alterado") || raw.starts_with("Contenido inválido") {
        ("No se pudo verificar FronchGuard", "Descargá la versión oficial desde el portal o contactá con soporte.")
    } else if raw.starts_with("El TPM no coincide") || raw.starts_with("Certificado inactivo") || raw.starts_with("Alta incompleta") {
        ("No se pudo verificar el equipo", "Revisá la vinculación de tu dispositivo con la cuenta. Si necesitás ayuda, contactá con soporte.")
    } else if raw.starts_with("El Worker rechazó") {
        ("No se completó la comprobación", "Revisá los requisitos de seguridad de Windows. Consultá los detalles si necesitás ayuda.")
    } else if raw.starts_with("Otra ventana está preparando") || raw.starts_with("Cerrá la versión anterior") {
        ("FronchGuard ya está abierto", "Cerrá las otras ventanas de FronchGuard y volvé a intentar.")
    } else if signed_in {
        ("No pudimos completar la solicitud", "Volvé a intentar. Si el problema continúa, contactá con soporte.")
    } else if has_ticket {
        ("No pudimos confirmar el acceso", "Volvé a intentar con el código vigente o regresá al inicio de sesión.")
    } else {
        ("No pudimos conectar con tu cuenta", "Revisá tu conexión e intentá ingresar nuevamente.")
    }
}

fn enter(ui: &Ui, last: &egui::Response) -> bool {
    last.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

impl Launcher {
    fn submit_public(&mut self) {
        if self.pending.is_some() {
            return;
        }
        let problem = if self.email.trim().is_empty() {
            "Ingresá tu usuario o correo electrónico."
        } else if !(15..=128).contains(&self.password.chars().count()) {
            "La contraseña debe tener entre 15 y 128 caracteres."
        } else if self.mode == 2 && !valid(&self.recovery, 64) {
            "Ingresá el código de recuperación que guardaste al crear la cuenta."
        } else {
            ""
        };
        if problem.is_empty() {
            self.login()
        } else {
            self.message = problem.into();
            self.message_error = true;
        }
    }

    fn credentials(&mut self, ui: &mut Ui) {
        if !self.saved_refresh.is_empty() {
            title(ui,"Cuenta guardada");
            ui.label(&self.email);
            note(ui,"Si la sesión sigue vigente, podés ingresar sin contraseña ni código.");
            if self.message_error {note(ui,"Si no se puede renovar, ingresá con contraseña y un nuevo código.");}
            if action(ui,"Reintentar inicio automático") {self.resume_saved(true);}
            if ui.link("Ingresar con contraseña").clicked() {self.forget_account(false);}
            if ui.link("Cambiar de cuenta").clicked() {self.forget_account(true);}
            return;
        }
        let recover = self.mode == 2;
        title(
            ui,
            if recover {
                "Recuperar contraseña"
            } else {
                "Iniciar sesión"
            },
        );
        if recover {
            note(ui, "Usá tu correo y el código de recuperación de tu cuenta.");
        }
        field(
            ui,
            if recover {
                "Correo electrónico"
            } else {
                "Usuario o correo electrónico"
            },
            &mut self.email,
            false,
        );
        let row = ui
            .horizontal(|ui| {
                ui.label(
                    RichText::new(if recover {
                        "Nueva contraseña"
                    } else {
                        "Contraseña"
                    })
                    .size(14.)
                    .color(TEXT),
                );
                let r = ui.available_rect_before_wrap();
                egui::Rect::from_min_size(egui::pos2(r.right() - 126., r.top()), vec2(126., 19.))
            })
            .inner;
        // Keep the editor protected, even while the reveal control is held.
        let mut last = field(ui, "", &mut self.password, true);
        let mut overlay = ui.new_child(egui::UiBuilder::new().max_rect(row));
        let reveal = overlay.add_sized(
            row.size(),
            egui::Button::new(RichText::new("Mantener para ver").size(13.).color(ACCENT))
                .frame(false),
        );
        let held = reveal.is_pointer_button_down_on()
            || (reveal.has_focus() && ui.input(|i| i.key_down(egui::Key::Space)));
        if held && ui.input(|i| i.focused) {
            let rect = last.rect.shrink(2.);
            let painter = ui.painter().with_clip_rect(ui.clip_rect().intersect(rect));
            painter.rect_filled(rect, 2., BG);
            painter.text(
                rect.left_center() + vec2(10., 0.),
                egui::Align2::LEFT_CENTER,
                self.password.as_str(),
                egui::FontId::proportional(16.),
                TEXT,
            );
        }
        debug_assert!(ui.next_widget_position().y >= last.rect.bottom());
        if recover {
            last = field(ui, "Código de recuperación", &mut self.recovery, true);
        }
        if !recover {
            if ui.add_enabled(self.store.is_some(),egui::Checkbox::new(&mut self.remember_account,"Recordar mi cuenta")).changed() && !self.remember_account {
                self.keep_session=false;
                // Removing a stored identifier is effective immediately.
                if let Some(store)=&self.store {
                    if store.clear().is_err() {self.remember_notice="No pudimos borrar las preferencias en Windows.".into();}
                }
            }
            if ui.add_enabled(self.store.is_some(),egui::Checkbox::new(&mut self.keep_session,"Mantener sesión iniciada")).changed() && self.keep_session {
                self.remember_account=true;
            }
            if self.keep_session {note(ui,"Usalo solo en tu equipo personal. No guardamos tu contraseña.");}
        }
        ui.add_space(8.);
        if action(
            ui,
            if recover {
                "Enviar código"
            } else {
                "Ingresar"
            },
        ) || enter(ui, &last)
        {
            self.submit_public();
            return;
        }
        ui.add_space(4.);
        if recover {
            if ui.link("Volver a iniciar sesión").clicked() {
                self.reset_form()
            }
        } else {
            ui.horizontal_wrapped(|ui| {
                if ui.link("Olvidé mi contraseña").clicked() {
                    self.password.zeroize();
                    self.message.clear();
                    self.mode = 2;
                }
                ui.separator();
                ui.hyperlink_to("Crear cuenta", PORTAL);
                if self.remember_account && ui.link("Cambiar de cuenta").clicked() {self.forget_account(true);}
            });
        }
    }

    fn verify_email(&mut self, ui: &mut Ui) {
        title(ui, "Verificá tu correo");
        note(ui, "Si los datos son correctos, recibirás un código de 8 dígitos por correo. Vence en 5 minutos.");
        ui.add_space(5.);
        let last = field(ui, "Código de acceso", &mut self.code, true);
        if action(ui, "Confirmar código") || enter(ui, &last) {
            if self.code.len() != 8 || !self.code.bytes().all(|x| x.is_ascii_digit()) {
                self.message = "Ingresá los 8 dígitos del correo.".into();
                self.message_error = true;
                return;
            }
            let code = std::mem::take(&mut self.code);
            let ticket = self.ticket.clone();
            self.fresh_h7=self.keep_session && self.store.is_some() && self.mode==0;
            let op=if self.fresh_h7 {"h7finish"} else {"finish"};
            self.start(move || account(&request(op, &ticket, &code)?));
            return;
        }
        if ui.link("Volver a iniciar sesión").clicked() {
            self.reset_form()
        }
    }

    fn signed_in(&mut self, ui: &mut Ui) {
        if !self.recovery.is_empty() {
            title(ui, "Código de recuperación");
            note(ui, "Guardá este código en un lugar seguro. Lo necesitás para recuperar tu cuenta. No lo compartas.");
            ui.monospace(self.recovery.as_str());
            if action(ui, "Ya lo guardé") {
                self.recovery.zeroize();
                self.prepare_account();
            }
            return;
        }
        if self.game_ready {
            title(ui, "Sesión iniciada");
            panel(ui, "Equipo preparado", "Elegí Steam o GoldClient en el selector para empezar a jugar.", READY);
            note(ui, "Mantené FronchGuard abierto mientras jugás.");
        } else {
            title(ui, "Sesión iniciada");
            note(ui, "Todavía falta preparar este equipo para jugar.");
            if action(ui, "Reintentar") {
                self.prepare_account();
                return;
            }
        }
        ui.collapsing("Seguridad del equipo", |ui| {
            note(ui, if self.game_ready { "Revisá los requisitos de seguridad en el selector de juego." } else { "Todavía no se completó la comprobación del equipo." });
            note(ui, "El servidor confirma el acceso a cada partida.");
        });
        ui.collapsing("Sanciones y apelaciones", |ui| {
            if ui.link("Consultar sanciones").clicked() {
                let s = self.session.clone();
                self.start(move || Ok(Step::Message(request("cases", &s, "-")?.to_string())));
                return;
            }
            field(ui, "ID del caso", &mut self.reference, false);
            field(ui, "Motivo de la apelación", &mut self.appeal, false);
            if ui.button("Enviar apelación").clicked() {
                let s = self.session.clone();
                let body = format!("{}\n{}", self.reference, self.appeal);
                self.start(move || {
                    request("appeal", &s, &body)?;
                    Ok(Step::Message("Recibimos tu apelación.".into()))
                });
            }
        });
        if !self.saved_refresh.is_empty() && self.refresh_at.is_none() {
            if ui.link("Renovar acceso guardado").clicked() {self.resume_saved(false);return;}
        }
        ui.horizontal(|ui| {
            if ui.link("Cerrar sesión").clicked() {
                self.forget_account(false);
            } else if ui.link("Cambiar de cuenta").clicked() {
                self.forget_account(true);
            }
        });
    }

    fn public_view(&mut self, ctx: &egui::Context) {
        let width = ctx.screen_rect().width();
        let wide = width >= 800.;
        if wide {
            art(ctx, &mut self.scene, (width * 0.47).min(650.));
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(SURFACE)).show(ctx,|ui|{
            let pad=((ui.available_width()-396.)/2.).max(21.);
            let top=((ui.available_height()-if wide{510.}else{580.})/2.).max(18.);
            egui::ScrollArea::vertical().auto_shrink([false,false]).show(ui,|ui|{
                ui.spacing_mut().item_spacing=vec2(9.,10.);
                egui::Frame::new().inner_margin(egui::Margin::symmetric(pad as i8,0)).show(ui,|ui|{
                    ui.set_width(ui.available_width());
                    ui.add_space(top);
                    if !wide{brand(ui);ui.add_space(16.);}
                    if self.pending.is_some() {
                        let (heading, message) = if !self.ticket.is_empty() {
                            ("Verificando el código", "Esperá un momento.")
                        } else if !self.session.is_empty() && !self.game_ready {
                            ("Preparando tu equipo", "Esto puede tardar unos segundos.")
                        } else {
                            ("Conectando", "Esperá un momento.")
                        };
                        title(ui, heading);
                        ui.horizontal(|ui| { ui.spinner(); note(ui, message); });
                        ctx.request_repaint_after(std::time::Duration::from_millis(120));
                    } else if !self.session.is_empty(){self.signed_in(ui)}
                    else if !self.ticket.is_empty(){self.verify_email(ui)}
                    else {self.credentials(ui)}
                    if !self.message.is_empty(){
                        ui.add_space(4.);
                        if self.message_error {
                            let raw = self.message.as_str();
                            if raw.starts_with("Ingresá ") || raw.starts_with("La contraseña debe") {
                                panel(ui, "Revisá los datos", raw, NOTICE);
                            } else {
                                let (heading, detail) = public_error(raw, !self.session.is_empty(), !self.ticket.is_empty());
                                panel(ui, heading, detail, NOTICE);
                                // Preserve local security-check evidence on demand.
                                // Only the previously exposed worker diagnostic lines.
                                if raw.starts_with("El Worker rechazó") {
                                    ui.collapsing("Detalles de la comprobación", |ui| {
                                        for line in raw.lines().filter(|l| l.starts_with("FG D3") || l.starts_with("FG-K17/1")).take(12) {
                                            ui.label(RichText::new(line).monospace().size(12.).color(MUTED));
                                        }
                                    });
                                }
                            }
                        } else {
                            if self.message.starts_with("Emisión pendiente.") {
                                panel(ui, "Comprobación pendiente", "Volvé a intentar en unos minutos.", NOTICE);
                            } else {
                                ui.label(RichText::new(&self.message).size(14.).color(TEXT));
                            }
                        }
                    }
                    if !self.remember_notice.is_empty() {
                        note(ui,&self.remember_notice);
                    }
                    let can_install = self.pending.is_none() && self.recovery.is_empty() &&
                        self.selector.as_mut().is_none_or(|child|matches!(child.try_wait(),Ok(Some(_))));
                    self.update_h8.view(ui, can_install);
                    ui.add_space(18.);
                    ui.separator();
                    ui.horizontal_wrapped(|ui|{
                        ui.label(RichText::new(concat!("Versión ", env!("CARGO_PKG_VERSION"))).size(12.).color(MUTED));
                        ui.separator();
                        ui.hyperlink_to("Portal de jugadores",PORTAL);
                    });
                    ui.add_space(20.);
                });
            });
        });
    }
}
impl eframe::App for Launcher {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.poll();
        self.tick_saved(ctx);
        self.update_h8.poll(ctx);
        self.public_view(ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn screen(app: &mut Launcher, width: f32) -> String {
        let ctx = egui::Context::default();
        theme(&ctx);
        let mut text = String::new();
        for _ in 0..2 {
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(width, 620.),
                    )),
                    ..Default::default()
                },
                |ctx| app.public_view(ctx),
            );
            text.clear();
            for item in output.shapes {
                if let egui::Shape::Text(t) = item.shape {
                    assert!(
                        t.pos.x >= 0. && t.pos.x + t.galley.size().x <= width + 1.,
                        "{:?} {:?} {width} {}",
                        t.pos,
                        t.galley.size(),
                        t.galley.text()
                    );
                    text.push_str(t.galley.text());
                    text.push('\n');
                }
            }
        }
        for label in [
            "D409",
            "CANDIDATO",
            "Research Edition",
            "beta local",
            "perfil TPM",
            "Vincular cuenta",
            "Instalar y comprobar",
            "Jugar con este equipo",
            "secreto-sintetico",
            "12345678",
        ] {
            assert!(!text.contains(label));
        }
        text
    }
    #[test]
    fn official_login_states() {
        for width in [390., 468., 1000.] {
            let mut app = Launcher::default();
            app.password.push_str("secreto-sintetico");
            let form = screen(&mut app, width);
            for label in [
                "Iniciar sesión",
                "Ingresar",
                "Crear cuenta",
                "Olvidé mi contraseña",
            ] {
                assert!(form.contains(label), "{form}");
            }
            app.mode = 2;
            assert!(screen(&mut app, width).contains("Código de recuperación"));
            app.ticket.push_str(&"a".repeat(64));
            app.code.push_str("12345678");
            let code = screen(&mut app, width);
            assert!(code.contains("Confirmar código") && !code.contains("Ingresar"));
            app.ticket.zeroize();
            app.session.push_str(&"b".repeat(64));
            assert!(screen(&mut app, width).contains("Reintentar"));
            app.game_ready = true;
            let ready = screen(&mut app, width);
            assert!(ready.contains("Equipo preparado"));
            assert!(!ready.contains("Copiar comando") && !ready.contains("49946"));
        }
    }
    #[test]
    fn rejection_is_safe_and_does_not_start_a_session() {
        let mut app = Launcher::default();
        app.message = "Solicitud rechazada. HTTP 403. Operacion: /central/d17/begin".into();
        app.message_error = true;
        let text = screen(&mut app, 390.);
        assert!(text.contains("No pudimos iniciar sesión"));
        assert!(!text.contains("/central/d17/"));
        assert!(app.pending.is_none() && app.session.is_empty() && !app.game_ready);
    }
    #[test]
    fn public_errors_are_contextual_and_do_not_expose_routes() {
        let raw = "Solicitud rechazada. HTTP 403. Operacion: /central/d17/begin";
        for (signed_in, ticket, expected) in [
            (false, false, "No pudimos iniciar sesión"),
            (true, false, "Solicitud no autorizada"),
            (false, true, "No pudimos confirmar el acceso"),
        ] {
            let (heading, detail) = public_error(raw, signed_in, ticket);
            assert_eq!(heading, expected);
            assert!(!detail.contains("/central/d17/"));
        }
        assert_eq!(public_error("El Worker rechazó la comprobación.", true, false).0,
                   "No se completó la comprobación");
        assert_eq!(public_error("Central todavía no habilitó el acceso al juego.", false, false).0,
                   "Acceso al juego no disponible");
    }
    #[test]
    fn saved_session_rejection_has_its_own_message() {
        let raw = "Solicitud rechazada. HTTP 403. Operacion: /central/d17/h7resume";
        for signed_in in [false, true] {
            let (heading, detail) = public_error(raw, signed_in, false);
            assert_eq!(heading, "No se pudo renovar la sesión guardada");
            assert!(!detail.contains("/central/d17/"));
        }
    }
    #[test]
    fn polished_ready_state_does_not_claim_server_authorization() {
        let mut app = Launcher::default();
        app.session.push_str(&"b".repeat(64));
        app.game_ready = true;
        let text = screen(&mut app, 1000.);
        assert!(text.contains("Equipo preparado"));
        assert!(text.contains("Steam o GoldClient"));
        assert!(!text.contains("Jugador autorizado"));
        assert!(!text.contains("CERO ATAJOS"));
    }
    #[test]
    fn pending_and_incomplete_recovery_never_authorize() {
        let mut app = Launcher::default();
        app.mode = 2;
        app.email = "demo@example.invalid".into();
        app.password.push_str("secreto-sintetico");
        app.submit_public();
        assert!(app.pending.is_none() && app.message.contains("recuperación"));
        let (_tx, rx) = std::sync::mpsc::channel();
        app.pending = Some(rx);
        let text = screen(&mut app, 390.);
        assert!(text.contains("Conectando") && !text.contains("Ingresar") && !app.game_ready);
    }
    #[test]
    fn vector_is_embedded() {
        let icon =
            eframe::icon_data::from_png_bytes(include_bytes!("../assets/fg1-blue.png")).unwrap();
        assert_eq!((icon.width, icon.height), (512, 512));
        assert!(icon.rgba.chunks_exact(4).any(|c| c == [91, 169, 255, 255]));
    }
    #[test]
    fn keyboard_login_and_secret_mask() {
        use egui::{Event, Key, Modifiers};
        let ctx = egui::Context::default();
        theme(&ctx);
        let mut app = Launcher::default();
        let frame = |app: &mut Launcher, events: Vec<Event>| {
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(1000., 632.),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| app.public_view(ctx),
            );
            for item in output.shapes {
                if let egui::Shape::Text(t) = item.shape {
                    assert!(!t.galley.text().contains("private-short"));
                }
            }
        };
        let key = |key| {
            vec![true, false]
                .into_iter()
                .map(|pressed| Event::Key {
                    key,
                    physical_key: None,
                    pressed,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                })
                .collect()
        };
        frame(&mut app, vec![]);
        frame(&mut app, vec![]);
        frame(&mut app, key(Key::Tab));
        frame(
            &mut app,
            vec![
                Event::Text("demo".into()),
                Event::Text("@".into()),
                Event::Text("example.invalid".into()),
            ],
        );
        assert_eq!(app.email, "demo@example.invalid");
        frame(&mut app, key(Key::Tab));
        frame(&mut app, vec![Event::Paste("private-short".into())]);
        assert_eq!(app.password.len(), 13);
        frame(&mut app, key(Key::Enter));
        assert!(app.message.contains("15") && app.pending.is_none());
    }
    #[test]
    fn no_local_or_legacy_login() {
        assert!(prepare("", "").is_err());
        let mut app = Launcher::default();
        app.submit_public();
        assert!(!app.message.is_empty());
        for mode in [1, 3] {
            app.mode = mode;
            app.login();
            assert!(app.pending.is_none());
        }
    }
}
