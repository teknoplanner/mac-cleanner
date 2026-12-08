mod apps;
mod clean;
mod i18n;
mod scan;
mod security;

use eframe::egui::{self, pos2, vec2, Align2, Color32, CornerRadius, FontId, Key, Margin, Modifiers, Pos2, Rect, RichText, Sense, Shape, Stroke};
use egui_phosphor::regular as icon;
use i18n::{pick, t, Lang};
use scan::{fmt_bytes, Group, Item, Progress, Risk};
use std::f32::consts::{PI, TAU};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

/// Satu aksen, sama dengan warna ikon. Merah hanya untuk aksi hapus permanen.
const ACCENT: Color32 = Color32::from_rgb(31, 160, 124);
const DANGER: Color32 = Color32::from_rgb(226, 72, 68);
const AMBER: Color32 = Color32::from_rgb(214, 145, 30);
const BLUE: Color32 = Color32::from_rgb(70, 132, 230);
/// Durasi transisi halaman (detik).
const PAGE_ANIM: f32 = 0.32;

/// Warna permukaan per tema (terang/gelap mengikuti macOS).
#[derive(Clone, Copy)]
struct Pal {
    side: Color32,
    bg: Color32,
    card: Color32,
    hover: Color32,
    border: Color32,
    text: Color32,
    weak: Color32,
    track: Color32,
}

fn pal(dark: bool) -> Pal {
    if dark {
        Pal {
            side: Color32::from_rgb(28, 29, 32),
            bg: Color32::from_rgb(20, 21, 23),
            card: Color32::from_rgb(33, 34, 37),
            hover: Color32::from_rgb(42, 44, 48),
            border: Color32::from_rgb(48, 50, 54),
            text: Color32::from_rgb(240, 240, 242),
            weak: Color32::from_rgb(150, 152, 158),
            track: Color32::from_rgb(52, 54, 58),
        }
    } else {
        Pal {
            side: Color32::from_rgb(236, 237, 240),
            bg: Color32::from_rgb(248, 248, 250),
            card: Color32::WHITE,
            hover: Color32::from_rgb(242, 244, 246),
            border: Color32::from_rgb(226, 228, 232),
            text: Color32::from_rgb(29, 29, 31),
            weak: Color32::from_rgb(110, 110, 118),
            track: Color32::from_rgb(226, 228, 232),
        }
    }
}

/// Ikon dan warna tile per kategori, supaya kategori mudah dibedakan di sidebar dan kartu.
fn group_look(g: Group) -> (&'static str, Color32) {
    match g {
        Group::Project => (icon::CODE, Color32::from_rgb(98, 102, 230)),
        Group::DevCache => (icon::STACK, ACCENT),
        Group::AppCache => (icon::APP_WINDOW, Color32::from_rgb(40, 150, 220)),
        Group::System => (icon::TRASH, Color32::from_rgb(232, 128, 40)),
        Group::Large => (icon::FILE_ARCHIVE, Color32::from_rgb(214, 76, 120)),
        Group::AppData => (icon::DATABASE, Color32::from_rgb(130, 132, 140)),
        Group::Security => (icon::SHIELD_CHECKERED, Color32::from_rgb(220, 64, 80)),
        Group::Apps => (icon::PACKAGE, Color32::from_rgb(20, 150, 170)),
    }
}

fn risk_look(r: Risk) -> (&'static str, &'static str, Color32) {
    match r {
        Risk::Safe => (icon::CHECK_CIRCLE, t("Aman", "Safe"), ACCENT),
        Risk::Redownload => (icon::ARROWS_CLOCKWISE, t("Download ulang", "Re-download"), BLUE),
        Risk::Review => (icon::WARNING, t("Periksa dulu", "Review first"), AMBER),
        Risk::Info => (icon::INFO, "Info", Color32::GRAY),
        Risk::Threat => (icon::SHIELD_WARNING, t("Berbahaya", "Dangerous"), DANGER),
    }
}

/// Kurva ease-out kubik untuk semua animasi.
fn ease(x: f32) -> f32 {
    1.0 - (1.0 - x.clamp(0.0, 1.0)).powi(3)
}

enum Msg {
    Scanned(Vec<Item>),
    Cleaned(Vec<(usize, Result<(), String>)>),
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum View {
    Overview,
    Category(Group),
    Search,
}

struct App {
    items: Vec<Item>,
    progress: Arc<Progress>,
    busy: Option<&'static str>,
    rx: Option<mpsc::Receiver<Msg>>,
    confirm: Option<f64>,
    log: Vec<String>,
    log_at: f64,
    scanned: bool,
    view: View,
    view_at: f64,
    query: String,
    shot: Option<Shot>,
}

/// Mode screenshot untuk dokumentasi: MC_SHOT=file.rgba MC_VIEW=empty|overview|search|confirm|<nomor kategori>.
struct Shot {
    out: String,
    view: String,
    frames: u32,
    requested: bool,
    done: Arc<AtomicBool>,
    tour_start: Option<f64>,
    step: u8,
    scanned_at: f64,
}

fn free_space() -> (u64, u64) {
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c"/".as_ptr(), &mut s) } != 0 {
        return (0, 0);
    }
    let bs = s.f_bsize as u64;
    (s.f_bavail * bs, s.f_blocks * bs)
}

/// Tanpa Full Disk Access, macOS menolak baca folder ini.
fn has_full_disk_access() -> bool {
    std::fs::read_dir(scan::home().join("Library/Safari")).is_ok()
}

fn open(args: &[&str]) {
    let _ = Command::new("open").args(args).spawn();
}

/// Item yang bisa dicentang: punya aksi nyata dan bukan sekadar info.
fn selectable(i: &Item) -> bool {
    i.risk != Risk::Info && i.action != scan::Action::None
}

fn threats(items: &[Item]) -> (usize, usize) {
    let sec = items.iter().filter(|i| i.group == Group::Security);
    sec.fold((0, 0), |(t, r), i| (t + (i.risk == Risk::Threat) as usize, r + (i.risk == Risk::Review) as usize))
}

fn setup_style(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    // Font sistem macOS (SF Pro) kalau ada, supaya terasa native.
    if let Ok(bytes) = std::fs::read("/System/Library/Fonts/SFNS.ttf") {
        fonts.font_data.insert("sf".into(), Arc::new(egui::FontData::from_owned(bytes)));
        fonts.families.entry(egui::FontFamily::Proportional).or_default().insert(0, "sf".into());
    }
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    ctx.set_fonts(fonts);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = vec2(8.0, 6.0);
        s.spacing.button_padding = vec2(14.0, 7.0);
        s.spacing.interact_size.y = 28.0;
        s.animation_time = 0.18;
        s.text_styles.insert(egui::TextStyle::Body, FontId::proportional(14.0));
        s.text_styles.insert(egui::TextStyle::Button, FontId::proportional(14.0));
        s.text_styles.insert(egui::TextStyle::Small, FontId::proportional(12.0));
        s.text_styles.insert(egui::TextStyle::Heading, FontId::proportional(24.0));
        let p = pal(s.visuals.dark_mode);
        let v = &mut s.visuals;
        v.selection.bg_fill = ACCENT.gamma_multiply(0.5);
        v.selection.stroke = Stroke::new(1.5, ACCENT);
        v.hyperlink_color = ACCENT;
        v.panel_fill = p.bg;
        v.window_fill = p.card;
        v.window_stroke = Stroke::new(1.0, p.border);
        v.window_corner_radius = CornerRadius::same(14);
        v.override_text_color = Some(p.text);
        v.extreme_bg_color = p.card;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
        for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
            w.corner_radius = CornerRadius::same(8);
        }
        v.widgets.inactive.weak_bg_fill = p.card;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
        v.widgets.hovered.weak_bg_fill = p.hover;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.border);
    });
}

fn primary(text: impl Into<String>, color: Color32) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.into()).color(Color32::WHITE).strong().size(14.5)).fill(color).corner_radius(CornerRadius::same(10)).min_size(vec2(0.0, 38.0))
}

fn ghost(text: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.into()).size(14.5)).corner_radius(CornerRadius::same(10)).min_size(vec2(0.0, 38.0))
}

/// Tile ikon persegi membulat, gaya System Settings.
fn icon_tile(ui: &mut egui::Ui, glyph: &str, color: Color32, size: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same((size * 0.28) as u8), color.gamma_multiply(0.16));
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, glyph, FontId::proportional(size * 0.55), color);
}

/// Satu baris teks yang dipotong dengan "…" kalau lebih lebar dari `width`.
fn line(painter: &egui::Painter, pos: Pos2, text: &str, size: f32, color: Color32, width: f32) {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), FontId::proportional(size), color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width.max(10.0));
    painter.galley(pos, painter.layout_job(job), color);
}

/// Busur tebal dengan ujung bulat. Sudut dalam radian, 0 = arah jam 3, searah jarum jam.
fn arc(painter: &egui::Painter, c: Pos2, r: f32, from: f32, to: f32, width: f32, color: Color32) {
    if to - from < 0.001 {
        return;
    }
    let n = ((to - from) * r / 3.0).ceil().max(2.0) as usize;
    let pts: Vec<Pos2> = (0..=n).map(|i| from + (to - from) * i as f32 / n as f32).map(|a| c + vec2(a.cos(), a.sin()) * r).collect();
    painter.circle_filled(pts[0], width / 2.0, color);
    painter.circle_filled(*pts.last().unwrap(), width / 2.0, color);
    painter.add(Shape::line(pts, Stroke::new(width, color)));
}

/// Gauge storage: terpakai (netral), yang akan lega (aksen), sisa = kosong.
fn ring(ui: &mut egui::Ui, size: f32, used: f32, freeing: f32, p: Pal) -> Rect {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let painter = ui.painter();
    let (c, r, w) = (rect.center(), size / 2.0 - 12.0, 16.0);
    let (start, span) = (0.75 * PI, 1.5 * PI);
    arc(painter, c, r, start, start + span, w, p.track);
    let used_end = start + span * used.clamp(0.0, 1.0);
    arc(painter, c, r, start, used_end, w, p.weak.gamma_multiply(0.75));
    let free_from = used_end - span * freeing.clamp(0.0, used);
    arc(painter, c, r, free_from, used_end, w, ACCENT);
    rect
}

fn format_count(n: u64) -> String {
    let s = n.to_string();
    let sep = if i18n::lang() == Lang::En { ',' } else { '.' };
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(sep);
        }
        out.push(ch);
    }
    out
}

impl App {
    fn new(shot: Option<Shot>) -> Self {
        App { items: vec![], progress: Arc::default(), busy: None, rx: None, confirm: None, log: vec![], log_at: 0.0, scanned: false, view: View::Overview, view_at: 0.0, query: String::new(), shot }
    }

    fn now(ctx: &egui::Context) -> f64 {
        ctx.input(|i| i.time)
    }

    fn go(&mut self, ctx: &egui::Context, v: View) {
        if self.view != v {
            self.view = v;
            self.view_at = Self::now(ctx);
        }
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        let (tx, rx) = mpsc::channel();
        self.progress = Arc::default();
        let prog = self.progress.clone();
        let repaint = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(Msg::Scanned(scan::scan(&prog)));
            repaint.request_repaint();
        });
        self.rx = Some(rx);
        self.busy = Some("scan");
        self.log.clear();
    }

    fn start_clean(&mut self, ctx: &egui::Context) {
        let todo: Vec<(usize, Item)> = self.items.iter().enumerate().filter(|(_, i)| i.checked && selectable(i)).map(|(n, i)| (n, i.clone())).collect();
        let (tx, rx) = mpsc::channel();
        let prog = self.progress.clone();
        let repaint = ctx.clone();
        std::thread::spawn(move || {
            let res = todo
                .iter()
                .map(|(n, it)| {
                    *prog.phase.lock().unwrap() = pick(&it.label).to_string();
                    (*n, clean::run(it))
                })
                .collect();
            let _ = tx.send(Msg::Cleaned(res));
            repaint.request_repaint();
        });
        self.rx = Some(rx);
        self.busy = Some("clean");
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some(msg) = self.rx.as_ref().and_then(|rx| rx.try_recv().ok()) else { return };
        self.rx = None;
        self.busy = None;
        self.view_at = Self::now(ctx);
        match msg {
            Msg::Scanned(items) => {
                self.items = items;
                self.scanned = true;
            }
            Msg::Cleaned(res) => {
                let freed: u64 = res.iter().filter(|(_, r)| r.is_ok()).filter_map(|(n, _)| self.items[*n].size).sum();
                self.log = vec![i18n::bi(format!("Selesai, sekitar {} berhasil dibersihkan.", fmt_bytes(freed)), format!("Done, about {} cleaned.", fmt_bytes(freed)))];
                for (n, r) in &res {
                    if let Err(e) = r {
                        let label = &self.items[*n].label;
                        self.log.push(i18n::bi(format!("Gagal: {} ({e})", i18n::pick_in(label, Lang::Id)), format!("Failed: {} ({e})", i18n::pick_in(label, Lang::En))));
                    }
                }
                self.log_at = Self::now(ctx);
                let done: Vec<usize> = res.iter().filter(|(_, r)| r.is_ok()).map(|(n, _)| *n).collect();
                let mut i = 0;
                self.items.retain(|_| {
                    i += 1;
                    !done.contains(&(i - 1))
                });
            }
        }
    }

    fn selected(&self) -> (usize, u64) {
        self.items.iter().filter(|i| i.checked && selectable(i)).fold((0, 0), |(n, s), i| (n + 1, s + i.size.unwrap_or(0)))
    }

    /// (total, terpilih, jumlah item) per kategori.
    fn group_stats(&self, g: Group) -> (u64, u64, usize) {
        self.items.iter().filter(|i| i.group == g).fold((0, 0, 0), |(t, s, n), i| {
            let size = i.size.unwrap_or(0);
            (t + size, s + if i.checked && selectable(i) { size } else { 0 }, n + 1)
        })
    }

    /// Kategori yang punya isi, urut seperti di sidebar. Dipakai juga untuk pintasan ⌘2–⌘8.
    fn groups(&self) -> Vec<Group> {
        Group::ALL.into_iter().filter(|g| self.items.iter().any(|i| i.group == *g)).collect()
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        if self.busy.is_some() {
            return;
        }
        let cmd = |k: Key| ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, k));
        if self.confirm.is_some() {
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
                self.confirm = None;
            }
            return;
        }
        if cmd(Key::R) {
            self.start_scan(ctx);
        }
        if !self.scanned {
            return;
        }
        let nums = [Key::Num1, Key::Num2, Key::Num3, Key::Num4, Key::Num5, Key::Num6, Key::Num7, Key::Num8, Key::Num9];
        let groups = self.groups();
        for (n, k) in nums.into_iter().enumerate() {
            if cmd(k) {
                let v = if n == 0 { Some(View::Overview) } else { groups.get(n - 1).map(|g| View::Category(*g)) };
                if let Some(v) = v {
                    self.go(ctx, v);
                }
            }
        }
        if cmd(Key::F) {
            ctx.memory_mut(|m| m.request_focus(egui::Id::unique("search")));
        }
        if cmd(Key::Backspace) && self.selected().0 > 0 {
            self.confirm = Some(Self::now(ctx));
        }
        if self.view != View::Overview && (cmd(Key::OpenBracket) || ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape))) {
            self.query.clear();
            ctx.memory_mut(|m| m.surrender_focus(egui::Id::unique("search")));
            self.go(ctx, View::Overview);
        }
        // ↑/↓ pindah kategori seperti di sidebar, kecuali saat sedang mengetik.
        let mut order = vec![View::Overview];
        order.extend(groups.iter().map(|g| View::Category(*g)));
        let pos = order.iter().position(|v| *v == self.view);
        let typing = ctx.memory(|m| m.focused().is_some());
        if let (Some(pos), false) = (pos, typing) {
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown)) && pos + 1 < order.len() {
                self.go(ctx, order[pos + 1]);
            }
            if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) && pos > 0 {
                self.go(ctx, order[pos - 1]);
            }
        }
    }

    /// Area kosong di atas untuk tombol jendela macOS, sekaligus pegangan menggeser jendela.
    fn drag_strip(ui: &mut egui::Ui, h: f32) {
        let (_, resp) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::click_and_drag());
        if resp.drag_started() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }
        if resp.double_clicked() {
            let max = ui.ctx().input(|i| i.viewport().maximized.unwrap_or(false));
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Maximized(!max));
        }
    }

    fn sidebar(&mut self, ui: &mut egui::Ui, p: Pal) {
        let ctx = ui.ctx().clone();
        Self::drag_strip(ui, 40.0);
        ui.horizontal(|ui| {
            icon_tile(ui, icon::BROOM, ACCENT, 34.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(RichText::new("Mac Cleaner").size(16.0).strong());
                ui.label(RichText::new(t("Pembersih storage", "Storage cleaner")).small().color(p.weak));
            });
        });
        ui.add_space(18.0);

        // Sorotan item aktif bergeser halus ke posisi baru.
        let highlight = ui.painter().add(Shape::Noop);
        let mut target: Option<Rect> = None;
        let mut clicked: Option<View> = None;
        let current = self.view;
        let mut nav = |ui: &mut egui::Ui, view: View, glyph: &str, color: Color32, title: &str, right: String, right_color: Color32, key: usize| {
            let on = current == view;
            let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 36.0), Sense::click());
            if on {
                target = Some(rect);
            } else if resp.hovered() {
                ui.painter().rect_filled(rect, CornerRadius::same(8), p.hover);
            }
            let tile = Rect::from_center_size(pos2(rect.min.x + 20.0, rect.center().y), vec2(24.0, 24.0));
            let on_t = ui.ctx().animate_bool(resp.id.with("on"), on);
            ui.painter().rect_filled(tile, CornerRadius::same(7), color.gamma_multiply(0.16 + 0.84 * on_t));
            ui.painter().text(tile.center(), Align2::CENTER_CENTER, glyph, FontId::proportional(14.0), if on_t > 0.5 { Color32::WHITE } else { color });
            line(ui.painter(), pos2(rect.min.x + 42.0, rect.center().y - 8.5), title, 13.5, p.text, rect.width() - 110.0);
            ui.painter().text(pos2(rect.max.x - 10.0, rect.center().y), Align2::RIGHT_CENTER, right, FontId::proportional(12.0), right_color);
            if resp.on_hover_text(format!("⌘{key}")).clicked() {
                clicked = Some(view);
            }
        };
        nav(ui, View::Overview, icon::SQUARES_FOUR, ACCENT, t("Ringkasan", "Overview"), String::new(), p.weak, 1);
        if self.scanned {
            ui.add_space(10.0);
            ui.label(RichText::new(t("KATEGORI", "CATEGORIES")).size(11.0).color(p.weak));
            ui.add_space(2.0);
            let (danger, review) = threats(&self.items);
            let stats: Vec<(Group, u64)> = self.groups().into_iter().map(|g| (g, self.group_stats(g).0)).collect();
            for (n, (g, total)) in stats.into_iter().enumerate() {
                let (glyph, color) = group_look(g);
                // Keamanan menampilkan jumlah temuan, bukan ukuran.
                let (right, rc) = match g {
                    Group::Security if danger > 0 => (format!("{danger} {}", t("bahaya", if danger == 1 { "threat" } else { "threats" })), DANGER),
                    Group::Security if review > 0 => (format!("{review} {}", t("periksa", "to review")), AMBER),
                    Group::Security => (t("aman", "clear").to_string(), ACCENT),
                    _ => (fmt_bytes(total), p.weak),
                };
                nav(ui, View::Category(g), glyph, color, g.title(), right, rc, n + 2);
            }
        }
        if let Some(r) = target {
            let y = ctx.animate_value_with_time(egui::Id::unique("nav-y"), r.min.y, 0.22);
            ui.painter().set(highlight, Shape::rect_filled(Rect::from_min_size(pos2(r.min.x, y), r.size()), CornerRadius::same(8), ACCENT.gamma_multiply(0.14)));
        }
        if let Some(v) = clicked {
            self.query.clear();
            self.go(&ctx, v);
        }

        // Status disk, izin, bahasa, dan pintasan di dasar sidebar.
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.add_space(14.0);
            let keys = t("⌘1–9 pindah · ↑↓ kategori · ⌘F cari · ⌘R pindai · Esc kembali", "⌘1–9 jump · ↑↓ categories · ⌘F search · ⌘R scan · Esc back");
            ui.label(RichText::new(keys).size(10.5).color(p.weak));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(icon::GLOBE).color(p.weak));
                for (l, name) in [(Lang::Id, "Indonesia"), (Lang::En, "English")] {
                    if ui.selectable_label(i18n::lang() == l, RichText::new(name).small()).clicked() {
                        i18n::set(l);
                    }
                }
            });
            ui.add_space(10.0);
            let (free, total) = free_space();
            let used = total.saturating_sub(free);
            let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.0), Sense::hover());
            ui.painter().rect_filled(rect, CornerRadius::same(3), p.track);
            let w = if total > 0 { rect.width() * used as f32 / total as f32 } else { 0.0 };
            ui.painter().rect_filled(Rect::from_min_size(rect.min, vec2(w, 6.0)), CornerRadius::same(3), p.weak.gamma_multiply(0.75));
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{} Macintosh HD", icon::HARD_DRIVES)).small());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(format!("{} {}", fmt_bytes(free), t("kosong", "free"))).small().color(p.weak));
                });
            });
            if !has_full_disk_access() {
                ui.add_space(8.0);
                egui::Frame::new().fill(AMBER.gamma_multiply(0.12)).corner_radius(CornerRadius::same(10)).inner_margin(Margin::same(10)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    // Sidebar bagian bawah disusun bottom-up, jadi isi kartu ini ditulis dari baris terbawah.
                    if ui.link(RichText::new(t("Buka System Settings", "Open System Settings")).small()).clicked() {
                        open(&["x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"]);
                    }
                    ui.label(RichText::new(t("Trash dan sebagian folder tidak bisa dipindai.", "Trash and some folders can't be scanned.")).small().color(p.weak));
                    ui.label(RichText::new(format!("{} {}", icon::WARNING, t("Full Disk Access belum aktif", "Full Disk Access is off"))).small().strong().color(AMBER));
                });
            }
        });
    }

    /// Breadcrumb + kotak cari di atas konten.
    fn toolbar(&mut self, ui: &mut egui::Ui, p: Pal) {
        let ctx = ui.ctx().clone();
        ui.horizontal(|ui| {
            ui.set_min_height(34.0);
            let home = t("Ringkasan", "Overview");
            match self.view {
                View::Overview => {
                    ui.label(RichText::new(home).size(15.0).strong());
                }
                v => {
                    let back = ui.add(egui::Button::new(RichText::new(format!("{}  {home}", icon::CARET_LEFT)).color(p.weak)).frame(false)).on_hover_text("Esc");
                    if back.clicked() {
                        self.query.clear();
                        self.go(&ctx, View::Overview);
                    }
                    ui.label(RichText::new(icon::CARET_RIGHT).color(p.weak));
                    let title = match v {
                        View::Category(g) => g.title(),
                        _ => t("Hasil pencarian", "Search results"),
                    };
                    ui.label(RichText::new(title).size(15.0).strong());
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let hint = format!("{}  {}", icon::MAGNIFYING_GLASS, t("Cari item…   ⌘F", "Search items…   ⌘F"));
                let edit = egui::TextEdit::singleline(&mut self.query).id(egui::Id::unique("search")).hint_text(hint).desired_width(260.0).margin(Margin::symmetric(10, 7));
                if ui.add(edit).changed() {
                    let v = if self.query.trim().is_empty() { View::Overview } else { View::Search };
                    self.go(&ctx, v);
                }
            });
        });
        ui.add_space(10.0);
    }

    fn hero(&mut self, ui: &mut egui::Ui, p: Pal) {
        let ctx = ui.ctx().clone();
        let (free, total) = free_space();
        let used = total.saturating_sub(free);
        let (n_sel, sel) = self.selected();
        let frac = |b: u64| if total == 0 { 0.0 } else { b as f32 / total as f32 };
        let used_a = ctx.animate_value_with_time(egui::Id::unique("used"), frac(used), 0.9);
        let sel_a = ctx.animate_value_with_time(egui::Id::unique("sel"), frac(sel), 0.45);
        // Angka besar menghitung naik/turun bersama gauge.
        let sel_shown = (ctx.animate_value_with_time(egui::Id::unique("sel-n"), sel as f32 / 1e6, 0.6) as f64 * 1e6) as u64;
        let free_shown = (ctx.animate_value_with_time(egui::Id::unique("free-n"), free as f32 / 1e6, 0.9) as f64 * 1e6) as u64;

        egui::Frame::new().fill(p.card).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(18)).inner_margin(Margin::same(24)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let rect = ring(ui, 210.0, used_a, sel_a, p);
                let c = rect.center();
                ui.painter().text(c + vec2(0.0, -10.0), Align2::CENTER_CENTER, fmt_bytes(free_shown), FontId::proportional(30.0), p.text);
                ui.painter().text(c + vec2(0.0, 18.0), Align2::CENTER_CENTER, format!("{} {}", t("kosong dari", "free of"), fmt_bytes(total)), FontId::proportional(12.5), p.weak);
                ui.add_space(28.0);
                ui.vertical(|ui| {
                    ui.add_space(22.0);
                    ui.label(RichText::new(t("Bisa dibersihkan", "Ready to clean")).color(p.weak));
                    ui.label(RichText::new(fmt_bytes(sel_shown)).size(46.0).strong().color(ACCENT));
                    let sub = i18n::bi(
                        format!("{n_sel} item terpilih. Setelah dibersihkan, ruang kosong jadi {}.", fmt_bytes(free + sel)),
                        format!("{n_sel} items selected. Free space after cleaning: {}.", fmt_bytes(free + sel)),
                    );
                    ui.label(RichText::new(pick(&sub)).color(p.weak));
                    ui.add_space(16.0);
                    ui.horizontal(|ui| {
                        let idle = self.busy.is_none();
                        let clean = primary(format!("{}  {} {}", icon::BROOM, t("Bersihkan", "Clean"), fmt_bytes(sel)), ACCENT);
                        if ui.add_enabled(idle && n_sel > 0, clean).on_hover_text("⌘⌫").clicked() {
                            self.confirm = Some(Self::now(&ctx));
                        }
                        if ui.add_enabled(idle, ghost(format!("{}  {}", icon::ARROWS_CLOCKWISE, t("Pindai ulang", "Rescan")))).on_hover_text("⌘R").clicked() {
                            self.start_scan(&ctx);
                        }
                    });
                    ui.add_space(8.0);
                    let legend = |ui: &mut egui::Ui, color: Color32, text: String| {
                        let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 4.5, color);
                        ui.label(RichText::new(text).small().color(p.weak));
                    };
                    ui.horizontal(|ui| {
                        legend(ui, p.weak.gamma_multiply(0.75), format!("{} {}", t("Terpakai", "Used"), fmt_bytes(used.saturating_sub(sel))));
                        legend(ui, ACCENT, format!("{} {}", t("Akan lega", "To free"), fmt_bytes(sel)));
                        legend(ui, p.track, format!("{} {}", t("Kosong", "Free"), fmt_bytes(free)));
                    });
                });
            });
        });
    }

    fn overview(&mut self, ui: &mut egui::Ui, p: Pal, anim: f64) {
        self.hero(ui, p);
        ui.add_space(14.0);
        self.security_banner(ui, p);
        ui.add_space(22.0);
        ui.label(RichText::new(t("Kategori", "Categories")).size(18.0).strong());
        ui.add_space(8.0);
        let groups: Vec<(Group, (u64, u64, usize))> = self.groups().into_iter().filter(|g| *g != Group::Security).map(|g| (g, self.group_stats(g))).collect();
        let cols = if ui.available_width() > 760.0 { 3 } else { 2 };
        let gap = 14.0;
        let w = (ui.available_width() - gap * (cols as f32 - 1.0)) / cols as f32;
        let now = Self::now(ui.ctx());
        let mut open_group = None;
        for (row, chunk) in groups.chunks(cols).enumerate() {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for (col, (g, (total, sel, n))) in chunk.iter().enumerate() {
                    // Kartu muncul berurutan.
                    let k = ease(((now - anim) as f32 - 0.05 * (row * cols + col) as f32) / 0.35);
                    if self.category_card(ui, *g, (*total, *sel, *n), w, p, k) {
                        open_group = Some(*g);
                    }
                }
            });
            ui.add_space(gap - 6.0);
        }
        if let Some(g) = open_group {
            let ctx = ui.ctx().clone();
            self.go(&ctx, View::Category(g));
        }
    }

    /// Status keamanan singkat di ringkasan; klik untuk membuka kategori Keamanan.
    fn security_banner(&mut self, ui: &mut egui::Ui, p: Pal) {
        let (danger, review) = threats(&self.items);
        let (glyph, color, title, sub) = if danger > 0 {
            (icon::SHIELD_WARNING, DANGER, i18n::bi(format!("{danger} temuan berbahaya"), format!("{danger} dangerous finding{}", if danger == 1 { "" } else { "s" })), t("Periksa dan karantina sekarang.", "Review and quarantine them now."))
        } else if review > 0 {
            (icon::SHIELD_WARNING, AMBER, i18n::bi(format!("{review} temuan perlu diperiksa"), format!("{review} finding{} to review", if review == 1 { "" } else { "s" })), t("Belum tentu berbahaya, tapi sebaiknya dicek.", "Not necessarily harmful, but worth a look."))
        } else {
            (icon::SHIELD_CHECK, ACCENT, i18n::bi("Tidak ada ancaman terdeteksi", "No threats detected"), t("Berdasarkan pemeriksaan heuristik terakhir.", "Based on the last heuristic check."))
        };
        let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 64.0), Sense::click());
        let hover = ui.ctx().animate_bool_with_time(resp.id.with("hover"), resp.hovered(), 0.15);
        let painter = ui.painter();
        painter.rect(rect, CornerRadius::same(16), color.gamma_multiply(0.10 + 0.06 * hover), Stroke::new(1.0, color.gamma_multiply(0.35)), egui::StrokeKind::Inside);
        let tile = Rect::from_center_size(pos2(rect.min.x + 36.0, rect.center().y), vec2(36.0, 36.0));
        painter.rect_filled(tile, CornerRadius::same(10), color.gamma_multiply(0.18));
        painter.text(tile.center(), Align2::CENTER_CENTER, glyph, FontId::proportional(20.0), color);
        painter.text(pos2(rect.min.x + 66.0, rect.center().y - 10.0), Align2::LEFT_CENTER, format!("{} · {}", t("Keamanan", "Security"), pick(&title)), FontId::proportional(15.0), p.text);
        painter.text(pos2(rect.min.x + 66.0, rect.center().y + 11.0), Align2::LEFT_CENTER, sub, FontId::proportional(12.5), p.weak);
        painter.text(pos2(rect.max.x - 20.0 + 3.0 * hover, rect.center().y), Align2::RIGHT_CENTER, icon::CARET_RIGHT, FontId::proportional(16.0), p.weak);
        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
            let ctx = ui.ctx().clone();
            self.go(&ctx, View::Category(Group::Security));
        }
    }

    fn category_card(&self, ui: &mut egui::Ui, g: Group, (total, sel, n): (u64, u64, usize), w: f32, p: Pal, appear: f32) -> bool {
        let (glyph, color) = group_look(g);
        let (slot, resp) = ui.allocate_exact_size(vec2(w, 132.0), Sense::click());
        let hover = ui.ctx().animate_bool_with_time(resp.id.with("hover"), resp.hovered(), 0.15);
        // Terangkat sedikit saat hover, dan naik dari bawah saat pertama muncul.
        let rect = slot.translate(vec2(0.0, -3.0 * hover + 14.0 * (1.0 - appear)));
        let mut painter = ui.painter_at(slot.expand(6.0));
        painter.set_opacity(appear);
        if hover > 0.01 {
            painter.rect_filled(rect.translate(vec2(0.0, 4.0)).shrink(4.0), CornerRadius::same(16), Color32::from_black_alpha((40.0 * hover) as u8));
        }
        let fill = if hover > 0.5 { p.hover } else { p.card };
        painter.rect(rect, CornerRadius::same(16), fill, Stroke::new(1.0, p.border.lerp_to_gamma(color, 0.6 * hover)), egui::StrokeKind::Inside);
        let pad = 18.0;
        let tile = Rect::from_min_size(rect.min + vec2(pad, pad), vec2(34.0, 34.0));
        painter.rect_filled(tile, CornerRadius::same(10), color.gamma_multiply(0.16));
        painter.text(tile.center(), Align2::CENTER_CENTER, glyph, FontId::proportional(19.0), color);
        painter.text(pos2(rect.max.x - pad + 3.0 * hover, tile.center().y), Align2::RIGHT_CENTER, icon::CARET_RIGHT, FontId::proportional(16.0), p.weak);
        line(&painter, rect.min + vec2(pad, 58.0), g.title(), 14.0, p.weak, w - pad * 2.0);
        painter.text(rect.min + vec2(pad, 92.0), Align2::LEFT_CENTER, fmt_bytes(total), FontId::proportional(24.0), p.text);
        let sub = if g == Group::AppData { format!("{n} {}", t("aplikasi · info", "apps · info")) } else { format!("{} {}", fmt_bytes(sel), t("terpilih", "selected")) };
        painter.text(pos2(rect.max.x - pad, rect.min.y + 94.0), Align2::RIGHT_CENTER, sub, FontId::proportional(12.0), p.weak);
        let bar = Rect::from_min_size(pos2(rect.min.x + pad, rect.max.y - 18.0), vec2(w - pad * 2.0, 5.0));
        painter.rect_filled(bar, CornerRadius::same(3), p.track);
        if total > 0 && g != Group::AppData {
            let frac = ui.ctx().animate_value_with_time(resp.id.with("bar"), sel as f32 / total as f32, 0.4) * appear;
            painter.rect_filled(Rect::from_min_size(bar.min, vec2(bar.width() * frac, 5.0)), CornerRadius::same(3), color);
        }
        resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
    }

    fn category(&mut self, ui: &mut egui::Ui, g: Group, p: Pal, anim: f64) {
        let (glyph, color) = group_look(g);
        let (total, sel, n) = self.group_stats(g);
        ui.horizontal(|ui| {
            icon_tile(ui, glyph, color, 48.0);
            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(RichText::new(g.title()).size(22.0).strong());
                let (danger, review) = threats(&self.items);
                let detail = if g == Group::Security {
                    pick(&i18n::bi(format!("{n} temuan · {danger} berbahaya · {review} perlu diperiksa"), format!("{n} finding{} · {danger} dangerous · {review} to review", if n == 1 { "" } else { "s" }))).to_string()
                } else if g == Group::AppData {
                    format!("{n} {} · {}", t("aplikasi", "apps"), fmt_bytes(total))
                } else {
                    format!("{n} {} · {} · {} {}", t("item", "items"), fmt_bytes(total), fmt_bytes(sel), t("terpilih", "selected"))
                };
                ui.label(RichText::new(detail).color(p.weak));
            });
            if g == Group::Security {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(ghost(format!("{}  {}", icon::FOLDER_OPEN, t("Buka karantina", "Open quarantine")))).clicked() {
                        let q = security::quarantine_dir();
                        let _ = std::fs::create_dir_all(&q);
                        open(&[&q.to_string_lossy()]);
                    }
                });
            } else if g != Group::AppData {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let all_on = self.items.iter().filter(|i| i.group == g).all(|i| i.checked);
                    let label = if all_on { t("Batalkan semua", "Deselect all") } else { t("Pilih semua", "Select all") };
                    if ui.add(ghost(label)).clicked() {
                        self.items.iter_mut().filter(|i| i.group == g).for_each(|i| i.checked = !all_on);
                    }
                });
            }
        });
        ui.add_space(6.0);
        ui.label(RichText::new(g.hint()).color(p.weak));
        ui.add_space(12.0);
        let idx: Vec<usize> = (0..self.items.len()).filter(|&i| self.items[i].group == g).collect();
        self.list(ui, &idx, p, anim);
    }

    fn search(&mut self, ui: &mut egui::Ui, p: Pal, anim: f64) {
        let q = self.query.trim().to_lowercase();
        let idx: Vec<usize> = (0..self.items.len())
            .filter(|&i| {
                let it = &self.items[i];
                pick(&it.label).to_lowercase().contains(&q) || it.path.as_ref().is_some_and(|p| p.to_string_lossy().to_lowercase().contains(&q))
            })
            .collect();
        let found = i18n::bi(format!("{} item cocok dengan \"{}\"", idx.len(), self.query.trim()), format!("{} items match \"{}\"", idx.len(), self.query.trim()));
        ui.label(RichText::new(pick(&found)).color(p.weak));
        ui.add_space(10.0);
        if idx.is_empty() {
            ui.label(t("Coba kata lain, misalnya node_modules, Xcode, atau nama project.", "Try another word, such as node_modules, Xcode, or a project name."));
            return;
        }
        self.list(ui, &idx, p, anim);
    }

    fn list(&mut self, ui: &mut egui::Ui, idx: &[usize], p: Pal, anim: f64) {
        let now = Self::now(ui.ctx());
        egui::Frame::new().fill(p.card).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(16)).inner_margin(Margin::same(6)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 2.0;
            for (n, &i) in idx.iter().enumerate() {
                // Baris muncul bertahap; dibatasi supaya daftar panjang tetap cepat terlihat.
                let k = ease(((now - anim) as f32 - 0.025 * n.min(16) as f32) / 0.28);
                Self::row(ui, &mut self.items[i], p, k);
            }
        });
    }

    fn row(ui: &mut egui::Ui, it: &mut Item, p: Pal, appear: f32) {
        let (slot, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 58.0), Sense::click());
        let rect = slot.translate(vec2(10.0 * (1.0 - appear), 0.0));
        let hover = ui.ctx().animate_bool_with_time(resp.id.with("hover"), resp.hovered(), 0.12);
        let mut painter = ui.painter_at(slot);
        painter.set_opacity(appear);
        if hover > 0.01 {
            painter.rect_filled(slot, CornerRadius::same(10), p.hover.gamma_multiply(hover));
        }
        if resp.clicked() && selectable(it) {
            it.checked = !it.checked;
        }
        let cy = rect.center().y;

        // Checkbox bulat dengan isian yang memudar masuk.
        let c = pos2(rect.min.x + 24.0, cy);
        if selectable(it) {
            let on = ui.ctx().animate_bool_with_time(resp.id.with("chk"), it.checked, 0.15);
            painter.circle(c, 10.0 * (0.85 + 0.15 * on), ACCENT.gamma_multiply(on), Stroke::new(1.5, p.weak.gamma_multiply(0.6).lerp_to_gamma(ACCENT, on)));
            if on > 0.3 {
                painter.text(c, Align2::CENTER_CENTER, icon::CHECK, FontId::proportional(13.0), Color32::WHITE.gamma_multiply(on));
            }
        } else {
            painter.text(c, Align2::CENTER_CENTER, icon::INFO, FontId::proportional(18.0), p.weak);
        }

        let (rglyph, rtext, rcolor) = risk_look(it.risk);
        let x = rect.min.x + 50.0;
        let right = rect.max.x - 16.0;
        let size = it.size.map(fmt_bytes).unwrap_or_else(|| "–".into());
        painter.text(pos2(right, cy), Align2::RIGHT_CENTER, &size, FontId::proportional(15.0), p.text);
        let text_w = right - x - 150.0;
        line(&painter, pos2(x, cy - 18.0), pick(&it.label), 14.0, p.text, text_w);
        let note = pick(&it.note);
        let sub = if note.is_empty() { format!("{rglyph} {rtext}") } else { format!("{rglyph} {rtext}  ·  {note}") };
        line(&painter, pos2(x, cy + 3.0), &sub, 12.0, rcolor, text_w);

        if let Some(path) = &it.path {
            let btn = Rect::from_center_size(pos2(right - 96.0, cy), vec2(28.0, 28.0));
            let b = ui.interact(btn, resp.id.with("finder"), Sense::click());
            if hover > 0.01 || b.hovered() {
                painter.rect_filled(btn, CornerRadius::same(7), if b.hovered() { p.border } else { Color32::TRANSPARENT });
                painter.text(btn.center(), Align2::CENTER_CENTER, icon::ARROW_SQUARE_OUT, FontId::proportional(15.0), p.weak.gamma_multiply(hover.max(0.4)));
            }
            if b.on_hover_text(format!("{}\n{}", t("Tampilkan di Finder", "Show in Finder"), path.display())).clicked() {
                open(&["-R", &path.to_string_lossy()]);
            }
        }
    }

    fn empty_state(&mut self, ui: &mut egui::Ui, p: Pal) {
        let ctx = ui.ctx().clone();
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.5 - 230.0).max(20.0));
            let (free, total) = free_space();
            let used = if total > 0 { 1.0 - free as f32 / total as f32 } else { 0.0 };
            let used_a = ctx.animate_value_with_time(egui::Id::unique("used-empty"), used, 1.0);
            let rect = ring(ui, 260.0, used_a, 0.0, p);
            let btn = Rect::from_center_size(rect.center(), vec2(132.0, 132.0));
            let resp = ui.interact(btn, egui::Id::unique("scan-big"), Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("⌘R");
            let grow = ctx.animate_bool_with_time(resp.id, resp.hovered(), 0.2);
            // Halo tipis di belakang tombol: satu-satunya penanda aksi utama di layar ini.
            ui.painter().circle_filled(btn.center(), 62.0 + 10.0 * grow, ACCENT.gamma_multiply(0.18 * grow));
            ui.painter().circle_filled(btn.center(), 62.0 + 3.0 * grow, ACCENT);
            ui.painter().text(btn.center() + vec2(0.0, -10.0), Align2::CENTER_CENTER, icon::MAGNIFYING_GLASS, FontId::proportional(28.0), Color32::WHITE);
            ui.painter().text(btn.center() + vec2(0.0, 20.0), Align2::CENTER_CENTER, t("Pindai", "Scan"), FontId::proportional(17.0), Color32::WHITE);
            if resp.clicked() {
                self.start_scan(&ctx);
            }
            ui.add_space(18.0);
            ui.label(RichText::new(format!("{} {} {}", fmt_bytes(free), t("kosong dari", "free of"), fmt_bytes(total))).size(22.0).strong());
            ui.add_space(4.0);
            ui.label(RichText::new(t("Pindai mencari cache, hasil build, dan file besar di Mac Anda.", "A scan finds caches, build output, and large files on your Mac.")).color(p.weak));
            ui.label(RichText::new(t("Tidak ada yang dihapus sebelum Anda memilih dan mengonfirmasi.", "Nothing is deleted until you choose and confirm.")).color(p.weak));
        });
    }

    fn busy_state(&self, ui: &mut egui::Ui, p: Pal) {
        let what = if self.busy == Some("clean") { t("Membersihkan", "Cleaning") } else { t("Memindai Mac Anda", "Scanning your Mac") };
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.5 - 200.0).max(20.0));
            let (rect, _) = ui.allocate_exact_size(vec2(220.0, 220.0), Sense::hover());
            let time = ui.input(|i| i.time) as f32;
            let (c, r) = (rect.center(), 96.0);
            arc(ui.painter(), c, r, 0.0, TAU - 0.01, 14.0, p.track);
            let a = time * 3.2;
            arc(ui.painter(), c, r, a, a + 1.1 + 0.5 * (time * 1.7).sin(), 14.0, ACCENT);
            let files = self.progress.files.load(Ordering::Relaxed);
            ui.painter().text(c + vec2(0.0, -8.0), Align2::CENTER_CENTER, format_count(files), FontId::proportional(28.0), p.text);
            ui.painter().text(c + vec2(0.0, 20.0), Align2::CENTER_CENTER, t("file diperiksa", "files checked"), FontId::proportional(12.5), p.weak);
            ui.add_space(18.0);
            ui.label(RichText::new(format!("{what}…")).size(20.0).strong());
            ui.label(RichText::new(self.progress.phase.lock().unwrap().clone()).color(p.weak));
        });
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context, p: Pal) {
        let Some(at) = self.confirm else { return };
        let k = ease(((Self::now(ctx) - at) as f32) / 0.2);
        if k < 1.0 {
            ctx.request_repaint();
        }
        let (n_sel, sel) = self.selected();
        let review = self.items.iter().filter(|i| i.checked && i.risk == Risk::Review).count();
        let mut go = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("confirm"))
            .backdrop_color(Color32::from_black_alpha((120.0 * k) as u8))
            .frame(egui::Frame::new().fill(p.card).stroke(Stroke::new(1.0, p.border)).inner_margin(Margin::same(24)).corner_radius(CornerRadius::same(16)))
            .show(ctx, |ui| {
                ui.multiply_opacity(k);
                ui.add_space(14.0 * (1.0 - k));
                ui.set_width(380.0);
                icon_tile(ui, icon::TRASH, DANGER, 44.0);
                ui.add_space(8.0);
                let title = i18n::bi(format!("Hapus {} permanen?", fmt_bytes(sel)), format!("Permanently delete {}?", fmt_bytes(sel)));
                ui.label(RichText::new(pick(&title)).size(20.0).strong());
                ui.add_space(4.0);
                let body = i18n::bi(
                    format!("{n_sel} item akan dihapus. File tidak masuk Trash dan tidak bisa dikembalikan."),
                    format!("{n_sel} items will be deleted. They skip the Trash and can't be restored."),
                );
                ui.label(RichText::new(pick(&body)).color(p.weak));
                let quarantined = self.items.iter().filter(|i| i.checked && i.action == scan::Action::Quarantine).count();
                if quarantined > 0 {
                    ui.add_space(6.0);
                    let q = i18n::bi(
                        format!("{quarantined} temuan keamanan dipindah ke karantina dan bisa dikembalikan."),
                        format!("{quarantined} security findings are moved to quarantine and can be restored."),
                    );
                    ui.label(RichText::new(format!("{}  {}", icon::SHIELD_CHECK, pick(&q))).color(ACCENT));
                }
                let apps = self.items.iter().filter(|i| i.checked && matches!(i.action, scan::Action::Uninstall(_))).count();
                if apps > 0 {
                    ui.add_space(6.0);
                    let a = i18n::bi(
                        format!("{apps} aplikasi dan sisa filenya dipindah ke Trash. Kosongkan Trash untuk melegakan ruang."),
                        format!("{apps} apps and their leftovers move to the Trash. Empty the Trash to free the space."),
                    );
                    ui.label(RichText::new(format!("{}  {}", icon::PACKAGE, pick(&a))).color(ACCENT));
                }
                if review > 0 {
                    ui.add_space(8.0);
                    let warn = i18n::bi(format!("{review} item berlabel \"Periksa dulu\" ikut terpilih."), format!("{review} items marked \"Review first\" are selected."));
                    ui.label(RichText::new(format!("{}  {}", icon::WARNING, pick(&warn))).color(AMBER));
                }
                ui.add_space(18.0);
                ui.columns(2, |cols| {
                    cancel |= cols[0].add_sized([cols[0].available_width(), 38.0], ghost(t("Batal", "Cancel"))).clicked();
                    go = cols[1].add_sized([cols[1].available_width(), 38.0], primary(t("Hapus permanen", "Delete permanently"), DANGER)).clicked();
                });
            });
        cancel |= modal.backdrop_response.clicked();
        if go {
            self.confirm = None;
            self.start_clean(ctx);
        } else if cancel {
            self.confirm = None;
        }
    }

    /// MC_VIEW=tour: putar alur pemakaian otomatis dan rekam frame (setengah resolusi) untuk GIF demo.
    fn tour(&mut self, ctx: &egui::Context) {
        let shot = self.shot.as_mut().unwrap();
        let now = Self::now(ctx);
        let start = *shot.tour_start.get_or_insert(now);
        let t = now - start;
        ctx.request_repaint();
        if t > 0.1 * shot.frames as f64 {
            shot.frames += 1;
            let out = format!("{}/frame_{:04}.rgba", shot.out, shot.frames);
            ctx.request_screenshot(move |img| {
                let [w, h] = img.resolution();
                let mut bytes = format!("{} {}\n", w / 2, h / 2).into_bytes();
                for y in (0..h - h % 2).step_by(2) {
                    for x in (0..w - w % 2).step_by(2) {
                        bytes.extend(img.pixels()[y * w + x].to_array());
                    }
                }
                let _ = std::fs::write(out, bytes);
            });
        }
        let step = shot.step;
        let after = |at: f64| t >= at;
        // Langkah-langkah tour (detik sejak mulai). Setelah scan, waktu dihitung dari selesai scan.
        let done_at = shot.scanned_at;
        match step {
            0 if after(1.4) => {
                self.shot.as_mut().unwrap().step = 1;
                self.start_scan(ctx);
            }
            1 if self.scanned => {
                let shot = self.shot.as_mut().unwrap();
                shot.scanned_at = t;
                shot.step = 2;
            }
            2 if after(done_at + 2.6) => {
                self.go(ctx, View::Category(Group::Project));
                self.shot.as_mut().unwrap().step = 3;
            }
            3 if after(done_at + 3.8) => {
                if let Some(it) = self.items.iter_mut().find(|i| i.group == Group::Project && !i.checked) {
                    it.checked = true;
                }
                self.shot.as_mut().unwrap().step = 4;
            }
            4 if after(done_at + 5.0) => {
                self.go(ctx, View::Category(Group::DevCache));
                self.shot.as_mut().unwrap().step = 5;
            }
            5 if after(done_at + 6.8) => {
                self.query = "node".into();
                self.go(ctx, View::Search);
                self.shot.as_mut().unwrap().step = 6;
            }
            6 if after(done_at + 8.4) => {
                self.query.clear();
                self.go(ctx, View::Overview);
                self.shot.as_mut().unwrap().step = 7;
            }
            7 if after(done_at + 9.4) => {
                self.confirm = Some(now);
                self.shot.as_mut().unwrap().step = 8;
            }
            8 if after(done_at + 11.4) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            _ => {}
        }
    }

    fn take_screenshot(&mut self, ctx: &egui::Context) {
        if self.shot.as_ref().is_some_and(|s| s.view == "tour") {
            return self.tour(ctx);
        }
        let Some(shot) = &mut self.shot else { return };
        shot.frames += 1;
        let (frames, view) = (shot.frames, shot.view.clone());
        ctx.request_repaint();
        if frames == 2 && view != "empty" {
            self.start_scan(ctx);
        }
        if self.busy.is_some() || (!self.scanned && view != "empty") {
            return;
        }
        let shot = self.shot.as_mut().unwrap();
        if shot.requested {
            if shot.done.load(Ordering::Relaxed) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            return;
        }
        // Atur tampilan sekali setelah scan selesai, lalu tunggu animasi tuntas sebelum memotret.
        if !shot.out.ends_with(".set") {
            shot.out.push_str(".set");
            match view.as_str() {
                "search" => {
                    self.query = "node_modules".into();
                    self.view = View::Search;
                }
                "confirm" => self.confirm = Some(Self::now(ctx)),
                v => {
                    if let Some(g) = v.parse::<usize>().ok().and_then(|n| Group::ALL.get(n)) {
                        self.view = View::Category(*g);
                    }
                }
            }
            self.view_at = Self::now(ctx);
            shot.frames = 0;
            return;
        }
        if Self::now(ctx) - self.view_at > 2.0 {
            shot.requested = true;
            let out = shot.out.trim_end_matches(".set").to_string();
            let done = shot.done.clone();
            ctx.request_screenshot(move |img| {
                let mut bytes = format!("{} {}\n", img.resolution()[0], img.resolution()[1]).into_bytes();
                bytes.extend(img.pixels().iter().flat_map(|c| c.to_array()));
                let _ = std::fs::write(&out, bytes);
                done.store(true, Ordering::Relaxed);
            });
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &ui.ctx().clone();
        self.poll(ctx);
        self.take_screenshot(ctx);
        self.shortcuts(ctx);
        if self.busy.is_some() {
            ctx.request_repaint_after(Duration::from_millis(16));
        }
        let p = pal(ui.visuals().dark_mode);
        let idle = self.busy.is_none();

        egui::Panel::left("nav")
            .resizable(false)
            .exact_size(264.0)
            .frame(egui::Frame::new().fill(p.side).inner_margin(Margin::symmetric(14, 0)).stroke(Stroke::new(1.0, p.border)))
            .show(ui, |ui| ui.add_enabled_ui(idle, |ui| self.sidebar(ui, p)));

        let (n_sel, sel) = self.selected();
        if self.scanned && idle && self.view != View::Overview {
            egui::Panel::bottom("bar").frame(egui::Frame::new().fill(p.bg).inner_margin(Margin::symmetric(28, 14)).stroke(Stroke::new(1.0, p.border))).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{n_sel} {}", t("item terpilih", "items selected"))).strong());
                    ui.label(RichText::new(format!("· total {}", fmt_bytes(sel))).color(p.weak));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let clean = primary(format!("{}  {} {}", icon::BROOM, t("Bersihkan", "Clean"), fmt_bytes(sel)), ACCENT);
                        if ui.add_enabled(n_sel > 0, clean).on_hover_text("⌘⌫").clicked() {
                            self.confirm = Some(Self::now(ctx));
                        }
                    });
                });
            });
        }

        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.bg).inner_margin(Margin { left: 28, right: 28, top: 0, bottom: 0 })).show(ui, |ui| {
            Self::drag_strip(ui, 30.0);
            if self.busy.is_some() {
                return self.busy_state(ui, p);
            }
            if !self.scanned {
                return self.empty_state(ui, p);
            }
            self.toolbar(ui, p);
            // Transisi halaman: memudar masuk sambil naik sedikit.
            let anim = self.view_at;
            let k = ease(((Self::now(ctx) - anim) as f32) / PAGE_ANIM);
            if k < 1.0 {
                ctx.request_repaint();
            }
            egui::ScrollArea::vertical().id_salt(format!("{:?}", self.view)).auto_shrink(false).show(ui, |ui| {
                ui.multiply_opacity(k);
                ui.add_space(12.0 * (1.0 - k));
                // Notifikasi hasil bersih-bersih memudar setelah 6 detik.
                let age = (Self::now(ctx) - self.log_at) as f32;
                let toast = 1.0 - ease((age - 6.0) / 0.5);
                if !self.log.is_empty() && toast > 0.0 {
                    ctx.request_repaint_after(Duration::from_millis(100));
                    for l in &self.log {
                        let (glyph, color) = if l.starts_with("Gagal") { (icon::WARNING, DANGER) } else { (icon::CHECK_CIRCLE, ACCENT) };
                        egui::Frame::new().fill(color.gamma_multiply(0.12 * toast)).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(RichText::new(format!("{glyph}  {}", pick(l))).color(color.gamma_multiply(toast)));
                        });
                    }
                    ui.add_space(10.0);
                }
                match self.view {
                    View::Overview => self.overview(ui, p, anim),
                    View::Category(g) => self.category(ui, g, p, anim),
                    View::Search => self.search(ui, p, anim),
                }
                ui.add_space(24.0);
            });
        });

        self.confirm_dialog(ctx, p);
    }
}

fn main() -> eframe::Result {
    i18n::init();
    if let Ok(l) = std::env::var("MC_LANG") {
        i18n::set_session(if l == "en" { Lang::En } else { Lang::Id });
    }
    // `mac-cleaner --scan`: cetak hasil scan ke terminal, tanpa menghapus apa pun.
    if std::env::args().any(|a| a == "--scan") {
        for i in scan::scan(&Progress::default()) {
            let size = i.size.map(fmt_bytes).unwrap_or_else(|| "-".into());
            println!("{size:>10}  {:<10} {}{}", format!("{:?}", i.risk), if i.checked { "[x] " } else { "[ ] " }, pick(&i.label));
        }
        return Ok(());
    }
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Mac Cleaner")
            .with_inner_size([1180.0, 800.0])
            .with_min_inner_size([940.0, 620.0])
            .with_fullsize_content_view(true)
            .with_title_shown(false)
            .with_titlebar_shown(false),
        ..Default::default()
    };
    let shot = std::env::var("MC_SHOT").ok().map(|out| Shot { out, view: std::env::var("MC_VIEW").unwrap_or_else(|_| "overview".into()), frames: 0, requested: false, done: Arc::default(), tour_start: None, step: 0, scanned_at: 0.0 });
    let theme = std::env::var("MC_THEME").ok();
    eframe::run_native(
        "Mac Cleaner",
        opts,
        Box::new(move |cc| {
            match theme.as_deref() {
                Some("light") => cc.egui_ctx.set_theme(egui::Theme::Light),
                Some("dark") => cc.egui_ctx.set_theme(egui::Theme::Dark),
                _ => {}
            }
            setup_style(&cc.egui_ctx);
            Ok(Box::new(App::new(shot)))
        }),
    )
}
