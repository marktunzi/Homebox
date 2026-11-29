//! The panel: status, pause menu, activity, sync issues and preferences.

use homebox::config::{self, Settings};
use homebox::sync::{self, Command, Kind, Phase, Shared};
use chrono::{DateTime, Duration as CDuration, Local, Timelike};
use egui::{
    Align, Color32, CornerRadius, FontId, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Vec2,
};
use homebox::net::{HttpRemote, NewLinkReq};
use homebox::remote::Remote;
use homebox::server::{Credentials, LinkView, UserView};
use std::sync::mpsc::Sender;

// Design tokens read from the original's stylesheet (see MECHANICS.md).
pub const BG: Color32 = Color32::from_rgb(0xff, 0xff, 0xff);
pub const SUBTLE: Color32 = Color32::from_rgb(0xf7, 0xf5, 0xf2);
pub const PRIMARY: Color32 = Color32::from_rgb(0x00, 0x61, 0xfe);
pub const TEXT: Color32 = Color32::from_rgb(0x05, 0x05, 0x05);
pub const TEXT_SUBTLE: Color32 = Color32::from_rgb(0x65, 0x69, 0x6e);
pub const BORDER: Color32 = Color32::from_rgba_premultiplied(0, 0, 0, 0x24);
pub const SUCCESS: Color32 = Color32::from_rgb(0x0f, 0x50, 0x3c);
pub const ALERT: Color32 = Color32::from_rgb(0x9b, 0x00, 0x32);
pub const WARNING: Color32 = Color32::from_rgb(0x84, 0x59, 0x09);

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Activity,
    Links,
    Issues,
}

#[derive(PartialEq, Clone, Copy)]
enum View {
    Main,
    Preferences,
    ChooseFolders,
    Share,
    SignIn,
}

/// What signing in or creating an account came back with.
struct AuthOutcome {
    address: String,
    token: Option<String>,
    fp: String,
    me: Option<homebox::server::Me>,
    message: String,
}

#[derive(Default)]
struct SignInForm {
    address: String,
    username: String,
    password: String,
    repeat: String,
    setup_code: String,
    register: bool,
    busy: bool,
    message: Option<(String, bool)>,
}

/// Answers from background jobs (server calls, folder listing).
enum Work {
    Folders(Result<Vec<String>, String>),
    Links(Result<Vec<LinkView>, String>),
    Created(Result<LinkView, String>),
    Revoked(Result<(), String>),
    Auth(Result<AuthOutcome, String>),
    Found(Vec<homebox::server::Found>),
    Users(Result<Vec<UserView>, String>),
    UserChanged(Result<(), String>),
}

const EXPIRY: [(&str, Option<u64>); 4] = [("1 day", Some(24)), ("7 days", Some(24 * 7)), ("30 days", Some(24 * 30)), ("Never", None)];

#[derive(Default)]
struct ShareDraft {
    path: String,
    expiry: usize,
    password: String,
    email: String,
    busy: bool,
    error: Option<String>,
    done: Option<LinkView>,
}

pub struct App {
    status: Shared,
    tx: Sender<Command>,
    settings: Settings,
    draft: Settings,
    tab: Tab,
    view: View,
    pub frames: u32,
    pub screenshot: Option<std::path::PathBuf>,
    pub shot_requested: bool,
    connect_msg: Option<(String, bool)>,
    nas_folders: Vec<String>,
    folder_choice: Vec<(String, bool)>,
    work_tx: std::sync::mpsc::Sender<Work>,
    work_rx: std::sync::mpsc::Receiver<Work>,
    links: Vec<LinkView>,
    links_msg: Option<String>,
    links_loaded: bool,
    folders_loading: bool,
    share: ShareDraft,
    signin: SignInForm,
    users: Vec<UserView>,
    users_msg: Option<String>,
    found: Vec<homebox::server::Found>,
    searching: bool,
    searched: bool,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, screenshot: Option<std::path::PathBuf>) -> Self {
        style(&cc.egui_ctx);
        let settings = config::load();
        let status: Shared = Default::default();
        let tx = sync::spawn(settings.clone(), status.clone());
        let (work_tx, work_rx) = std::sync::mpsc::channel();
        let view = if settings.is_configured() { View::Main } else { View::SignIn };
        let settings_address = settings.server_address.clone();
        let settings_user = settings.server_user.clone();
        App {
            status,
            tx,
            draft: settings.clone(),
            settings,
            tab: Tab::Activity,
            view,
            frames: 0,
            screenshot,
            shot_requested: false,
            connect_msg: None,
            nas_folders: vec![],
            folder_choice: vec![],
            work_tx,
            work_rx,
            links: vec![],
            links_msg: None,
            links_loaded: false,
            folders_loading: false,
            share: ShareDraft::default(),
            signin: SignInForm { address: settings_address, username: settings_user, ..Default::default() },
            users: vec![],
            users_msg: None,
            found: vec![],
            searching: false,
            searched: false,
        }
    }

    /// Run a job off the UI thread with its own connection to the NAS.
    fn job(&self, ctx: &egui::Context, f: impl FnOnce(&Settings) -> Work + Send + 'static) {
        let tx = self.work_tx.clone();
        let s = self.settings.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(f(&s));
            ctx.request_repaint();
        });
    }

    fn server(s: &Settings) -> Result<HttpRemote, String> {
        let p = s.pairing().ok_or("Not paired with a HomeBox server")?;
        let mut r = HttpRemote::new(p)?;
        r.connect()?;
        Ok(r)
    }

    fn refresh_links(&mut self, ctx: &egui::Context) {
        self.links_loaded = true;
        self.job(ctx, |s| Work::Links(Self::server(s).and_then(|mut r| r.links())));
    }

    fn poll_work(&mut self, ctx: &egui::Context) {
        while let Ok(w) = self.work_rx.try_recv() {
            match w {
                Work::Folders(r) => {
                    self.folders_loading = false;
                    match r {
                        Ok(names) => self.set_folders(names),
                        Err(e) => self.connect_msg = Some((e, false)),
                    }
                }
                Work::Links(r) => match r {
                    Ok(v) => {
                        self.links = v;
                        self.links_msg = None;
                    }
                    Err(e) => self.links_msg = Some(e),
                },
                Work::Created(r) => {
                    self.share.busy = false;
                    match r {
                        Ok(l) => {
                            self.share.done = Some(l);
                            self.share.error = None;
                            self.refresh_links(ctx);
                        }
                        Err(e) => self.share.error = Some(e),
                    }
                }
                Work::Found(v) => {
                    self.searching = false;
                    self.found = v;
                }
                Work::Auth(r) => {
                    self.signin.busy = false;
                    match r {
                        Ok(o) => self.finish_auth(o),
                        Err(e) => self.signin.message = Some((e, false)),
                    }
                }
                Work::Users(r) => match r {
                    Ok(v) => {
                        self.users = v;
                        self.users_msg = None;
                    }
                    Err(e) => self.users_msg = Some(e),
                },
                Work::UserChanged(r) => {
                    if let Err(e) = r {
                        self.users_msg = Some(e);
                    }
                    self.job(ctx, |s| Work::Users(Self::server(s).and_then(|mut r| r.users())));
                }
                Work::Revoked(r) => {
                    if let Err(e) = r {
                        self.links_msg = Some(e);
                    }
                    self.refresh_links(ctx);
                }
            }
        }
    }

    fn open_share(&mut self, rel: &str) {
        self.share = ShareDraft { path: rel.to_string(), expiry: 1, password: random_password(), ..Default::default() };
        self.view = View::Share;
    }

    fn apply_settings(&mut self, s: Settings) {
        config::save(&s);
        self.settings = s.clone();
        self.draft = s.clone();
        let _ = self.tx.send(Command::Settings(s));
        let _ = self.tx.send(Command::SyncNow);
    }

    pub fn shutdown_sender(&self) -> Sender<Command> {
        self.tx.clone()
    }

    pub fn shutdown(&self) {
        let _ = self.tx.send(Command::Quit);
    }
}

/// Apple's system font, San Francisco, set up the way macOS uses it: the "Text"
/// optical size for interface text, no hinting, and the standard macOS sizes.
fn load_sf(ctx: &egui::Context) {
    use egui::epaint::text::{FontTweak, VariationCoords};
    let mut fonts = egui::FontDefinitions::default();
    let mut add = |key: &str, path: &str, family: egui::FontFamily| {
        if let Ok(bytes) = std::fs::read(path) {
            let tweak = FontTweak { coords: VariationCoords::new([("opsz", 17.0f32)]), hinting: Some(false), ..Default::default() };
            fonts.font_data.insert(key.to_owned(), std::sync::Arc::new(egui::FontData::from_owned(bytes).tweak(tweak)));
            fonts.families.entry(family).or_default().insert(0, key.to_owned());
        }
    };
    add("sf", "/System/Library/Fonts/SFNS.ttf", egui::FontFamily::Proportional);
    add("sf-mono", "/System/Library/Fonts/SFNSMono.ttf", egui::FontFamily::Monospace);
    ctx.set_fonts(fonts);
    ctx.global_style_mut(|s| {
        use egui::{FontFamily::*, TextStyle};
        s.text_styles = [
            (TextStyle::Small, FontId::new(11.0, Proportional)),
            (TextStyle::Body, FontId::new(13.0, Proportional)),
            (TextStyle::Button, FontId::new(13.0, Proportional)),
            (TextStyle::Heading, FontId::new(17.0, Proportional)),
            (TextStyle::Monospace, FontId::new(12.0, Monospace)),
        ]
        .into();
    });
}

/// Apple's type scale for RichText: `.apple(size)` snaps to a macOS size and
/// picks the matching optical size; `.semibold()` is the weight macOS uses for
/// headings and emphasis.
trait Apple {
    fn apple(self, size: f32) -> Self;
    fn semibold(self) -> Self;
}

impl Apple for RichText {
    fn apple(self, size: f32) -> Self {
        // macOS sizes: 10 footnote, 11 caption, 12 callout, 13 body, 15 title 3, 17 title 2, 22 title 1, 26 large title.
        let snapped = [10.0, 11.0, 12.0, 13.0, 15.0, 17.0, 22.0, 26.0]
            .into_iter()
            .min_by(|a: &f32, b: &f32| (a - size).abs().total_cmp(&(b - size).abs()))
            .unwrap_or(13.0);
        self.size(snapped).variation("opsz", snapped.clamp(17.0, 96.0))
    }

    fn semibold(self) -> Self {
        self.variation("wght", 590.0)
    }
}

fn style(ctx: &egui::Context) {
    load_sf(ctx);
    let mut v = egui::Visuals::light();
    v.panel_fill = BG;
    v.window_fill = BG;
    v.extreme_bg_color = SUBTLE;
    v.faint_bg_color = SUBTLE;
    v.override_text_color = Some(TEXT);
    v.selection.bg_fill = PRIMARY;
    v.hyperlink_color = PRIMARY;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.inactive.bg_fill = SUBTLE;
    v.widgets.inactive.weak_bg_fill = SUBTLE;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    v.widgets.inactive.corner_radius = CornerRadius::same(8);
    v.widgets.hovered.corner_radius = CornerRadius::same(8);
    v.widgets.active.corner_radius = CornerRadius::same(8);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(0xec, 0xea, 0xe6);
    v.widgets.hovered.bg_fill = Color32::from_rgb(0xec, 0xea, 0xe6);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER);
    v.window_corner_radius = CornerRadius::same(12);
    v.menu_corner_radius = CornerRadius::same(10);
    ctx.set_visuals(v);
    ctx.global_style_mut(|s| {
        s.spacing.item_spacing = Vec2::new(8.0, 6.0);
        s.spacing.button_padding = Vec2::new(10.0, 5.0);
        s.spacing.interact_size.y = 26.0;
    });
}

fn ago(t: DateTime<Local>) -> String {
    let d = Local::now().signed_duration_since(t);
    if d.num_seconds() < 45 {
        "just now".into()
    } else if d.num_minutes() < 60 {
        format!("{} min ago", d.num_minutes().max(1))
    } else if d.num_hours() < 24 {
        format!("{} hr ago", d.num_hours())
    } else {
        t.format("%b %-d").to_string()
    }
}

fn time_label(t: DateTime<Local>) -> String {
    if t.date_naive() == Local::now().date_naive() {
        t.format("%-I:%M %p").to_string()
    } else {
        t.format("%a %-I:%M %p").to_string()
    }
}

/// End times for the pause menu (afternoon/end of day/tomorrow hours are estimated).
fn pause_choices(now: DateTime<Local>) -> Vec<(&'static str, Option<DateTime<Local>>)> {
    let at = |days: i64, hour: u32| {
        (now.date_naive() + CDuration::days(days))
            .and_hms_opt(hour, 0, 0)
            .and_then(|n| n.and_local_timezone(Local).single())
    };
    let mut v: Vec<(&'static str, Option<DateTime<Local>>)> = vec![
        ("30 minutes", Some(now + CDuration::minutes(30))),
        ("1 hour", Some(now + CDuration::hours(1))),
    ];
    if now.hour() < 13 {
        v.push(("Until afternoon", at(0, 13)));
    }
    if now.hour() < 17 {
        v.push(("Until end of day", at(0, 17)));
    }
    v.push(("Until tomorrow", at(1, 8)));
    v.push(("Until I resume", None));
    v
}

/// Draws a small status mark: check, arrows, pause bars or alert.
fn status_icon(ui: &mut egui::Ui, phase: &Phase, t: f64) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    match phase {
        Phase::UpToDate => {
            p.circle_filled(c, 16.0, Color32::from_rgb(0xdf, 0xf2, 0xe0));
            p.line_segment([c + Vec2::new(-7.0, 0.5), c + Vec2::new(-2.0, 5.5)], Stroke::new(2.6, SUCCESS));
            p.line_segment([c + Vec2::new(-2.0, 5.5), c + Vec2::new(8.0, -5.0)], Stroke::new(2.6, SUCCESS));
        }
        Phase::Syncing | Phase::Indexing | Phase::Connecting => {
            p.circle_filled(c, 16.0, Color32::from_rgb(0xe0, 0xeb, 0xff));
            let a0 = (t * 3.0) as f32;
            for k in 0..2 {
                let start = a0 + k as f32 * std::f32::consts::PI;
                let pts: Vec<Pos2> = (0..=12)
                    .map(|i| {
                        let a = start + i as f32 * 0.19;
                        c + Vec2::new(a.cos(), a.sin()) * 8.0
                    })
                    .collect();
                let end = *pts.last().unwrap();
                p.add(egui::Shape::line(pts, Stroke::new(2.4, PRIMARY)));
                p.circle_filled(end, 2.6, PRIMARY);
            }
        }
        Phase::Paused => {
            p.circle_filled(c, 16.0, SUBTLE);
            p.rect_filled(Rect::from_center_size(c + Vec2::new(-3.5, 0.0), Vec2::new(3.5, 12.0)), 1.0, TEXT_SUBTLE);
            p.rect_filled(Rect::from_center_size(c + Vec2::new(3.5, 0.0), Vec2::new(3.5, 12.0)), 1.0, TEXT_SUBTLE);
        }
        Phase::NotSetUp => {
            p.circle_filled(c, 16.0, Color32::from_rgb(0xe0, 0xeb, 0xff));
            p.line_segment([c + Vec2::new(-6.0, 0.0), c + Vec2::new(6.0, 0.0)], Stroke::new(2.4, PRIMARY));
            p.line_segment([c + Vec2::new(0.0, -6.0), c + Vec2::new(0.0, 6.0)], Stroke::new(2.4, PRIMARY));
        }
        Phase::Offline(_) => {
            p.circle_filled(c, 16.0, Color32::from_rgb(0xfd, 0xf1, 0xdc));
            p.circle_stroke(c, 7.5, Stroke::new(2.2, WARNING));
            p.line_segment([c + Vec2::new(-5.5, 5.5), c + Vec2::new(5.5, -5.5)], Stroke::new(2.2, WARNING));
        }
        Phase::Error(_) => {
            p.circle_filled(c, 16.0, Color32::from_rgb(0xfb, 0xe4, 0xe6));
            p.line_segment([c + Vec2::new(0.0, -7.0), c + Vec2::new(0.0, 2.0)], Stroke::new(2.6, ALERT));
            p.circle_filled(c + Vec2::new(0.0, 6.5), 1.6, ALERT);
        }
    }
}

/// The app mark: an open box drawn from simple shapes.
fn logo(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(7), PRIMARY);
    let c = rect.center();
    let s = Stroke::new(1.8, Color32::WHITE);
    let top = [c + Vec2::new(-7.0, -2.0), c + Vec2::new(0.0, -6.0), c + Vec2::new(7.0, -2.0), c + Vec2::new(0.0, 2.0)];
    p.add(egui::Shape::closed_line(top.to_vec(), s));
    p.line_segment([c + Vec2::new(-7.0, -2.0), c + Vec2::new(-7.0, 4.0)], s);
    p.line_segment([c + Vec2::new(7.0, -2.0), c + Vec2::new(7.0, 4.0)], s);
    p.line_segment([c + Vec2::new(0.0, 2.0), c + Vec2::new(0.0, 8.0)], s);
    p.line_segment([c + Vec2::new(-7.0, 4.0), c + Vec2::new(0.0, 8.0)], s);
    p.line_segment([c + Vec2::new(7.0, 4.0), c + Vec2::new(0.0, 8.0)], s);
}

/// A rounded tile with the file's extension, coloured by type.
fn file_tile(ui: &mut egui::Ui, name: &str, kind: Kind) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(34.0, 34.0), Sense::hover());
    let p = ui.painter();
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_lowercase()).unwrap_or_default();
    let (fill, fg) = match ext.as_str() {
        "jpg" | "jpeg" | "png" | "heic" | "gif" | "webp" => (Color32::from_rgb(0xe9, 0xf6, 0xe9), SUCCESS),
        "mp4" | "mov" | "mkv" | "avi" => (Color32::from_rgb(0xf1, 0xe8, 0xfb), Color32::from_rgb(0x6a, 0x2c, 0xb8)),
        "mp3" | "wav" | "m4a" | "flac" => (Color32::from_rgb(0xfd, 0xf1, 0xdc), WARNING),
        "pdf" => (Color32::from_rgb(0xfb, 0xe4, 0xe6), ALERT),
        "doc" | "docx" | "pages" | "txt" | "md" | "rtf" => (Color32::from_rgb(0xe0, 0xeb, 0xff), PRIMARY),
        "xls" | "xlsx" | "numbers" | "csv" => (Color32::from_rgb(0xe3, 0xf3, 0xec), SUCCESS),
        _ => (SUBTLE, TEXT_SUBTLE),
    };
    let is_folder = matches!(kind, Kind::FolderCreated) || (kind == Kind::Note);
    p.rect_filled(rect, CornerRadius::same(8), fill);
    if is_folder {
        let r = Rect::from_center_size(rect.center() + Vec2::new(0.0, 1.5), Vec2::new(20.0, 14.0));
        p.rect_filled(Rect::from_min_size(r.min - Vec2::new(0.0, 3.0), Vec2::new(9.0, 5.0)), 1.5, PRIMARY);
        p.rect_filled(r, 2.0, PRIMARY);
    } else {
        let label: String = if ext.is_empty() { "FILE".into() } else { ext.chars().take(4).collect::<String>().to_uppercase() };
        p.text(rect.center(), egui::Align2::CENTER_CENTER, label, FontId::proportional(9.5), fg);
    }
    if kind == Kind::Conflict {
        p.circle_filled(rect.right_bottom() - Vec2::new(4.0, 4.0), 5.0, WARNING);
        p.text(rect.right_bottom() - Vec2::new(4.0, 4.0), egui::Align2::CENTER_CENTER, "!", FontId::proportional(8.0), Color32::WHITE);
    }
}

fn kind_text(k: Kind) -> &'static str {
    match k {
        Kind::Uploaded => "Uploaded to your NAS",
        Kind::Downloaded => "Downloaded from your NAS",
        Kind::DeletedOnNas => "Removed from your NAS",
        Kind::MovedToTrash => "Moved to the Trash",
        Kind::Conflict => "Conflicted copy made",
        Kind::FolderCreated => "Folder added",
        Kind::Note => "Removed from this Mac (kept on NAS)",
    }
}

#[derive(Clone, Copy)]
enum Glyph {
    Folder,
}

/// A borderless 30 px button with a hand-drawn icon.
fn icon_button(ui: &mut egui::Ui, glyph: Glyph, tip: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::click());
    let p = ui.painter();
    if resp.hovered() {
        p.rect_filled(rect, CornerRadius::same(8), SUBTLE);
    }
    let c = rect.center();
    let s = Stroke::new(1.6, TEXT);
    match glyph {
        Glyph::Folder => {
            let body = Rect::from_center_size(c + Vec2::new(0.0, 1.5), Vec2::new(16.0, 11.0));
            p.rect_stroke(body, 2.0, s, StrokeKind::Middle);
            p.line_segment([body.left_top(), body.left_top() + Vec2::new(0.0, -2.5)], s);
            p.line_segment([body.left_top() + Vec2::new(0.0, -2.5), body.left_top() + Vec2::new(6.0, -2.5)], s);
            p.line_segment([body.left_top() + Vec2::new(6.0, -2.5), body.left_top() + Vec2::new(7.5, 0.0)], s);
        }
    }
    resp.on_hover_text(tip)
}

fn reveal(path: &std::path::Path) {
    let _ = std::process::Command::new("/usr/bin/open").arg("-R").arg(path).spawn();
}

fn open(path: &std::path::Path) {
    let _ = std::process::Command::new("/usr/bin/open").arg(path).spawn();
}

impl App {
    pub fn draw(&mut self, root: &mut egui::Ui) {
        self.frames += 1;
        let ctx = root.ctx().clone();
        self.poll_work(&ctx);
        if self.view == View::SignIn {
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(SUBTLE).inner_margin(Margin::same(20)))
                .show(root, |ui| self.sign_in(ui));
            return;
        }
        let status = self.status.lock().map(|s| s.clone()).unwrap_or_default();
        let t = ctx.input(|i| i.time);

        egui::Panel::top("header")
            .frame(egui::Frame::new().fill(BG).inner_margin(Margin { left: 16, right: 10, top: 12, bottom: 8 }))
            .show_separator_line(false)
            .show(root, |ui| self.header(ui));

        egui::Panel::top("status")
            .frame(egui::Frame::new().fill(BG).inner_margin(Margin { left: 16, right: 16, top: 4, bottom: 12 }))
            .show_separator_line(false)
            .show(root, |ui| self.status_block(ui, &status, t));

        egui::Panel::bottom("footer")
            .frame(
                egui::Frame::new()
                    .fill(SUBTLE)
                    .inner_margin(Margin { left: 16, right: 12, top: 10, bottom: 10 }),
            )
            .show_separator_line(false)
            .show(root, |ui| self.footer(ui, &status));

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG).inner_margin(Margin { left: 8, right: 8, top: 0, bottom: 4 }))
            .show(root, |ui| match self.view {
                View::Main => self.main_body(ui, &status),
                View::Preferences => self.preferences(ui),
                View::ChooseFolders => self.choose_folders(ui),
                View::Share => self.share_view(ui),
                View::SignIn => {}
            });

        if matches!(status.phase, Phase::Syncing | Phase::Indexing) {
            ctx.request_repaint_after(std::time::Duration::from_millis(33));
        } else {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            logo(ui);
            ui.add_space(2.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(RichText::new("HomeBox").apple(15.0).semibold());
                let via = self.status.lock().map(|s| s.transport.clone()).unwrap_or_default();
                let via = if via.contains("peer-to-peer") { " · encrypted" } else if via.contains("HTTP/3") { " · HTTP/3" } else if via.contains("TCP") { " · HTTPS" } else { "" };
                ui.add(egui::Label::new(RichText::new(format!("{}{via}", self.settings.nas_label())).apple(11.5).color(TEXT_SUBTLE)).truncate());
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.menu_button(RichText::new("•••").apple(12.0).color(TEXT), |ui| {
                    ui.set_min_width(200.0);
                    if ui.button("Preferences…").clicked() {
                        self.draft = self.settings.clone();
                        self.view = View::Preferences;
                        ui.close();
                    }
                    if ui.button("Choose folders to sync…").clicked() {
                        self.load_nas_folders(ui.ctx());
                        self.view = View::ChooseFolders;
                        ui.close();
                    }
                    if ui.button("Sync now").clicked() {
                        let _ = self.tx.send(Command::SyncNow);
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Quit HomeBox").clicked() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
                if icon_button(ui, Glyph::Folder, "Open your HomeBox folder").clicked() {
                    let p = self.settings.local_root();
                    let _ = std::fs::create_dir_all(&p);
                    open(&p);
                }
            });
        });
    }

    fn status_block(&mut self, ui: &mut egui::Ui, s: &sync::Status, t: f64) {
        egui::Frame::new()
            .fill(SUBTLE)
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    status_icon(ui, &s.phase, t);
                    let (title, sub, sub_color) = status_text(s, &self.settings);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.add(egui::Label::new(RichText::new(title).apple(15.5).semibold()).truncate());
                        ui.add(egui::Label::new(RichText::new(sub).apple(12.0).color(sub_color)).truncate());
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if s.paused {
                            if ui.button(RichText::new("Resume").color(PRIMARY)).clicked() {
                                let _ = self.tx.send(Command::Resume);
                                let _ = self.tx.send(Command::SyncNow);
                            }
                        } else if self.settings.is_configured() {
                            ui.menu_button("Pause ▾", |ui| {
                                ui.set_min_width(170.0);
                                ui.label(RichText::new("Pause syncing").apple(11.5).color(TEXT_SUBTLE));
                                for (label, until) in pause_choices(Local::now()) {
                                    if ui.button(label).clicked() {
                                        let _ = self.tx.send(Command::Pause(until));
                                        if let Ok(mut st) = self.status.lock() {
                                            st.paused = true;
                                            st.paused_until = until;
                                            st.phase = Phase::Paused;
                                        }
                                        ui.close();
                                    }
                                }
                            });
                        } else if ui.button(RichText::new("Sign in").color(PRIMARY)).clicked() {
                            self.view = View::SignIn;
                        }
                    });
                });
                if let Some(tr) = &s.transfer {
                    ui.add_space(6.0);
                    let frac = if tr.total == 0 { 1.0 } else { tr.done as f32 / tr.total as f32 };
                    ui.add(egui::ProgressBar::new(frac).desired_height(5.0).fill(PRIMARY).corner_radius(CornerRadius::same(3)));
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("{} {}", if tr.upload { "↑" } else { "↓" }, file_name_of(&tr.path)))
                                .apple(11.5)
                                .color(TEXT_SUBTLE),
                        )
                        .truncate(),
                    );
                }
            });
    }

    fn main_body(&mut self, ui: &mut egui::Ui, s: &sync::Status) {
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            tab(ui, &mut self.tab, Tab::Activity, "Activity".into());
            if self.settings.uses_server() {
                let before = self.tab;
                tab(ui, &mut self.tab, Tab::Links, "Links".into());
                if self.tab == Tab::Links && (before != Tab::Links || !self.links_loaded) {
                    self.refresh_links(ui.ctx());
                }
            } else if self.tab == Tab::Links {
                self.tab = Tab::Activity;
            }
            let issues = if s.issues.is_empty() { "Sync issues".to_string() } else { format!("Sync issues ({})", s.issues.len()) };
            tab(ui, &mut self.tab, Tab::Issues, issues);
        });
        let r = ui.available_rect_before_wrap();
        ui.painter().hline(r.x_range(), r.top(), Stroke::new(1.0, BORDER));
        ui.add_space(4.0);

        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.tab {
            Tab::Activity => {
                if !self.settings.is_configured() {
                    empty(ui, "Sign in to start syncing", "Sign in with your HomeBox account to keep this folder the same as your NAS.");
                    ui.vertical_centered(|ui| {
                        if primary_button(ui, "Sign in").clicked() {
                            self.view = View::SignIn;
                        }
                    });
                } else if s.activity.is_empty() {
                    empty(ui, "No recent activity", "To view recent activity, add files to your HomeBox folder.");
                } else {
                    for a in s.activity.iter().take(150) {
                        self.activity_row(ui, a);
                    }
                }
            }
            Tab::Links => self.links_tab(ui),
            Tab::Issues => {
                if s.issues.is_empty() {
                    empty(ui, "Everything looks good here.", "You don't have any sync issues.");
                } else {
                    for i in &s.issues {
                        egui::Frame::new().inner_margin(Margin::symmetric(8, 6)).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let (rc, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
                                ui.painter().circle_filled(rc.center(), 9.0, Color32::from_rgb(0xfb, 0xe4, 0xe6));
                                ui.painter().text(rc.center(), egui::Align2::CENTER_CENTER, "!", FontId::proportional(12.0), ALERT);
                                ui.vertical(|ui| {
                                    ui.add(egui::Label::new(RichText::new(file_name_of(&i.path)).semibold()).truncate());
                                    ui.add(egui::Label::new(RichText::new(&i.message).apple(11.5).color(TEXT_SUBTLE)).wrap());
                                });
                            });
                        });
                    }
                }
            }
        });
    }

    fn activity_row(&mut self, ui: &mut egui::Ui, a: &sync::Activity) {
        let id = ui.make_persistent_id(("row", &a.path, a.when.timestamp_nanos_opt()));
        let hovered = ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
        let resp = egui::Frame::new()
            .fill(if hovered { SUBTLE } else { BG })
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(8, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    file_tile(ui, file_name_of(&a.path), a.kind);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.set_max_width(ui.available_width() - 70.0);
                        ui.add(egui::Label::new(RichText::new(file_name_of(&a.path)).apple(13.0)).truncate());
                        let mut sub = format!("{} · {}", kind_text(a.kind), ago(a.when));
                        if a.size > 0 {
                            sub = format!("{} · {}", sub, sync::human_bytes(a.size));
                        }
                        ui.add(egui::Label::new(RichText::new(sub).apple(11.5).color(TEXT_SUBTLE)).truncate());
                    });
                    if hovered && !matches!(a.kind, Kind::DeletedOnNas | Kind::MovedToTrash | Kind::Note) {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if self.settings.uses_server() && ui.small_button("Share").on_hover_text("Make a share link").clicked() {
                                self.open_share(&a.path);
                            }
                            if ui.small_button("Show").on_hover_text("Show in Finder").clicked() {
                                let mut p = self.settings.local_root();
                                for part in a.path.split('/') {
                                    p.push(part);
                                }
                                reveal(&p);
                            }
                        });
                    }
                });
            })
            .response;
        let now_hover = ui.rect_contains_pointer(resp.rect);
        ui.ctx().data_mut(|d| d.insert_temp(id, now_hover));
    }

    fn footer(&mut self, ui: &mut egui::Ui, s: &sync::Status) {
        let full = ui.max_rect().expand2(Vec2::new(16.0, 10.0));
        ui.painter().hline(full.x_range(), full.top(), Stroke::new(1.0, BORDER));
        if !self.settings.is_configured() {
            ui.label(RichText::new("Not connected to a NAS yet").apple(11.5).color(TEXT_SUBTLE));
            return;
        }
        ui.horizontal(|ui| {
            let mut text = format!("{} files · {}", s.file_count, sync::human_bytes(s.total_bytes));
            if let Some(f) = s.nas_free {
                text.push_str(&format!(" · {} free on NAS", sync::human_bytes(f)));
            }
            ui.label(RichText::new(text).apple(11.5).color(TEXT_SUBTLE));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(t) = s.last_sync {
                    ui.label(RichText::new(format!("Checked {}", ago(t))).apple(11.5).color(TEXT_SUBTLE));
                }
            });
        });
    }

    fn load_nas_folders(&mut self, ctx: &egui::Context) {
        let names = self.settings.excluded_folders.clone();
        self.set_folders(names);
        self.folders_loading = true;
        self.job(ctx, |s| {
            Work::Folders((|| {
                let mut r = sync::make_remote(s)?;
                r.connect()?;
                let all = r.list(&[])?;
                Ok(all.into_iter().filter(|(k, m)| m.dir && !k.contains('/')).map(|(k, _)| k).collect())
            })())
        });
    }

    fn set_folders(&mut self, mut names: Vec<String>) {
        for x in &self.settings.excluded_folders {
            if !names.contains(x) {
                names.push(x.clone());
            }
        }
        names.sort_by_key(|n| n.to_lowercase());
        names.dedup();
        self.nas_folders = names.clone();
        self.folder_choice = names.into_iter().map(|n| { let on = !self.settings.excluded_folders.contains(&n); (n, on) }).collect();
    }

    fn links_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            if ui.button("Share a file…").clicked() {
                if let Some(p) = rfd::FileDialog::new().set_directory(self.settings.local_root()).pick_file() {
                    self.share_picked(&p);
                }
            }
            if ui.button("Share a folder…").clicked() {
                if let Some(p) = rfd::FileDialog::new().set_directory(self.settings.local_root()).pick_folder() {
                    self.share_picked(&p);
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("Refresh").clicked() {
                    self.refresh_links(ui.ctx());
                }
            });
        });
        if let Some(m) = &self.links_msg {
            ui.label(RichText::new(m).apple(11.5).color(ALERT));
        }
        if let Some(first) = self.links.iter().find(|l| !l.revoked) {
            let (text, col) = if link_is_public(&first.url) {
                ("● Links open from anywhere", SUCCESS)
            } else {
                ("○ Links open on your home network only. Turn on “public links” in HomeBox Server to share with anyone.", WARNING)
            };
            ui.horizontal(|ui| {
                ui.add_space(8.0);
                ui.add(egui::Label::new(RichText::new(text).apple(11.0).color(col)).wrap());
            });
        }
        if self.links.is_empty() {
            empty(ui, "No share links yet", "Share a file or folder with a password. Links expire and you can turn them off at any time.");
            return;
        }
        let mut revoke = None;
        for l in self.links.iter().rev() {
            egui::Frame::new().inner_margin(Margin::symmetric(8, 6)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    file_tile(ui, file_name_of(&l.path), if l.dir { Kind::FolderCreated } else { Kind::Uploaded });
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.set_max_width(ui.available_width() - 110.0);
                        ui.add(egui::Label::new(RichText::new(file_name_of(&l.path)).apple(13.0)).truncate());
                        let state = if l.revoked {
                            "Turned off".to_string()
                        } else {
                            match l.expires {
                                Some(e) if e <= Local::now().timestamp() => "Expired".to_string(),
                                Some(e) => format!("Until {}", DateTime::from_timestamp(e, 0).map(|d| d.with_timezone(&Local).format("%b %-d, %-I:%M %p").to_string()).unwrap_or_default()),
                                None => "No end date".to_string(),
                            }
                        };
                        let mut sub = format!("{state} · opened {} times", l.downloads);
                        if l.email.is_some() {
                            sub.push_str(" · email code");
                        }
                        ui.add(egui::Label::new(RichText::new(sub).apple(11.5).color(if l.revoked { TEXT_SUBTLE } else { SUCCESS })).truncate());
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !l.revoked {
                            if ui.small_button("Turn off").clicked() {
                                revoke = Some(l.id.clone());
                            }
                            if ui.small_button("Copy").on_hover_text(&l.url).clicked() {
                                ui.ctx().copy_text(l.url.clone());
                            }
                        }
                    });
                });
            });
        }
        if let Some(id) = revoke {
            self.job(ui.ctx(), move |s| Work::Revoked(Self::server(s).and_then(|mut r| r.revoke_link(&id))));
        }
    }

    fn share_picked(&mut self, p: &std::path::Path) {
        let root = self.settings.local_root();
        match p.strip_prefix(&root) {
            Ok(rel) if !rel.as_os_str().is_empty() => self.open_share(&rel.to_string_lossy().replace('\\', "/")),
            _ => self.links_msg = Some("Pick something inside your HomeBox folder".into()),
        }
    }

    fn share_view(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button("←").clicked() {
                self.view = View::Main;
            }
            ui.label(RichText::new("Share link").apple(15.0).semibold());
        });
        ui.add(egui::Label::new(RichText::new(&self.share.path).apple(12.5).color(TEXT_SUBTLE)).truncate());
        if let Some(l) = self.share.done.clone() {
            section(ui, "Link ready", |ui| {
                ui.add(egui::Label::new(RichText::new(&l.url).apple(12.5).color(PRIMARY)).wrap());
                ui.horizontal(|ui| {
                    if primary_button(ui, "Copy link").clicked() {
                        ui.ctx().copy_text(l.url.clone());
                    }
                    if ui.button("Copy password").clicked() {
                        ui.ctx().copy_text(self.share.password.clone());
                    }
                });
                ui.label(RichText::new("Send the password separately from the link (for example by text message).").apple(11.5).color(TEXT_SUBTLE));
            });
            ui.add_space(8.0);
            if ui.button("Done").clicked() {
                self.view = View::Main;
                self.tab = Tab::Links;
            }
            return;
        }
        section(ui, "Access", |ui| {
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(Vec2::new(104.0, 22.0), Layout::left_to_right(Align::Center), |ui| {
                    ui.set_min_width(104.0);
                    ui.label(RichText::new("Expires").apple(12.5));
                });
                egui::ComboBox::from_id_salt("expiry").selected_text(EXPIRY[self.share.expiry].0).show_ui(ui, |ui| {
                    for (i, (label, _)) in EXPIRY.iter().enumerate() {
                        ui.selectable_value(&mut self.share.expiry, i, *label);
                    }
                });
            });
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(Vec2::new(104.0, 22.0), Layout::left_to_right(Align::Center), |ui| {
                    ui.set_min_width(104.0);
                    ui.label(RichText::new("Password").apple(12.5));
                });
                ui.add(egui::TextEdit::singleline(&mut self.share.password).desired_width(ui.available_width() - 80.0));
                if ui.small_button("New").clicked() {
                    self.share.password = random_password();
                }
            });
            field(ui, "Email code", &mut self.share.email, "optional: who gets a one-time code");
            ui.label(RichText::new("Anyone opening the link needs the password. With an email address, they also need a 6-digit code sent there (the server needs an email account for this).").apple(11.5).color(TEXT_SUBTLE));
        });
        if let Some(e) = &self.share.error {
            ui.label(RichText::new(e).apple(11.5).color(ALERT));
        }
        ui.add_space(8.0);
        let ok = self.share.password.chars().count() >= 8 && !self.share.busy;
        if ui.add_enabled(ok, egui::Button::new(RichText::new(if self.share.busy { "Making link…" } else { "Make link" }).color(Color32::WHITE)).fill(PRIMARY)).clicked() {
            self.share.busy = true;
            let req = NewLinkReq {
                path: self.share.path.clone(),
                expires_hours: EXPIRY[self.share.expiry].1,
                password: self.share.password.clone(),
                email: Some(self.share.email.trim().to_string()).filter(|e| !e.is_empty()),
            };
            self.job(ui.ctx(), move |s| Work::Created(Self::server(s).and_then(|mut r| r.create_link(&req))));
        }
        if self.share.password.chars().count() < 8 {
            ui.label(RichText::new("The password needs at least 8 characters.").apple(11.5).color(TEXT_SUBTLE));
        }
    }

    fn choose_folders(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button("←").clicked() {
                self.view = View::Main;
            }
            ui.label(RichText::new("Choose folders to sync").apple(15.0).semibold());
        });
        ui.label(RichText::new("Unticked folders stay on your NAS and are removed from this Mac.").apple(12.0).color(TEXT_SUBTLE));
        ui.add_space(6.0);
        egui::ScrollArea::vertical().max_height(ui.available_height() - 44.0).show(ui, |ui| {
            let online = !matches!(self.status.lock().map(|s| s.phase.clone()), Ok(Phase::Offline(_)) | Ok(Phase::Connecting));
            if !online {
                ui.label(RichText::new("Your NAS can't be reached right now, so only folders you already unticked are listed. Connect at home or over your VPN to see all folders.").apple(11.5).color(WARNING));
                ui.add_space(4.0);
            }
            if self.folders_loading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new("Reading folders on your NAS…").apple(12.0).color(TEXT_SUBTLE));
                });
            }
            if self.folder_choice.is_empty() && !self.folders_loading {
                empty(ui, "No folders on your NAS yet", "Folders you add to HomeBox show up here.");
            }
            let all = self.folder_choice.iter().all(|(_, on)| *on);
            let mut all2 = all;
            if !self.folder_choice.is_empty() && ui.checkbox(&mut all2, RichText::new("Select all folders").semibold()).changed() {
                for f in self.folder_choice.iter_mut() {
                    f.1 = all2;
                }
            }
            for (name, on) in self.folder_choice.iter_mut() {
                ui.checkbox(on, name.as_str());
            }
        });
        ui.with_layout(Layout::bottom_up(Align::Max), |ui| {
            ui.horizontal(|ui| {
                if primary_button(ui, "Update").clicked() {
                    let mut s = self.settings.clone();
                    s.excluded_folders = self.folder_choice.iter().filter(|(_, on)| !*on).map(|(n, _)| n.clone()).collect();
                    self.apply_settings(s);
                    self.view = View::Main;
                }
                if ui.button("Cancel").clicked() {
                    self.view = View::Main;
                }
            });
        });
    }

    fn submit_auth(&mut self, ctx: &egui::Context) {
        let f = &mut self.signin;
        f.message = None;
        let username = f.username.trim().to_lowercase();
        if f.address.trim().is_empty() || username.is_empty() || f.password.is_empty() {
            f.message = Some(("Fill in the server address, your user name and your password.".into(), false));
            return;
        }
        if f.register {
            if !homebox::server::valid_username(&username) {
                f.message = Some(("Use 3 to 32 lower-case letters or digits for your user name.".into(), false));
                return;
            }
            if f.password.chars().count() < homebox::server::MIN_PASSWORD {
                f.message = Some((format!("Choose a password of at least {} characters.", homebox::server::MIN_PASSWORD), false));
                return;
            }
            if f.password != f.repeat {
                f.message = Some(("The two passwords aren't the same.".into(), false));
                return;
            }
        }
        f.busy = true;
        let address = f.address.trim().to_string();
        let register = f.register;
        let creds = Credentials { username, password: f.password.clone(), device: self.settings.device_name.clone(), setup_code: f.setup_code.trim().to_string() };
        let tx = self.work_tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let res = (|| -> Result<AuthOutcome, String> {
                let mut r = homebox::net::first_contact(&address)?;
                let (reply, fp) = r.account(register, &creds)?;
                let Some(token) = reply.token.clone() else {
                    return Ok(AuthOutcome { address, token: None, fp, me: None, message: reply.message });
                };
                let p = if homebox::net::looks_like_server_id(&address) {
                    homebox::proto::Pairing { v: 1, name: "HomeBox".into(), node: address.trim().to_string(), token: token.clone(), ..Default::default() }
                } else {
                    let (host, port) = homebox::net::parse_address(&address).ok_or("bad address")?;
                    homebox::proto::Pairing { v: 1, name: host.clone(), hosts: vec![host], port, fp: fp.clone(), token: token.clone(), node: String::new() }
                };
                let me = HttpRemote::new(p)?.me()?;
                Ok(AuthOutcome { address, token: Some(token), fp, me: Some(me), message: reply.message })
            })();
            let _ = tx.send(Work::Auth(res));
            ctx.request_repaint();
        });
    }

    fn finish_auth(&mut self, o: AuthOutcome) {
        let (Some(token), Some(me)) = (o.token, o.me) else {
            // Waiting for the owner's approval.
            self.signin.register = false;
            self.signin.password.clear();
            self.signin.repeat.clear();
            self.signin.message = Some((o.message, true));
            return;
        };
        // Same address as before but another identity: someone may be posing as the server.
        let changed_cert = !o.fp.is_empty() && !self.settings.server_fp.is_empty() && self.settings.server_fp != o.fp;
        let changed_node = !me.node.is_empty() && !self.settings.server_node.is_empty() && self.settings.server_node != me.node;
        if self.settings.server_address.trim() == o.address && (changed_cert || changed_node) {
            self.signin.message = Some((
                "This server's identity changed since you last signed in. If you reinstalled the server, press “Forget this server” and sign in again.".into(),
                false,
            ));
            return;
        }
        let mut s = self.settings.clone();
        s.custom_remote_path.clear();
        s.server_address = o.address;
        s.server_user = me.username.clone();
        s.server_fp = o.fp;
        // From now on always the same connection: peer-to-peer by Server ID.
        s.server_node = me.node.clone();
        s.server_hosts = me.hosts.clone();
        s.server_port = me.port;
        s.server_name = me.server_name.clone();
        s.server_owner = me.owner;
        if let Err(e) = config::token_set(&s.token_key(), &token) {
            self.signin.message = Some((format!("Couldn't save your sign-in in the keychain: {e}"), false));
            return;
        }
        self.signin.password.clear();
        self.signin.repeat.clear();
        self.signin.message = None;
        self.apply_settings(s);
        self.view = View::Main;
        self.tab = Tab::Activity;
    }

    fn sign_out(&mut self, ctx: &egui::Context) {
        let key = self.settings.token_key();
        self.job(ctx, |s| {
            if let Ok(mut r) = Self::server(s) {
                r.logout();
            }
            Work::UserChanged(Ok(()))
        });
        config::token_delete(&key);
        let mut s = self.settings.clone();
        s.server_user.clear();
        s.server_owner = false;
        self.signin.username.clear();
        self.signin.address = s.server_address.clone();
        self.apply_settings(s);
        self.links.clear();
        self.users.clear();
        self.view = View::SignIn;
    }

    fn sign_in(&mut self, ui: &mut egui::Ui) {
        let w = ui.available_width().min(340.0);
        ui.add_space((ui.available_height() * 0.08).min(48.0));
        ui.vertical_centered(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
            let p = ui.painter();
            p.rect_filled(rect, CornerRadius::same(14), PRIMARY);
            let c = rect.center();
            let st = Stroke::new(3.0, Color32::WHITE);
            let k = 1.9;
            let top = [c + Vec2::new(-7.0, -2.0) * k, c + Vec2::new(0.0, -6.0) * k, c + Vec2::new(7.0, -2.0) * k, c + Vec2::new(0.0, 2.0) * k];
            p.add(egui::Shape::closed_line(top.to_vec(), st));
            p.line_segment([c + Vec2::new(-7.0, -2.0) * k, c + Vec2::new(-7.0, 4.0) * k], st);
            p.line_segment([c + Vec2::new(7.0, -2.0) * k, c + Vec2::new(7.0, 4.0) * k], st);
            p.line_segment([c + Vec2::new(0.0, 2.0) * k, c + Vec2::new(0.0, 8.0) * k], st);
            p.line_segment([c + Vec2::new(-7.0, 4.0) * k, c + Vec2::new(0.0, 8.0) * k], st);
            p.line_segment([c + Vec2::new(7.0, 4.0) * k, c + Vec2::new(0.0, 8.0) * k], st);
            ui.add_space(14.0);
            let title = if self.signin.register { "Create your account" } else { "Sign in to HomeBox" };
            ui.label(RichText::new(title).apple(21.0).semibold());
            ui.add_space(2.0);
            let sub = if self.signin.register { "Your files stay on your own NAS." } else { "Your own cloud folder, on your own NAS." };
            ui.label(RichText::new(sub).apple(13.0).color(TEXT_SUBTLE));
        });
        ui.add_space(18.0);
        let mut submit = false;
        let mut search = !self.searched;
        ui.vertical_centered(|ui| {
            egui::Frame::new().fill(BG).corner_radius(CornerRadius::same(14)).inner_margin(Margin::same(18)).show(ui, |ui| {
                ui.set_width(w - 36.0);
                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    let f = &mut self.signin;
                    let input = |ui: &mut egui::Ui, label: &str, v: &mut String, hint: &str, password: bool| {
                        ui.label(RichText::new(label).apple(12.5).color(TEXT_SUBTLE));
                        let r = egui::Frame::new()
                            .fill(SUBTLE)
                            .stroke(Stroke::new(1.0, Color32::from_rgb(0xdd, 0xda, 0xd5)))
                            .corner_radius(CornerRadius::same(9))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.add(egui::TextEdit::singleline(v).hint_text(hint).password(password).frame(egui::Frame::NONE).desired_width(f32::INFINITY).font(FontId::proportional(14.0)))
                            })
                            .inner;
                        ui.add_space(6.0);
                        r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
                    };
                    submit |= input(ui, "Server", &mut f.address, "Server ID (shown when you install the server)", false);
                    if !self.found.is_empty() {
                        for found in self.found.clone() {
                            ui.horizontal(|ui| {
                                let id = &found.node;
                                let short = format!("{}…{}", &id[..6.min(id.len())], &id[id.len().saturating_sub(4)..]);
                                ui.label(RichText::new(format!("● {} ({short}) found on this network", found.name)).apple(12.0).color(SUCCESS))
                                    .on_hover_text("Check that this ID matches the one in the HomeBox Server app before you sign in.");
                                if f.address.trim() != found.node && ui.small_button("Use").clicked() {
                                    f.address = found.node.clone();
                                }
                            });
                        }
                        ui.add_space(4.0);
                    } else if !self.searching {
                        if ui.add(egui::Button::new(RichText::new("Find my server on this network").apple(12.0).color(PRIMARY)).frame(false)).clicked() {
                            search = true;
                        }
                        ui.add_space(4.0);
                    } else {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(RichText::new("Looking on this network…").apple(12.0).color(TEXT_SUBTLE));
                        });
                    }
                    submit |= input(ui, "User name", &mut f.username, "", false);
                    submit |= input(ui, "Password", &mut f.password, "", true);
                    if f.register {
                        submit |= input(ui, "Repeat password", &mut f.repeat, "", true);
                        submit |= input(ui, "Setup code (only for a brand-new server)", &mut f.setup_code, "shown in the HomeBox Server app", false);
                    }
                    ui.add_space(4.0);
                    let label = match (f.busy, f.register) {
                        (true, _) => "Please wait…",
                        (false, true) => "Create account",
                        (false, false) => "Sign in",
                    };
                    let b = egui::Button::new(RichText::new(label).apple(14.0).color(Color32::WHITE)).fill(PRIMARY).min_size(Vec2::new(0.0, 38.0)).corner_radius(CornerRadius::same(9));
                    let busy = f.busy;
                    ui.vertical_centered_justified(|ui| {
                        if ui.add_enabled(!busy, b).clicked() {
                            submit = true;
                        }
                    });
                    if let Some((m, ok)) = &f.message {
                        ui.add_space(6.0);
                        ui.add(egui::Label::new(RichText::new(m).apple(12.0).color(if *ok { SUCCESS } else { ALERT })).wrap());
                    }
                });
            });
            ui.add_space(12.0);
            let switch = if self.signin.register { "I already have an account" } else { "New here? Create an account" };
            if ui.add(egui::Button::new(RichText::new(switch).apple(13.0).color(PRIMARY)).frame(false)).clicked() {
                self.signin.register = !self.signin.register;
                self.signin.message = None;
            }
            if !self.settings.server_fp.is_empty() && self.settings.server_user.is_empty() {
                if ui.add(egui::Button::new(RichText::new("Forget this server").apple(12.0).color(TEXT_SUBTLE)).frame(false)).clicked() {
                    let mut s = self.settings.clone();
                    s.server_fp.clear();
                    s.server_hosts.clear();
                    self.apply_settings(s);
                    self.signin.message = None;
                }
            }
            ui.add_space(6.0);
            ui.add_space(6.0);
            ui.collapsing(RichText::new("Where is the HomeBox server?").apple(12.0).color(TEXT_SUBTLE), |ui| {
                ui.set_max_width(w);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "HomeBox Server is a separate Mac app. Run it on the Mac mini at home that keeps the files. \
                             At home this Mac finds it by itself; away from home, type its Server ID (the server app shows it). \
                             Then create your account with a user name and password. No ports need to be opened on your router: \
                             the connection is end-to-end encrypted and both sides only connect outward.",
                        )
                        .apple(11.5)
                        .color(TEXT_SUBTLE),
                    )
                    .wrap(),
                );
            });
        });
        if search && !self.searching {
            self.searched = true;
            self.searching = true;
            self.job(ui.ctx(), |_| Work::Found(homebox::server::discover(std::time::Duration::from_millis(1500))));
        }
        if submit && !self.signin.busy {
            self.submit_auth(ui.ctx());
        }
    }

    fn preferences(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button("←").clicked() {
                self.draft = self.settings.clone();
                self.view = View::Main;
            }
            ui.label(RichText::new("Preferences").apple(15.0).semibold());
        });
        let mut sign_out = false;
        let mut approve: Option<String> = None;
        let mut remove: Option<String> = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).max_height(ui.available_height() - 44.0).show(ui, |ui| {
            ui.set_width(ui.available_width() - 8.0);
            section(ui, "Account", |ui| {
                ui.horizontal(|ui| {
                    let (rc, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
                    ui.painter().circle_filled(rc.center(), 17.0, Color32::from_rgb(0xe0, 0xeb, 0xff));
                    let initial = self.settings.server_user.chars().next().unwrap_or('?').to_uppercase().to_string();
                    ui.painter().text(rc.center(), egui::Align2::CENTER_CENTER, initial, FontId::proportional(15.0), PRIMARY);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        let role = if self.settings.server_owner { " · owner" } else { "" };
                        ui.label(RichText::new(format!("{}{role}", self.settings.server_user)).apple(13.5).semibold());
                        let name = if self.settings.server_name.is_empty() { "HomeBox server".to_string() } else { self.settings.server_name.clone() };
                        ui.add(egui::Label::new(RichText::new(name).apple(11.5).color(TEXT_SUBTLE)).truncate());
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Sign out").clicked() {
                            sign_out = true;
                        }
                    });
                });
            });
            if !self.settings.server_node.is_empty() {
                section(ui, "Connection", |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new("HomeBox reaches your NAS the same way at home and away: an encrypted QUIC connection that both sides start from the inside. No ports are open on your NAS or router. When a direct path isn't possible, the encrypted traffic passes through a relay that can't read it.")
                                .apple(11.5)
                                .color(TEXT_SUBTLE),
                        )
                        .wrap(),
                    );
                    ui.add_space(4.0);
                    ui.label(RichText::new("Server ID (to sign in on another device)").apple(11.5).color(TEXT_SUBTLE));
                    ui.horizontal(|ui| {
                        let id = self.settings.server_node.clone();
                        let short = format!("{}…{}", &id[..10.min(id.len())], &id[id.len().saturating_sub(6)..]);
                        ui.label(RichText::new(short).apple(12.5).family(egui::FontFamily::Monospace));
                        if ui.small_button("Copy").clicked() {
                            ui.ctx().copy_text(id);
                        }
                    });
                });
            }
            if self.settings.server_owner {
                section(ui, "People on this server", |ui| {
                    if ui.small_button("Refresh").clicked() || self.users.is_empty() && self.users_msg.is_none() && ui.ctx().cumulative_frame_nr() % 600 == 1 {
                        self.job(ui.ctx(), |s| Work::Users(Self::server(s).and_then(|mut r| r.users())));
                    }
                    if let Some(m) = &self.users_msg {
                        ui.label(RichText::new(m).apple(11.5).color(ALERT));
                    }
                    if self.users.is_empty() {
                        ui.label(RichText::new("New accounts that wait for your approval show up here.").apple(11.5).color(TEXT_SUBTLE));
                    }
                    for u in &self.users {
                        ui.horizontal(|ui| {
                            let state = if u.owner { "owner" } else if u.approved { "can sign in" } else { "waiting for you" };
                            ui.label(RichText::new(&u.name).apple(12.5));
                            ui.label(RichText::new(state).apple(11.5).color(if u.approved { TEXT_SUBTLE } else { WARNING }));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if !u.owner {
                                    if ui.small_button(if u.approved { "Remove" } else { "Decline" }).clicked() {
                                        remove = Some(u.name.clone());
                                    }
                                    if !u.approved && ui.small_button("Approve").clicked() {
                                        approve = Some(u.name.clone());
                                    }
                                }
                            });
                        });
                    }
                });
            }
            section(ui, "This Mac", |ui| {
                ui.label(RichText::new("HomeBox folder").apple(12.0).color(TEXT_SUBTLE));
                ui.horizontal(|ui| {
                    ui.add(egui::Label::new(RichText::new(&self.draft.local_folder).apple(12.5)).truncate());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Change…").clicked() {
                            if let Some(p) = rfd::FileDialog::new().pick_folder() {
                                self.draft.local_folder = p.to_string_lossy().to_string();
                            }
                        }
                    });
                });
                field(ui, "Device name", &mut self.draft.device_name, "Used in conflicted copies");
            });
            section(ui, "Syncing", |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Check for changes every").apple(12.5));
                    ui.add(egui::DragValue::new(&mut self.draft.interval_secs).range(2..=3600).suffix(" s"));
                });
                ui.label(
                    RichText::new("Deleted files are kept on the NAS in a hidden “.homebox-deleted” folder. Files changed in both places keep both versions as a conflicted copy. Traffic uses HTTP/3 (QUIC) with TLS 1.3 and falls back to HTTPS over TCP.")
                        .apple(11.5)
                        .color(TEXT_SUBTLE),
                );
                if !self.settings.server_fp.is_empty() {
                    ui.label(RichText::new(format!("Server ID {}", homebox::tls::short_fingerprint(&self.settings.server_fp))).apple(11.0).color(TEXT_SUBTLE));
                }
            });
        });
        if sign_out {
            self.sign_out(ui.ctx());
            return;
        }
        if let Some(n) = approve {
            self.job(ui.ctx(), move |s| Work::UserChanged(Self::server(s).and_then(|mut r| r.approve(&n))));
        }
        if let Some(n) = remove {
            self.job(ui.ctx(), move |s| Work::UserChanged(Self::server(s).and_then(|mut r| r.remove_user(&n))));
        }
        ui.with_layout(Layout::bottom_up(Align::Max), |ui| {
            ui.horizontal(|ui| {
                let can_save = !self.draft.local_folder.trim().is_empty();
                if ui.add_enabled(can_save, egui::Button::new(RichText::new("Save").color(Color32::WHITE)).fill(PRIMARY)).clicked() {
                    let s = self.draft.clone();
                    self.apply_settings(s);
                    self.view = View::Main;
                }
                if ui.button("Cancel").clicked() {
                    self.draft = self.settings.clone();
                    self.view = View::Main;
                }
            });
        });
    }
}

fn file_name_of(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

fn status_text(s: &sync::Status, settings: &Settings) -> (String, String, Color32) {
    match &s.phase {
        Phase::NotSetUp => ("Not signed in".into(), "Sign in to start syncing".into(), TEXT_SUBTLE),
        Phase::Connecting => ("Connecting...".into(), format!("Looking for {}", settings.nas_label()), TEXT_SUBTLE),
        Phase::Offline(_) => {
            let sub = match s.pending {
                0 => "Connect at home or over your VPN".to_string(),
                1 => "1 change waits; syncs at home or over your VPN".to_string(),
                n => format!("{n} changes wait; sync at home or over your VPN"),
            };
            ("Waiting for your NAS".into(), sub, WARNING)
        }
        Phase::Error(m) => ("Can't sync".into(), m.clone(), ALERT),
        Phase::Indexing => ("Indexing...".into(), "Looking for changes".into(), TEXT_SUBTLE),
        Phase::Paused => {
            let t = match s.paused_until {
                Some(u) => format!("Syncing paused until {}", time_label(u)),
                None => "Syncing paused".into(),
            };
            (t, "Changes wait until you resume".into(), TEXT_SUBTLE)
        }
        Phase::Syncing => {
            let title = format!("Syncing {} files", s.remaining.max(1));
            let sub = match &s.transfer {
                Some(t) if t.total > 0 => format!(
                    "{} {} of {}",
                    if t.upload { "Uploading" } else { "Downloading" },
                    sync::human_bytes(t.done),
                    sync::human_bytes(t.total)
                ),
                _ => "Syncing...".into(),
            };
            (title, sub, TEXT_SUBTLE)
        }
        Phase::UpToDate => ("Up to date".into(), "Everything is up to date".into(), TEXT_SUBTLE),
    }
}

fn tab(ui: &mut egui::Ui, cur: &mut Tab, me: Tab, label: String) {
    let sel = *cur == me;
    let text = RichText::new(label).apple(13.0).color(if sel { TEXT } else { TEXT_SUBTLE });
    let text = if sel { text.semibold() } else { text };
    let r = ui.add(egui::Button::new(text).frame(false).min_size(Vec2::new(0.0, 30.0)));
    if sel {
        let rr = r.rect;
        ui.painter().hline(rr.x_range(), rr.bottom() + 2.0, Stroke::new(2.0, PRIMARY));
    }
    if r.clicked() {
        *cur = me;
    }
}

fn empty(ui: &mut egui::Ui, title: &str, body: &str) {
    ui.add_space(50.0);
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(64.0, 52.0), Sense::hover());
        let p = ui.painter();
        p.rect_filled(Rect::from_min_size(rect.min + Vec2::new(4.0, 2.0), Vec2::new(24.0, 10.0)), 3.0, Color32::from_rgb(0xb4, 0xc8, 0xe1));
        p.rect_filled(Rect::from_min_max(rect.min + Vec2::new(4.0, 8.0), rect.max - Vec2::new(4.0, 2.0)), 6.0, Color32::from_rgb(0xe0, 0xeb, 0xff));
        p.rect_stroke(Rect::from_min_max(rect.min + Vec2::new(4.0, 8.0), rect.max - Vec2::new(4.0, 2.0)), 6.0, Stroke::new(1.5, PRIMARY), StrokeKind::Inside);
        ui.add_space(10.0);
        ui.label(RichText::new(title).apple(14.0).semibold());
        ui.add_space(2.0);
        ui.add(egui::Label::new(RichText::new(body).apple(12.0).color(TEXT_SUBTLE)).wrap());
        ui.add_space(10.0);
    });
}

fn section(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    ui.add_space(8.0);
    egui::Frame::new()
        .fill(SUBTLE)
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).apple(13.0).semibold());
            ui.add_space(2.0);
            add(ui);
        });
}

fn field(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str) {
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(Vec2::new(104.0, 22.0), Layout::left_to_right(Align::Center), |ui| {
            ui.set_min_width(104.0);
            ui.label(RichText::new(label).apple(12.5));
        });
        ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(ui.available_width()));
    });
}

fn primary_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(egui::Button::new(RichText::new(text).color(Color32::WHITE)).fill(PRIMARY))
}

/// A strong, easy-to-type password: four groups of letters and digits.
fn random_password() -> String {
    const CH: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut out = String::new();
    for g in 0..4 {
        if g > 0 {
            out.push('-');
        }
        for _ in 0..4 {
            out.push(CH[rand::random_range(0..CH.len())] as char);
        }
    }
    out
}

/// A link on a public tunnel address (not this home network).
fn link_is_public(url: &str) -> bool {
    let host = url.trim_start_matches("https://").split(['/', ':']).next().unwrap_or("");
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => !(ip.is_private() || ip.is_loopback() || ip.is_link_local()),
        Err(_) => host != "localhost" && !host.ends_with(".local"),
    }
}
