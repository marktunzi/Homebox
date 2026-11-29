//! HomeBox Server: the Mac app that keeps everyone's HomeBox files (run it on the
//! Mac mini). It shows its Server ID, whether it can be reached, live numbers,
//! accounts waiting for approval and recent activity. No ports need to be opened:
//! devices reach it over encrypted peer-to-peer QUIC.

use chrono::Local;
use egui::{Align, Color32, CornerRadius, FontId, Layout, Margin, RichText, Sense, Stroke, Vec2};
use homebox::server::{self, Stats};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BG: Color32 = Color32::from_rgb(0xff, 0xff, 0xff);
const SUBTLE: Color32 = Color32::from_rgb(0xf5, 0xf5, 0xf7);
const PRIMARY: Color32 = Color32::from_rgb(0x00, 0x61, 0xfe);
const TEXT: Color32 = Color32::from_rgb(0x1d, 0x1d, 0x1f);
const TEXT_SUBTLE: Color32 = Color32::from_rgb(0x6e, 0x6e, 0x73);
const BORDER: Color32 = Color32::from_rgb(0xe3, 0xe3, 0xe8);
const SUCCESS: Color32 = Color32::from_rgb(0x1f, 0x88, 0x3d);
const ALERT: Color32 = Color32::from_rgb(0xc4, 0x1e, 0x3a);
const WARNING: Color32 = Color32::from_rgb(0xa0, 0x6a, 0x00);

/// Apple's type scale on San Francisco (see the HomeBox app).
trait Apple {
    fn apple(self, size: f32) -> Self;
    fn semibold(self) -> Self;
}
impl Apple for RichText {
    fn apple(self, size: f32) -> Self {
        self.size(size).variation("opsz", size.clamp(17.0, 96.0))
    }
    fn semibold(self) -> Self {
        self.variation("wght", 590.0)
    }
}

fn style(ctx: &egui::Context) {
    use egui::epaint::text::{FontTweak, VariationCoords};
    let mut fonts = egui::FontDefinitions::default();
    for (key, path, fam) in [
        ("sf", "/System/Library/Fonts/SFNS.ttf", egui::FontFamily::Proportional),
        ("sf-mono", "/System/Library/Fonts/SFNSMono.ttf", egui::FontFamily::Monospace),
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            let tweak = FontTweak { coords: VariationCoords::new([("opsz", 17.0f32)]), hinting: Some(false), ..Default::default() };
            fonts.font_data.insert(key.into(), Arc::new(egui::FontData::from_owned(bytes).tweak(tweak)));
            fonts.families.entry(fam).or_default().insert(0, key.into());
        }
    }
    ctx.set_fonts(fonts);
    let mut v = egui::Visuals::light();
    v.panel_fill = SUBTLE;
    v.override_text_color = Some(TEXT);
    v.selection.bg_fill = PRIMARY;
    v.widgets.inactive.weak_bg_fill = BG;
    v.widgets.inactive.bg_fill = BG;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active] {
        w.corner_radius = CornerRadius::same(7);
    }
    ctx.set_visuals(v);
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
        s.spacing.item_spacing = Vec2::new(8.0, 6.0);
        s.spacing.button_padding = Vec2::new(12.0, 5.0);
    });
}

fn human_bytes(b: u64) -> String {
    homebox::sync::human_bytes(b)
}

fn uptime(d: Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} min", s / 60)
    } else if s < 86400 {
        format!("{} h {} min", s / 3600, (s % 3600) / 60)
    } else {
        format!("{} d {} h", s / 86400, (s % 86400) / 3600)
    }
}

#[derive(Default, Clone)]
struct Storage {
    per_user: Vec<(String, u64, u64)>, // name, files, bytes
    total_files: u64,
    total_bytes: u64,
    free: Option<u64>,
}

#[derive(Clone, PartialEq)]
enum LinkState {
    Off,
    Starting,
    On(String, homebox::tunnel::Provider),
    Failed(String),
}

#[derive(Clone, PartialEq)]
enum State {
    Stopped,
    Running,
    Failed(String),
}

struct App {
    data: PathBuf,
    cfg: server::Config,
    rt: Option<tokio::runtime::Runtime>,
    task: Option<tokio::task::JoinHandle<Result<(), String>>>,
    stats: Arc<Stats>,
    state: State,
    storage: Arc<Mutex<Storage>>,
    last_scan: Option<Instant>,
    login_item: bool,
    allow_close: bool,
    frames: u32,
    screenshot: Option<PathBuf>,
    shot_requested: bool,
    copied: Option<Instant>,
    tunnel: Arc<Mutex<Option<homebox::tunnel::Tunnel>>>,
    link_state: Arc<Mutex<LinkState>>,
    provider: Option<homebox::tunnel::Provider>,
    /// Bumped whenever the server stops, so a tunnel that finishes starting
    /// afterwards is closed instead of kept.
    generation: Arc<std::sync::atomic::AtomicU64>,
}

fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("HOMEBOX_SERVER_DATA") {
        return PathBuf::from(d);
    }
    dirs::data_dir().unwrap_or_else(|| PathBuf::from("/tmp")).join("HomeBox Server")
}

fn launch_agent() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join("Library/LaunchAgents/com.homebox.server.plist")
}

/// Open the server app when this Mac user logs in (a LaunchAgent).
fn set_login_item(on: bool) -> Result<(), String> {
    let p = launch_agent();
    if !on {
        let _ = std::fs::remove_file(&p);
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.homebox.server</string>
<key>ProgramArguments</key><array><string>{}</string></array>
<key>RunAtLoad</key><true/>
<key>ProcessType</key><string>Interactive</string>
</dict></plist>
"#,
        esc(&exe.to_string_lossy())
    );
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(&p, plist).map_err(|e| e.to_string())
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, screenshot: Option<PathBuf>) -> Self {
        style(&cc.egui_ctx);
        let data = data_dir();
        let cfg = server::load_config(&data);
        let mut app = App {
            data,
            cfg,
            rt: None,
            task: None,
            stats: Arc::new(Stats::default()),
            state: State::Stopped,
            storage: Default::default(),
            last_scan: None,
            login_item: launch_agent().exists(),
            allow_close: false,
            frames: 0,
            screenshot,
            shot_requested: false,
            copied: None,
            tunnel: Default::default(),
            link_state: Arc::new(Mutex::new(LinkState::Off)),
            provider: homebox::tunnel::available().first().copied(),
            generation: Default::default(),
        };
        if !app.cfg.root.trim().is_empty() {
            app.start();
        }
        app
    }

    fn start(&mut self) {
        if self.rt.is_some() || self.cfg.root.trim().is_empty() {
            return;
        }
        if self.cfg.name.trim().is_empty() {
            self.cfg.name = "HomeBox server".into();
        }
        if let Err(e) = server::save_config(&self.data, &self.cfg) {
            self.state = State::Failed(e.to_string());
            return;
        }
        let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                self.state = State::Failed(e.to_string());
                return;
            }
        };
        self.stats = Arc::new(Stats::default());
        self.task = Some(rt.spawn(server::run_with(self.data.clone(), self.stats.clone())));
        self.rt = Some(rt);
        self.state = State::Running;
        self.last_scan = None;
        if self.cfg.public_links && self.screenshot.is_none() && self.tunnel.lock().unwrap().is_none() && *self.link_state.lock().unwrap() == LinkState::Off {
            self.start_links(None);
        }
    }

    /// Open share links to the internet through an outgoing tunnel (no open ports).
    fn start_links(&mut self, ctx: Option<egui::Context>) {
        let Some(provider) = self.provider else {
            *self.link_state.lock().unwrap() = LinkState::Failed("Install Tailscale (recommended) or cloudflared first".into());
            return;
        };
        *self.link_state.lock().unwrap() = LinkState::Starting;
        let port = self.cfg.share_port;
        let (tunnel, state, stats) = (self.tunnel.clone(), self.link_state.clone(), self.stats.clone());
        let generation = self.generation.clone();
        let my_gen = generation.load(Ordering::SeqCst);
        std::thread::spawn(move || {
            // Only point a tunnel at the share port once this server really holds it.
            let start = Instant::now();
            while !stats.share_ready.load(Ordering::SeqCst) {
                if start.elapsed() > Duration::from_secs(30) {
                    *state.lock().unwrap() = LinkState::Failed("The server isn't ready to share links".into());
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            let res = homebox::tunnel::Tunnel::start(provider, port);
            let mut slot = tunnel.lock().unwrap();
            let still_valid = generation.load(Ordering::SeqCst) == my_gen
                && stats.share_ready.load(Ordering::SeqCst)
                && *state.lock().unwrap() == LinkState::Starting;
            let next = match res {
                Ok(mut t) if still_valid => {
                    let s = LinkState::On(t.url.clone(), provider);
                    if let Some(mut old) = slot.replace(t) {
                        old.stop();
                    }
                    s
                }
                Ok(mut t) => {
                    // The server stopped meanwhile: never leave this tunnel open.
                    t.stop();
                    LinkState::Off
                }
                Err(e) => LinkState::Failed(e),
            };
            *state.lock().unwrap() = next;
            drop(slot);
            if let Some(c) = ctx {
                c.request_repaint();
            }
        });
    }

    fn stop_links(&mut self) {
        if let Some(mut t) = self.tunnel.lock().unwrap().take() {
            t.stop();
        }
        *self.link_state.lock().unwrap() = LinkState::Off;
        if let Some(srv) = self.stats.srv.lock().ok().and_then(|s| s.clone()) {
            let ip = homebox::stun::local_ips().first().map(|i| i.to_string()).unwrap_or_else(|| "localhost".into());
            srv.set_public_base(&format!("https://{ip}:{}", self.cfg.port));
        }
    }

    /// Keep share links pointing at the tunnel; notice when the tunnel stops.
    fn sync_links(&mut self) {
        let state = self.link_state.lock().unwrap().clone();
        if let LinkState::On(url, _) = &state {
            let alive = self.tunnel.lock().unwrap().as_mut().map(|t| t.running()).unwrap_or(false)
                && self.stats.share_ready.load(Ordering::SeqCst);
            if !alive {
                if let Some(mut t) = self.tunnel.lock().unwrap().take() {
                    t.stop();
                }
                *self.link_state.lock().unwrap() = LinkState::Failed("The tunnel stopped. Turn public links on again.".into());
                return;
            }
            if let Some(srv) = self.stats.srv.lock().ok().and_then(|s| s.clone()) {
                if srv.public_base() != *url {
                    srv.set_public_base(url);
                }
            }
        }
    }

    fn links_card(&mut self, ui: &mut egui::Ui) {
        let state = self.link_state.lock().unwrap().clone();
        let mut turn_on = false;
        let mut turn_off = false;
        Self::card(ui, "Share links", |ui| {
            match &state {
                LinkState::On(url, p) => {
                    ui.label(RichText::new("● Links open from anywhere").apple(13.0).semibold().color(SUCCESS));
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(url).apple(12.0).family(egui::FontFamily::Monospace));
                        if ui.small_button("Copy").clicked() {
                            ui.ctx().copy_text(url.clone());
                        }
                    });
                    let how = match p {
                        homebox::tunnel::Provider::Tailscale => "Through Tailscale Funnel: an outgoing tunnel, encrypted all the way to this Mac. This address stays the same.",
                        homebox::tunnel::Provider::Cloudflare => "Through a Cloudflare tunnel (outgoing). This address changes when the server restarts; links shown in HomeBox update by themselves. Install Tailscale for a fixed address that Cloudflare can't read.",
                    };
                    ui.label(RichText::new(how).apple(11.0).color(TEXT_SUBTLE));
                    if ui.button("Turn off public links").clicked() {
                        turn_off = true;
                    }
                }
                LinkState::Starting => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(RichText::new("Opening the tunnel…").apple(12.0).color(TEXT_SUBTLE));
                    });
                }
                LinkState::Off | LinkState::Failed(_) => {
                    if let LinkState::Failed(e) = &state {
                        ui.label(RichText::new(e).apple(12.0).color(ALERT));
                    }
                    ui.label(
                        RichText::new("Share links open on your home network now. Turn on public links so anyone with a link (and its password) can open it from anywhere — still without opening a port: this Mac starts an outgoing tunnel that only reaches the share pages, never the sign-in or file API.")
                            .apple(12.0)
                            .color(TEXT_SUBTLE),
                    );
                    ui.horizontal(|ui| {
                        match self.provider {
                            Some(p) => {
                                if ui.add_enabled(self.state == State::Running, egui::Button::new(RichText::new(format!("Turn on public links ({})", p.name())).color(Color32::WHITE)).fill(PRIMARY)).clicked() {
                                    turn_on = true;
                                }
                            }
                            None => {
                                if ui.button("Get Tailscale (free)").clicked() {
                                    let _ = std::process::Command::new("/usr/bin/open").arg("https://tailscale.com/download/mac").spawn();
                                }
                                if ui.small_button("Check again").clicked() {
                                    self.provider = homebox::tunnel::available().first().copied();
                                }
                            }
                        }
                    });
                }
            }
        });
        if turn_on {
            self.cfg.public_links = true;
            let _ = server::save_config(&self.data, &self.cfg);
            self.start_links(Some(ui.ctx().clone()));
        }
        if turn_off {
            self.cfg.public_links = false;
            let _ = server::save_config(&self.data, &self.cfg);
            self.stop_links();
        }
    }

    fn stop(&mut self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.stats.share_ready.store(false, Ordering::SeqCst);
        // No tunnel may outlive the server it points at.
        if let Some(mut t) = self.tunnel.lock().unwrap().take() {
            t.stop();
        }
        if !matches!(*self.link_state.lock().unwrap(), LinkState::Off) {
            *self.link_state.lock().unwrap() = LinkState::Off;
        }
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
        self.task = None;
        self.state = State::Stopped;
    }

    fn check(&mut self) {
        if self.task.as_ref().map(|t| t.is_finished()).unwrap_or(false) {
            let t = self.task.take().unwrap();
            let msg = match self.rt.as_ref().map(|rt| rt.block_on(t)) {
                Some(Ok(Err(e))) => e,
                Some(Err(e)) => e.to_string(),
                _ => "The server stopped".into(),
            };
            self.generation.fetch_add(1, Ordering::SeqCst);
            self.stats.share_ready.store(false, Ordering::SeqCst);
            if let Some(mut t) = self.tunnel.lock().unwrap().take() {
                t.stop();
            }
            *self.link_state.lock().unwrap() = LinkState::Off;
            let msg = if msg.contains("in use") && !msg.contains("share links") { "Another program already uses port 8443 on this Mac".into() } else { msg };
            if let Some(rt) = self.rt.take() {
                rt.shutdown_background();
            }
            self.state = State::Failed(msg);
        }
    }

    /// Count each account's files now and then (in the background).
    fn scan_storage(&mut self) {
        if self.state != State::Running || self.last_scan.map(|t| t.elapsed() < Duration::from_secs(30)).unwrap_or(false) {
            return;
        }
        self.last_scan = Some(Instant::now());
        let root = PathBuf::from(self.cfg.root.trim());
        let out = self.storage.clone();
        std::thread::spawn(move || {
            let mut st = Storage { free: homebox::nas::free_space(&root), ..Default::default() };
            if let Ok(rd) = std::fs::read_dir(&root) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if name.starts_with('.') || !e.path().is_dir() {
                        continue;
                    }
                    let (mut files, mut bytes) = (0u64, 0u64);
                    for f in walkdir::WalkDir::new(e.path()).into_iter().filter_map(|x| x.ok()) {
                        let n = f.file_name().to_string_lossy();
                        if f.file_type().is_file() && !homebox::rules::is_unsynced(&n) && !f.path().components().any(|c| c.as_os_str() == homebox::rules::DELETED_DIR) {
                            files += 1;
                            bytes += f.metadata().map(|m| m.len()).unwrap_or(0);
                        }
                    }
                    st.total_files += files;
                    st.total_bytes += bytes;
                    st.per_user.push((name, files, bytes));
                }
            }
            st.per_user.sort_by(|a, b| b.2.cmp(&a.2));
            if let Ok(mut o) = out.lock() {
                *o = st;
            }
        });
    }

    fn ui(&mut self, ui: &mut egui::Ui) {
        self.frames += 1;
        self.check();
        self.scan_storage();
        self.sync_links();
        let ctx = ui.ctx().clone();
        // Closing the window keeps the server running (minimise instead).
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close && self.state == State::Running {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        ctx.request_repaint_after(Duration::from_millis(500));

        egui::CentralPanel::default().frame(egui::Frame::new().fill(SUBTLE).inner_margin(Margin::same(18))).show(ui, |ui| {
            self.header(ui);
            ui.add_space(12.0);
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                if self.cfg.root.trim().is_empty() {
                    self.setup(ui);
                } else {
                    self.server_id(ui);
                    ui.add_space(10.0);
                    self.links_card(ui);
                    ui.add_space(10.0);
                    self.numbers(ui);
                    ui.add_space(10.0);
                    self.people(ui);
                    ui.add_space(10.0);
                    self.activity(ui);
                    ui.add_space(10.0);
                    self.settings(ui);
                }
            });
        });
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::hover());
            let p = ui.painter();
            p.rect_filled(rect, CornerRadius::same(10), PRIMARY);
            let c = rect.center();
            let s = Stroke::new(2.2, Color32::WHITE);
            let k = 1.35;
            let pt = |x: f32, y: f32| c + Vec2::new(x, y) * k;
            p.add(egui::Shape::closed_line(vec![pt(-7.0, -2.0), pt(0.0, -6.0), pt(7.0, -2.0), pt(0.0, 2.0)], s));
            for (a, b) in [((-7.0, -2.0), (-7.0, 4.0)), ((7.0, -2.0), (7.0, 4.0)), ((0.0, 2.0), (0.0, 8.0)), ((-7.0, 4.0), (0.0, 8.0)), ((7.0, 4.0), (0.0, 8.0))] {
                p.line_segment([pt(a.0, a.1), pt(b.0, b.1)], s);
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(RichText::new("HomeBox Server").apple(22.0).semibold());
                let name = if self.cfg.name.is_empty() { "Not set up yet".to_string() } else { self.cfg.name.clone() };
                ui.label(RichText::new(name).apple(12.0).color(TEXT_SUBTLE));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let online = self.stats.online.load(Ordering::Relaxed);
                let (text, col, fill) = match &self.state {
                    State::Running if online => ("Online", SUCCESS, Color32::from_rgb(0xe3, 0xf5, 0xe7)),
                    State::Running => ("Starting…", WARNING, Color32::from_rgb(0xfd, 0xf1, 0xdc)),
                    State::Stopped => ("Stopped", TEXT_SUBTLE, BG),
                    State::Failed(_) => ("Problem", ALERT, Color32::from_rgb(0xfb, 0xe4, 0xe6)),
                };
                egui::Frame::new().fill(fill).corner_radius(CornerRadius::same(12)).inner_margin(Margin::symmetric(10, 4)).show(ui, |ui| {
                    ui.label(RichText::new(format!("● {text}")).apple(12.0).semibold().color(col));
                });
            });
        });
        if let State::Failed(e) = &self.state {
            ui.add_space(6.0);
            ui.label(RichText::new(e).apple(12.0).color(ALERT));
        }
    }

    fn card(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
        egui::Frame::new().fill(BG).corner_radius(CornerRadius::same(12)).stroke(Stroke::new(1.0, BORDER)).inner_margin(Margin::same(14)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if !title.is_empty() {
                ui.label(RichText::new(title).apple(13.0).semibold());
                ui.add_space(4.0);
            }
            add(ui);
        });
    }

    fn setup(&mut self, ui: &mut egui::Ui) {
        let mut start = false;
        Self::card(ui, "Set up your server", |ui| {
            ui.label(
                RichText::new("Choose where HomeBox keeps everyone's files on this Mac mini. Each account gets its own folder inside it. Devices reach this server from anywhere over an encrypted connection — you don't need to open any ports on your router.")
                    .apple(12.0)
                    .color(TEXT_SUBTLE),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Server name").apple(13.0));
                ui.add(egui::TextEdit::singleline(&mut self.cfg.name).hint_text("e.g. Home").desired_width(220.0));
            });
            ui.add_space(6.0);
            if ui.add(egui::Button::new(RichText::new("Choose a folder and start").apple(13.0).color(Color32::WHITE)).fill(PRIMARY).min_size(Vec2::new(0.0, 32.0))).clicked() {
                if let Some(p) = rfd::FileDialog::new().set_title("Where should HomeBox keep the files?").pick_folder() {
                    self.cfg.root = p.to_string_lossy().to_string();
                    start = true;
                }
            }
        });
        if start {
            self.start();
        }
    }

    fn server_id(&mut self, ui: &mut egui::Ui) {
        let node = self.stats.node.lock().map(|n| n.clone()).unwrap_or_default();
        let online = self.stats.online.load(Ordering::Relaxed);
        Self::card(ui, "Server ID", |ui| {
            if node.is_empty() {
                ui.label(RichText::new("Appears when the server is running.").apple(12.0).color(TEXT_SUBTLE));
                return;
            }
            ui.horizontal(|ui| {
                ui.add(egui::Label::new(RichText::new(&node).apple(12.0).family(egui::FontFamily::Monospace)).wrap());
            });
            ui.horizontal(|ui| {
                let copied = self.copied.map(|t| t.elapsed() < Duration::from_secs(2)).unwrap_or(false);
                if ui.button(if copied { "Copied" } else { "Copy Server ID" }).clicked() {
                    ui.ctx().copy_text(node.clone());
                    self.copied = Some(Instant::now());
                }
                let (t, c) = if online { ("Reachable from anywhere — no open ports", SUCCESS) } else { ("Connecting to the internet…", WARNING) };
                ui.label(RichText::new(t).apple(12.0).color(c));
            });
            ui.label(
                RichText::new("In HomeBox on your other Macs, type this ID (at home it's found automatically), then sign in with a user name and password. The connection is end-to-end encrypted (QUIC, TLS 1.3) and only this server holds the key that matches the ID.")
                    .apple(11.0)
                    .color(TEXT_SUBTLE),
            );
        });
    }

    fn tile(ui: &mut egui::Ui, w: f32, label: &str, value: String, sub: String) {
        egui::Frame::new().fill(BG).corner_radius(CornerRadius::same(12)).stroke(Stroke::new(1.0, BORDER)).inner_margin(Margin::same(12)).show(ui, |ui| {
            ui.set_width(w);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(RichText::new(label).apple(11.0).color(TEXT_SUBTLE));
                ui.label(RichText::new(value).apple(22.0).semibold());
                ui.add(egui::Label::new(RichText::new(sub).apple(11.0).color(TEXT_SUBTLE)).truncate());
            });
        });
    }

    fn numbers(&mut self, ui: &mut egui::Ui) {
        let st = &self.stats;
        let up = st.started.lock().ok().and_then(|t| *t).map(|t| t.elapsed()).unwrap_or_default();
        let srv = st.srv.lock().ok().and_then(|s| s.clone());
        let users = srv.as_ref().map(|s| s.users()).unwrap_or_default();
        let waiting = users.iter().filter(|u| !u.approved).count();
        let devices = srv.as_ref().map(|s| s.devices()).unwrap_or(0);
        let links = srv.as_ref().map(|s| s.live_links()).unwrap_or(0);
        let storage = self.storage.lock().map(|s| s.clone()).unwrap_or_default();
        let gap = 10.0;
        let w = ((ui.available_width() - 2.0 * gap) / 3.0 - 26.0).floor().max(80.0);
        let rows: Vec<[(String, String, String); 3]> = vec![
            [
                ("Running for".into(), if self.state == State::Running { uptime(up) } else { "—".into() }, format!("{} requests", st.requests.load(Ordering::Relaxed))),
                ("Connected now".into(), st.connections_now.load(Ordering::Relaxed).max(0).to_string(), format!("{} connections in total", st.connections_total.load(Ordering::Relaxed))),
                ("Accounts".into(), users.len().to_string(), if waiting > 0 { format!("{waiting} waiting for you") } else { format!("{devices} signed-in devices") }),
            ],
            [
                ("Stored".into(), human_bytes(storage.total_bytes), format!("{} files", storage.total_files)),
                ("Free space".into(), storage.free.map(human_bytes).unwrap_or_else(|| "—".into()), "on this disk".into()),
                ("Share links".into(), links.to_string(), "active".into()),
            ],
            [
                ("Received".into(), human_bytes(st.bytes_in.load(Ordering::Relaxed)), format!("{} files uploaded", st.files_in.load(Ordering::Relaxed))),
                ("Sent".into(), human_bytes(st.bytes_out.load(Ordering::Relaxed)), format!("{} files downloaded", st.files_out.load(Ordering::Relaxed))),
                ("Sign-ins".into(), st.signins.load(Ordering::Relaxed).to_string(), format!("{} refused", st.failed_signins.load(Ordering::Relaxed))),
            ],
        ];
        for row in rows {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for (l, v, s) in row {
                    Self::tile(ui, w, &l, v, s);
                }
            });
            ui.add_space(gap - 6.0);
        }
    }

    fn people(&mut self, ui: &mut egui::Ui) {
        let srv = self.stats.srv.lock().ok().and_then(|s| s.clone());
        let Some(srv) = srv else { return };
        let users = srv.users();
        let data = self.data.clone();
        let storage = self.storage.lock().map(|s| s.clone()).unwrap_or_default();
        let mut approve = None;
        let mut remove = None;
        Self::card(ui, "People", |ui| {
            if users.is_empty() {
                ui.label(RichText::new("No accounts yet. In HomeBox choose “Create an account” and type this setup code. That account becomes the owner.").apple(12.0).color(TEXT_SUBTLE));
                ui.label(RichText::new(homebox::server::setup_code(&data)).apple(22.0).semibold().family(egui::FontFamily::Monospace));
            }
            for u in &users {
                ui.horizontal(|ui| {
                    let (rc, _) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::hover());
                    ui.painter().circle_filled(rc.center(), 13.0, Color32::from_rgb(0xe0, 0xeb, 0xff));
                    ui.painter().text(rc.center(), egui::Align2::CENTER_CENTER, u.name.chars().next().unwrap_or('?').to_uppercase().to_string(), FontId::proportional(12.0), PRIMARY);
                    ui.label(RichText::new(&u.name).apple(13.0).semibold());
                    let (role, col) = if u.owner { ("owner", TEXT_SUBTLE) } else if u.approved { ("member", TEXT_SUBTLE) } else { ("waiting for approval", WARNING) };
                    ui.label(RichText::new(role).apple(11.0).color(col));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !u.owner {
                            if ui.small_button(if u.approved { "Remove" } else { "Decline" }).clicked() {
                                remove = Some(u.name.clone());
                            }
                            if !u.approved && ui.small_button("Approve").clicked() {
                                approve = Some(u.name.clone());
                            }
                        }
                        if let Some((_, files, bytes)) = storage.per_user.iter().find(|(n, _, _)| *n == u.name) {
                            ui.label(RichText::new(format!("{} · {files} files", human_bytes(*bytes))).apple(11.0).color(TEXT_SUBTLE));
                        }
                    });
                });
            }
        });
        if let Some(n) = approve {
            srv.approve(&n);
        }
        if let Some(n) = remove {
            srv.remove(&n);
        }
    }

    fn activity(&mut self, ui: &mut egui::Ui) {
        let events = self.stats.events.lock().map(|e| e.iter().take(12).cloned().collect::<Vec<_>>()).unwrap_or_default();
        Self::card(ui, "Recent activity", |ui| {
            if events.is_empty() {
                ui.label(RichText::new("Nothing yet.").apple(12.0).color(TEXT_SUBTLE));
            }
            for (t, e) in events {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t.format("%H:%M").to_string()).apple(11.0).color(TEXT_SUBTLE).family(egui::FontFamily::Monospace));
                    ui.add(egui::Label::new(RichText::new(e).apple(12.0)).truncate());
                });
            }
        });
    }

    fn settings(&mut self, ui: &mut egui::Ui) {
        let running = self.state == State::Running;
        let mut start = false;
        let mut stop = false;
        Self::card(ui, "Settings", |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Files are kept in").apple(12.0).color(TEXT_SUBTLE));
                ui.add(egui::Label::new(RichText::new(&self.cfg.root).apple(12.0)).truncate());
            });
            ui.horizontal(|ui| {
                if ui.add_enabled(!running, egui::Button::new("Change folder…")).on_disabled_hover_text("Stop the server first").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        self.cfg.root = p.to_string_lossy().to_string();
                        let _ = server::save_config(&self.data, &self.cfg);
                    }
                }
                if ui.button("Show in Finder").clicked() {
                    let _ = std::process::Command::new("/usr/bin/open").arg(&self.cfg.root).spawn();
                }
            });
            ui.add_space(4.0);
            let mut li = self.login_item;
            if ui.checkbox(&mut li, RichText::new("Open HomeBox Server when this Mac starts").apple(13.0)).changed() {
                if set_login_item(li).is_ok() {
                    self.login_item = li;
                }
            }
            ui.label(RichText::new("Closing the window keeps the server running. Keep this Mac mini awake (System Settings → Energy) so devices can always reach it.").apple(11.0).color(TEXT_SUBTLE));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if running {
                    if ui.button("Stop server").clicked() {
                        stop = true;
                    }
                } else if ui.add(egui::Button::new(RichText::new("Start server").color(Color32::WHITE)).fill(PRIMARY)).clicked() {
                    start = true;
                }
                if ui.button("Quit").clicked() {
                    self.allow_close = true;
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
        if stop {
            self.stop();
        }
        if start {
            self.start();
        }
    }
}

struct Shell(App);

impl eframe::App for Shell {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.0.ui(ui);
        if let Some(path) = self.0.screenshot.clone() {
            ctx.request_repaint();
            if self.0.frames >= 120 && !self.0.shot_requested {
                self.0.shot_requested = true;
                ctx.request_screenshot(move |img| {
                    let [w, h] = img.size;
                    let bytes: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_array()).collect();
                    if let Some(parent) = path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    if let Some(buf) = image::RgbaImage::from_raw(w as u32, h as u32, bytes) {
                        let _ = buf.save(&path);
                    }
                    std::process::exit(0);
                });
            }
        }
    }

    fn on_exit(&mut self) {
        if let Some(mut t) = self.0.tunnel.lock().unwrap().take() {
            t.stop();
        }
        self.0.stop();
    }
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let screenshot = args.iter().position(|a| a == "--screenshot").and_then(|i| args.get(i + 1)).map(PathBuf::from);
    let shot = screenshot.is_some();
    let mut vp = egui::ViewportBuilder::default().with_title("HomeBox Server").with_inner_size([620.0, 760.0]).with_min_inner_size([520.0, 560.0]);
    if shot {
        vp = vp.with_active(false);
    }
    let mut options = eframe::NativeOptions { viewport: vp, ..Default::default() };
    #[cfg(target_os = "macos")]
    if shot {
        options.event_loop_builder = Some(Box::new(|b| {
            use winit::platform::macos::EventLoopBuilderExtMacOS;
            b.with_activate_ignoring_other_apps(false);
        }));
    }
    let _ = Local::now();
    eframe::run_native("HomeBox Server", options, Box::new(move |cc| Ok(Box::new(Shell(App::new(cc, screenshot))))))
}
