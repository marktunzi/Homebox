//! HomeBox: keeps a folder on this Mac in sync with a folder on your own NAS.

mod ui;

use homebox::sync;

use std::path::PathBuf;

struct Shell {
    app: ui::App,
}

impl eframe::App for Shell {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.app.draw(ui);
        if let Some(path) = self.app.screenshot.clone() {
            ctx.request_repaint();
            if self.app.frames >= 120 && !self.app.shot_requested {
                self.app.shot_requested = true;
                let tx = self.app.shutdown_sender();
                ctx.request_screenshot(move |img| {
                    let [w, h] = img.size;
                    let bytes: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_array()).collect();
                    if let Some(parent) = path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    match image::RgbaImage::from_raw(w as u32, h as u32, bytes) {
                        Some(buf) => {
                            if let Err(e) = buf.save(&path) {
                                eprintln!("couldn't save screenshot: {e}");
                            }
                        }
                        None => eprintln!("screenshot had an unexpected size"),
                    }
                    let _ = tx.send(sync::Command::Quit);
                    std::process::exit(0);
                });
            }
        }
    }

    fn on_exit(&mut self) {
        self.app.shutdown();
    }
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let screenshot = args
        .iter()
        .position(|a| a == "--screenshot")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);
    let shot_mode = screenshot.is_some();

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("HomeBox")
        .with_inner_size([400.0, 600.0])
        .with_min_inner_size([360.0, 480.0]);
    if shot_mode {
        viewport = viewport.with_active(false);
        #[cfg(target_os = "windows")]
        {
            viewport = viewport.with_window_level(egui::WindowLevel::AlwaysOnBottom);
        }
    }

    let mut options = eframe::NativeOptions { viewport, ..Default::default() };
    options.run_and_return = false;
    #[cfg(target_os = "macos")]
    if shot_mode {
        options.event_loop_builder = Some(Box::new(|b| {
            use winit::platform::macos::EventLoopBuilderExtMacOS;
            b.with_activate_ignoring_other_apps(false);
        }));
    }

    eframe::run_native(
        "HomeBox",
        options,
        Box::new(move |cc| Ok(Box::new(Shell { app: ui::App::new(cc, screenshot) }))),
    )
}
