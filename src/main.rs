mod app;
mod crypto;
mod types;
mod worker;

use app::CryptoApp;
use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980.0, 800.0])
            .with_min_inner_size([820.0, 680.0])
            .with_resizable(true),
        ..Default::default()
    };

    eframe::run_native(
        "Media Cryptography Engine",
        options,
        Box::new(|cc| Ok(Box::new(CryptoApp::new(cc)))),
    )
}
