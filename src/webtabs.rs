//! The browser's tabs: what each takes, and a way to put one to sleep.

use chebrium::draw::Align;
use chebrium::ui::Ui;
use chebrium::widgets::{self, fit, round_button, Round};
use memrium_core::webtabs::{ask, tabs};

const ROW: f32 = 48.0;

pub fn draw(ui: &mut Ui<'_>, area: [f32; 4], scroll: &mut f32) {
    let [x0, y0, w, h] = area;
    let ink = ui.ink;
    let mut all = tabs();
    if all.is_empty() {
        ui.text(x0 + w / 2.0, y0 + h / 2.0, "Memrium Web is not running", 13.0, false, ink, 0.5, Align::Center);
        return;
    }
    // the heaviest first
    all.sort_by_key(|t| std::cmp::Reverse(t.memory));
    let most = all.first().map_or(1, |t| t.memory.max(1));
    let view = widgets::scroll_area(ui, [x0, y0, w - 6.0, h], all.len() as f32 * ROW + 16.0, scroll);
    for (i, t) in all.iter().enumerate() {
        let y = y0 + 8.0 + i as f32 * ROW - view.offset;
        if y + ROW < y0 || y > y0 + h {
            continue;
        }
        let title = if t.title.is_empty() { &t.url } else { &t.title };
        let name = fit(ui, title, 13.0, false, w - 260.0);
        ui.text_raw(x0 + 24.0, y + 20.0, &name, 13.0, false, ink, 0.92, Align::Left);
        let address = fit(ui, &t.url, 11.0, false, w - 260.0);
        ui.text_raw(x0 + 24.0, y + 36.0, &address, 11.0, false, ink, 0.45, Align::Left);
        let right = x0 + w - 24.0;
        if t.asleep {
            ui.text(right, y + 28.0, "Asleep", 12.0, false, ink, 0.45, Align::Right);
        } else {
            // a tab in front is not taken from under the reader's eyes
            if !t.front && round_button(ui, right - 14.0, y + ROW / 2.0, "moon", Round::ink(28.0).glyph(15.0)) {
                ask(&format!("sleep {}", t.id));
            }
            if t.memory > 0 {
                let said = if t.memory >= 1024 { format!("{:.1} GB", t.memory as f32 / 1024.0) } else { format!("{} MB", t.memory) };
                ui.text_raw(right - 44.0, y + 24.0, &said, 12.0, false, ink, 0.8, Align::Right);
                let bar = 80.0 * t.memory as f32 / most as f32;
                ui.fill([right - 44.0 - bar, y + 31.0, bar, 3.0], 1.5, ui.accent, 0.8);
            }
        }
    }
    view.end(ui);
}
