//! The Disks page: each drive's health, its self-test, and a check of the file systems that can be checked now.
//! A thread asks UDisks while the page is open; a test or a check runs on a thread of its own.

use chebrium::app::Waker;
use chebrium::draw::Align;
use chebrium::ui::Ui;
use chebrium::widgets;
use memrium_core::disks::{self, Disk, Part};
use memrium_core::fsops::human_size;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

const GOOD: [f32; 3] = [0.25, 0.75, 0.42];
const WATCH: [f32; 3] = [0.98, 0.70, 0.20];
const BAD: [f32; 3] = [0.95, 0.30, 0.28];

const TILE_W: f32 = 118.0;
const TILE_H: f32 = 50.0;
const PART_H: f32 = 38.0;

enum News {
    Disks(Result<Vec<Disk>, String>),
    /// what came of a check, by the partition's path
    Checked(String, Result<bool, String>),
    Note(String),
}

enum Check {
    Running,
    Done(Result<bool, String>),
}

#[derive(Default)]
pub struct Page {
    /// the page is open: the reading thread works only then
    open: Arc<AtomicBool>,
    look: Option<Sender<()>>,
    tell: Option<Sender<News>>,
    news: Option<Receiver<News>>,
    waker: Option<Waker>,
    disks: Vec<Disk>,
    read: bool,
    checks: HashMap<String, Check>,
    note: String,
    scroll: f32,
}

impl Page {
    pub fn start(&mut self, waker: Waker) {
        let (tell, news) = channel();
        let (look, looked) = channel::<()>();
        let (open, out, wake) = (self.open.clone(), tell.clone(), waker.clone());
        std::thread::spawn(move || loop {
            // asked for (the page was opened), or every few seconds while it stays open
            match looked.recv_timeout(Duration::from_secs(4)) {
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                Err(_) if !open.load(Ordering::Relaxed) => continue,
                _ => {}
            }
            if out.send(News::Disks(disks::read())).is_err() {
                return;
            }
            wake.wake();
        });
        (self.tell, self.news, self.look, self.waker) = (Some(tell), Some(news), Some(look), Some(waker));
    }

    pub fn set_open(&mut self, open: bool) {
        if self.open.swap(open, Ordering::Relaxed) != open && open {
            self.refresh();
        }
    }

    fn refresh(&self) {
        if let Some(look) = &self.look {
            let _ = look.send(());
        }
    }

    /// Take in what the threads found; true when the page changed.
    pub fn poll(&mut self) -> bool {
        let mut got = false;
        let Some(news) = &self.news else { return false };
        while let Ok(n) = news.try_recv() {
            got = true;
            match n {
                News::Disks(Ok(d)) => (self.disks, self.read) = (d, true),
                News::Disks(Err(e)) => (self.note, self.read) = (e, true),
                News::Checked(path, result) => {
                    self.checks.insert(path, Check::Done(result));
                }
                News::Note(n) => self.note = n,
            }
        }
        got
    }

    /// Run `job` on its own thread and take what it says.
    fn work(&self, job: impl FnOnce() -> News + Send + 'static) {
        let (Some(tell), Some(waker), Some(look)) = (self.tell.clone(), self.waker.clone(), self.look.clone()) else { return };
        std::thread::spawn(move || {
            let _ = tell.send(job());
            let _ = look.send(());
            waker.wake();
        });
    }

    fn check(&mut self, part: Part) {
        self.checks.insert(part.path.clone(), Check::Running);
        self.work(move || News::Checked(part.path.clone(), disks::check(&part)));
    }

    pub fn draw(&mut self, ui: &mut Ui<'_>, area: [f32; 4]) {
        let [x0, y0, w, h] = area;
        let ink = ui.ink;
        if self.disks.is_empty() {
            let msg = if !self.read { "Looking at the drives…" } else if self.note.is_empty() { "No drives" } else { &self.note };
            ui.text(x0 + w / 2.0, y0 + h / 2.0, msg, 13.0, false, ink, 0.5, Align::Center);
            return;
        }
        let list = [x0, y0, w - 6.0, h];
        let width = list[2] - 40.0;
        let per_row = ((width - 24.0) / TILE_W).floor().max(1.0) as usize;
        let disks = self.disks.clone();
        let heights: Vec<f32> = disks.iter().map(|d| card_height(d, per_row)).collect();
        let note_h = if self.note.is_empty() { 0.0 } else { 26.0 };
        let content = note_h + heights.iter().map(|c| c + 12.0).sum::<f32>() + 8.0;
        let area_s = widgets::scroll_area(ui, list, content, &mut self.scroll);
        let mut y = y0 + 4.0 - area_s.offset;
        if !self.note.is_empty() {
            ui.text_raw(x0 + 24.0, y + 16.0, &self.note, 12.0, false, WATCH, 1.0, Align::Left);
            y += note_h;
        }
        for (d, height) in disks.iter().zip(heights) {
            self.card(ui, d, [x0 + 20.0, y, width, height], per_row);
            y += height + 12.0;
        }
        area_s.end(ui);
    }

    fn card(&mut self, ui: &mut Ui<'_>, d: &Disk, r: [f32; 4], per_row: usize) {
        let ink = ui.ink;
        ui.fill(r, 14.0, ink, 0.05);
        let (x, right) = (r[0] + 16.0, r[0] + r[2] - 16.0);
        ui.glyph(x + 8.0, r[1] + 24.0, 17.0, "hard-drive", ui.accent, 1.0);
        ui.text_raw(x + 26.0, r[1] + 24.0, &d.name, 14.0, true, ink, 0.95, Align::Left);
        ui.text_raw(x + 26.0, r[1] + 42.0, &format!("{}{}", human_size(d.size), if d.removable { " · removable" } else { "" }), 11.5, false, ink, 0.5, Align::Left);
        let problems = d.health.as_ref().map(disks::problems).unwrap_or_default();
        let (verdict, colour) = match &d.health {
            None => ("No health data", [0.55, 0.57, 0.62]),
            Some(_) if problems.iter().any(|p| p.grave) => ("Back up your data", BAD),
            Some(_) if !problems.is_empty() => ("Keep an eye on it", WATCH),
            Some(_) => ("Healthy", GOOD),
        };
        let vw = ui.measure_raw(verdict, 12.0, true) + 22.0;
        ui.fill([right - vw, r[1] + 14.0, vw, 22.0], 11.0, colour, 0.22);
        ui.text_raw(right - vw / 2.0, r[1] + 29.5, verdict, 12.0, true, colour, 1.0, Align::Center);
        let mut y = r[1] + 54.0;
        for p in &problems {
            ui.text_raw(x, y + 12.0, &p.text, 12.5, false, if p.grave { BAD } else { WATCH }, 1.0, Align::Left);
            y += 20.0;
        }
        if let Some(health) = &d.health {
            let tiles = tiles(health);
            for (i, (name, value)) in tiles.iter().enumerate() {
                let t = [x + (i % per_row) as f32 * TILE_W, y + (i / per_row) as f32 * TILE_H, TILE_W - 8.0, TILE_H - 8.0];
                ui.fill(t, 9.0, ink, 0.05);
                ui.text_raw(t[0] + 10.0, t[1] + 16.0, name, 10.5, false, ink, 0.5, Align::Left);
                ui.text_raw(t[0] + 10.0, t[1] + 33.0, value, 13.0, true, ink, 0.92, Align::Left);
            }
            y += tiles.len().div_ceil(per_row) as f32 * TILE_H;
            if health.test == "inprogress" {
                let left = if health.test_left >= 0 { format!("Self-test running, {}% left", health.test_left) } else { "Self-test running".into() };
                ui.text_raw(x, y + 18.0, &left, 12.0, false, ink, 0.7, Align::Left);
            } else if ui.button([x, y, 128.0, 28.0], "Run self-test", false) {
                let (path, nvme) = (d.path.clone(), health.nvme);
                self.note.clear();
                self.work(move || News::Note(disks::self_test(&path, nvme).err().map(|e| format!("No self-test: {e}")).unwrap_or_default()));
            }
            y += 36.0;
        }
        for p in &d.parts {
            ui.fill([x, y, right - x, 1.0], 0.0, ink, 0.08);
            let name = if !p.label.is_empty() { p.label.clone() } else { p.mounted.first().cloned().unwrap_or_else(|| p.device.clone()) };
            ui.text_raw(x, y + 17.0, &name, 12.5, false, ink, 0.92, Align::Left);
            ui.text_raw(x, y + 31.0, &format!("{} · {} · {}", p.device, p.fs, human_size(p.size)), 10.5, false, ink, 0.45, Align::Left);
            let button = [right - 78.0, y + 5.0, 78.0, 28.0];
            let say = |ui: &mut Ui<'_>, at: f32, s: &str, colour, alpha| ui.text_raw(at, y + 23.0, s, 11.5, false, colour, alpha, Align::Right);
            match self.checks.get(&p.path) {
                Some(Check::Running) => say(ui, right, "Checking…", ink, 0.7),
                done => {
                    let at = if p.can_check_now() { button[0] - 10.0 } else { right };
                    match done {
                        Some(Check::Done(Ok(true))) => say(ui, at, "No errors", GOOD, 1.0),
                        Some(Check::Done(Ok(false))) => say(ui, at, "Has errors: repair it with fsck", BAD, 1.0),
                        Some(Check::Done(Err(e))) => {
                            let short: String = e.chars().take(48).collect();
                            say(ui, at, &short, WATCH, 1.0)
                        }
                        _ => {
                            if !p.can_check_now() {
                                let held = if p.mounted.iter().any(|m| m == "/") { "In use by the system" } else { "Mounted: unmount it to check" };
                                say(ui, at, p.no_check.as_deref().unwrap_or(held), ink, 0.45);
                            }
                        }
                    }
                    if p.can_check_now() && ui.button(button, "Check", false) {
                        self.check(p.clone());
                    }
                }
            }
            y += PART_H;
        }
    }
}

fn tiles(h: &disks::Health) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if let Some(t) = h.celsius {
        out.push(("Temperature", format!("{t:.0} °C")));
    }
    if let Some(p) = h.worn {
        out.push(("Life used", format!("{p}%")));
    }
    if let Some((left, _)) = h.spare {
        out.push(("Spare blocks", format!("{left}%")));
    }
    if let Some(n) = h.media_errors {
        out.push(("Media errors", n.to_string()));
    }
    if let Some(n) = h.bad_sectors {
        out.push(("Bad sectors", n.to_string()));
    }
    out.push(("Powered on", format!("{} h", h.hours)));
    if let Some(b) = h.written {
        out.push(("Written", human_size(b)));
    }
    if let Some(n) = h.unsafe_shutdowns {
        out.push(("Sudden power cuts", n.to_string()));
    }
    out
}

fn card_height(d: &Disk, per_row: usize) -> f32 {
    let health = d.health.as_ref().map_or(0.0, |h| disks::problems(h).len() as f32 * 20.0 + tiles(h).len().div_ceil(per_row) as f32 * TILE_H + 36.0);
    54.0 + health + d.parts.len() as f32 * PART_H + 8.0
}
