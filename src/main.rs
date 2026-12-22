#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use eframe::egui;

const DEFAULT_DEVICE: &str = "192.168.0.114:5555";
const DEFAULT_FRIDA_PORT: &str = "7757";
const DEFAULT_FRIDA_NAME: &str = "frida-server";
const MAX_LOG_LINES: usize = 5000;
const REPO_URL: &str = "https://github.com/southernica/QuestSided";

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([780.0, 520.0])
            .with_min_inner_size([520.0, 320.0]),
        ..Default::default()
    };
    eframe::run_native(
        "QuestSided",
        options,
        Box::new(|cc| Ok(Box::new(App::new(&cc.egui_ctx)))),
    )
}

#[derive(PartialEq)]
enum Tab {
    Adb,
    Frida,
}

/// State shared between the UI and the thread running a command.
#[derive(Default)]
struct Shared {
    log: Vec<String>,
    child: Option<Child>,
    busy: bool,
    stop: bool,
}

struct App {
    tab: Tab,
    device: String,
    command: String,
    frida_port: String,
    frida_name: String,
    target_app: String,
    scripts: Vec<String>,
    shared: Arc<Mutex<Shared>>,
}

impl App {
    fn new(ctx: &egui::Context) -> Self {
        let app = Self {
            tab: Tab::Adb,
            device: DEFAULT_DEVICE.to_owned(),
            command: String::new(),
            frida_port: DEFAULT_FRIDA_PORT.to_owned(),
            frida_name: DEFAULT_FRIDA_NAME.to_owned(),
            target_app: String::new(),
            scripts: Vec::new(),
            shared: Default::default(),
        };
        app.run(ctx, vec![app.connect_args()]);
        app
    }

    /// `adb connect <device>`.
    fn connect_args(&self) -> Vec<String> {
        vec![
            "adb".to_owned(),
            "connect".to_owned(),
            self.device.trim().to_owned(),
        ]
    }

    /// `adb -s <device> <args...>`.
    fn adb_args(&self, args: impl IntoIterator<Item = String>) -> Vec<String> {
        let mut full = vec![
            "adb".to_owned(),
            "-s".to_owned(),
            self.device.trim().to_owned(),
        ];
        full.extend(args);
        full
    }

    /// The device address without its adb port, for Frida's `-H host:port`.
    fn headset_ip(&self) -> String {
        self.device
            .trim()
            .rsplit_once(':')
            .map_or(self.device.trim(), |(ip, _)| ip)
            .to_owned()
    }

    fn frida_host(&self) -> String {
        format!("{}:{}", self.headset_ip(), self.frida_port.trim())
    }

    /// Each command is an argv whose first element is the program to run.
    /// They run one after another on a background thread.
    fn run(&self, ctx: &egui::Context, commands: Vec<Vec<String>>) {
        {
            let mut shared = self.shared.lock().unwrap();
            if shared.busy {
                return;
            }
            shared.busy = true;
            shared.stop = false;
        }
        let shared = self.shared.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            for args in commands {
                if shared.lock().unwrap().stop {
                    break;
                }
                run_cmd(&shared, &ctx, &args);
            }
            shared.lock().unwrap().busy = false;
            ctx.request_repaint();
        });
    }

    /// Connects, then installs each APK, replacing existing versions.
    fn install(&self, ctx: &egui::Context, apks: Vec<String>) {
        if apks.is_empty() {
            return;
        }
        let mut commands = vec![self.connect_args()];
        for apk in apks {
            commands.push(self.adb_args(["install".to_owned(), "-r".to_owned(), apk]));
        }
        self.run(ctx, commands);
    }

    fn adb_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, busy: bool) {
        ui.horizontal(|ui| {
            ui.add_enabled_ui(!busy, |ui| {
                if ui.button("Connect").clicked() {
                    self.run(ctx, vec![self.connect_args()]);
                }
                if ui.button("Install APK…").clicked()
                    && let Some(files) = rfd::FileDialog::new()
                        .add_filter("Android package", &["apk"])
                        .pick_files()
                {
                    let apks = files.iter().map(|f| f.display().to_string()).collect();
                    self.install(ctx, apks);
                }
            });
            if busy {
                stop_button(ui, &self.shared);
                ui.spinner();
            } else {
                ui.weak("or drop APKs here");
            }
        });
    }

    fn frida_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, busy: bool) {
        ui.horizontal(|ui| {
            ui.label("Frida port");
            ui.add(egui::TextEdit::singleline(&mut self.frida_port).desired_width(60.0));
            ui.label("binary");
            ui.add(egui::TextEdit::singleline(&mut self.frida_name).desired_width(120.0));
            if busy {
                stop_button(ui, &self.shared);
                ui.spinner();
            }
        });
        ui.add_enabled_ui(!busy, |ui| {
            ui.horizontal(|ui| {
                if ui.button("Launch Frida on headset").clicked() {
                    // nohup ... & so the server keeps running after the shell returns.
                    let launch = format!(
                        "nohup /data/local/tmp/.sys/{} -l 0.0.0.0:{} >/dev/null 2>&1 &",
                        self.frida_name.trim(),
                        self.frida_port.trim()
                    );
                    self.run(
                        ctx,
                        vec![
                            self.connect_args(),
                            self.adb_args(["shell".to_owned(), launch]),
                        ],
                    );
                }
                if ui.button("List processes (frida-ps)").clicked() {
                    self.run(
                        ctx,
                        vec![vec![
                            "frida-ps".to_owned(),
                            "-H".to_owned(),
                            self.frida_host(),
                        ]],
                    );
                }
            });
            ui.horizontal(|ui| {
                ui.label("App");
                ui.add(
                    egui::TextEdit::singleline(&mut self.target_app)
                        .hint_text("Application Name (already running)")
                        .desired_width(220.0),
                );
                if ui.button("Attach").clicked() {
                    self.attach(ctx);
                }
            });
            ui.horizontal(|ui| {
                if ui.button("Add scripts…").clicked()
                    && let Some(files) = rfd::FileDialog::new()
                        .add_filter("Frida script", &["js", "ts"])
                        .pick_files()
                {
                    self.scripts
                        .extend(files.iter().map(|f| f.display().to_string()));
                }
                if !self.scripts.is_empty() && ui.button("Clear scripts").clicked() {
                    self.scripts.clear();
                }
            });
        });
        for script in &self.scripts {
            ui.monospace(format!("-l {script}"));
        }
    }

    /// `frida -H host:port -l s1 -l s2 "App Name"`.
    fn attach(&self, ctx: &egui::Context) {
        if self.target_app.trim().is_empty() || self.scripts.is_empty() {
            return;
        }
        let mut args = vec!["frida".to_owned(), "-H".to_owned(), self.frida_host()];
        for script in &self.scripts {
            args.push("-l".to_owned());
            args.push(script.clone());
        }
        args.push(self.target_app.trim().to_owned());
        self.run(ctx, vec![args]);
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let busy = self.shared.lock().unwrap().busy;

        egui::Panel::top("toolbar").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Adb, "ADB");
                ui.selectable_value(&mut self.tab, Tab::Frida, "Frida");
                ui.separator();
                ui.label("Device");
                ui.add(egui::TextEdit::singleline(&mut self.device).desired_width(160.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.hyperlink_to("southernica/QuestSided", REPO_URL);
                });
            });
            ui.add_space(4.0);
            match self.tab {
                Tab::Adb => self.adb_tab(ui, &ctx, busy),
                Tab::Frida => self.frida_tab(ui, &ctx, busy),
            }
            ui.add_space(6.0);
        });

        if self.tab == Tab::Adb {
            egui::Panel::bottom("command").show(ui, |ui| {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.monospace("adb");
                    let input = ui.add(
                        egui::TextEdit::singleline(&mut self.command)
                            .hint_text("shell pm list packages -3")
                            .font(egui::TextStyle::Monospace)
                            .desired_width(ui.available_width() - 50.0),
                    );
                    let entered =
                        input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let clicked = ui.add_enabled(!busy, egui::Button::new("Run")).clicked();
                    if entered || clicked {
                        input.request_focus();
                        let mut args = split_args(&self.command);
                        if args.first().is_some_and(|a| a == "adb") {
                            args.remove(0);
                        }
                        if !busy && !args.is_empty() {
                            self.run(&ctx, vec![self.adb_args(args)]);
                            self.command.clear();
                        }
                    }
                });
                ui.add_space(6.0);
            });
        }

        egui::CentralPanel::default().show(ui, |ui| {
            let shared = self.shared.lock().unwrap();
            let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
            egui::ScrollArea::both()
                .auto_shrink(false)
                .stick_to_bottom(true)
                .show_rows(ui, row_height, shared.log.len(), |ui, rows| {
                    for line in &shared.log[rows] {
                        let text = egui::RichText::new(line).monospace();
                        let text = if line.starts_with("> ") { text.strong() } else { text };
                        ui.add(egui::Label::new(text).extend());
                    }
                });
        });

        if self.tab == Tab::Adb {
            let dropped: Vec<String> = ctx.input(|i| {
                i.raw
                    .dropped_files
                    .iter()
                    .map(|f| f.path())
                    .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("apk")))
                    .map(|p| p.display().to_string())
                    .collect()
            });
            self.install(&ctx, dropped);
        }
    }
}

fn stop_button(ui: &mut egui::Ui, shared: &Mutex<Shared>) {
    if ui.button("Stop").clicked() {
        let mut shared = shared.lock().unwrap();
        shared.stop = true;
        if let Some(child) = &mut shared.child {
            let _ = child.kill();
        }
    }
}

fn cmd(program: &str) -> Command {
    let mut command = Command::new(program);
    command.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

/// Runs one command, where `argv[0]` is the program and the rest are its arguments.
fn run_cmd(shared: &Mutex<Shared>, ctx: &egui::Context, argv: &[String]) {
    let Some((program, args)) = argv.split_first() else {
        return;
    };
    log(shared, ctx, format!("> {}", argv.join(" ")));
    let spawned = cmd(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(err) => {
            log(shared, ctx, format!("Could not start `{program}` (is it on your PATH?): {err}"));
            return;
        }
    };
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    {
        let mut shared = shared.lock().unwrap();
        // Stop may have been clicked before there was a child to kill.
        if shared.stop {
            let _ = child.kill();
        }
        shared.child = Some(child);
    }

    thread::scope(|scope| {
        scope.spawn(|| log_lines(shared, ctx, stderr));
        log_lines(shared, ctx, stdout);
    });

    let child = shared.lock().unwrap().child.take();
    let status = child.and_then(|mut child| child.wait().ok());
    if shared.lock().unwrap().stop {
        log(shared, ctx, "Stopped".to_owned());
    } else if let Some(status) = status.filter(|s| !s.success()) {
        log(shared, ctx, format!("Failed ({status})"));
    }
}

fn log_lines(shared: &Mutex<Shared>, ctx: &egui::Context, output: impl Read) {
    // Split on bytes: device output is not always valid UTF-8.
    for line in BufReader::new(output).split(b'\n').map_while(Result::ok) {
        let line = String::from_utf8_lossy(&line).trim_end().replace('\t', "    ");
        log(shared, ctx, line);
    }
}

fn log(shared: &Mutex<Shared>, ctx: &egui::Context, line: String) {
    let mut shared = shared.lock().unwrap();
    shared.log.push(line);
    // Trim in chunks so a chatty logcat doesn't shift the whole log on every line.
    if shared.log.len() > MAX_LOG_LINES + 500 {
        let excess = shared.log.len() - MAX_LOG_LINES;
        shared.log.drain(..excess);
    }
    drop(shared);
    ctx.request_repaint();
}

/// Splits on whitespace, keeping quoted text together. Backslashes are literal (Windows paths).
fn split_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current: Option<String> = None;
    let mut quote = None;
    for c in input.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => current.get_or_insert_default().push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                current.get_or_insert_default();
            }
            None if c.is_whitespace() => args.extend(current.take()),
            None => current.get_or_insert_default().push(c),
        }
    }
    args.extend(current);
    args
}
