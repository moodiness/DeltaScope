//! DeltaScope: sees everything that changes on a Windows PC. Snapshots and their comparison,
//! live monitoring, folder and backup comparison. Both programs run this library: DeltaScope.exe
//! (src/main.rs) with its window, DeltaScope-cli.exe (src/cli_main.rs) in a console.

mod actions;
mod activity;
mod capture;
mod background;
mod byprogram;
mod delete;
mod cli;
mod compare;
mod contents;
mod dircompare;
mod etw;
mod gui;
mod history;
mod id_access;
mod identity;
mod json;
mod loads;
mod loldrivers;
mod model;
mod monitor;
mod perms;
mod program_filter;
mod programs;
mod record;
mod recover;
mod report;
mod rules;
mod scan;
mod scripts;
mod settings;
mod signature;
mod snapshot;
mod suspicious;
mod text;
mod net;
mod nethistory;
mod netwatch;
mod proclog;
mod reads;
mod textdiff;
mod timeline;
mod undo;
mod update;
mod usn;
mod vault;
mod watchlog;
mod win;

/// DeltaScope.exe: the window, the commands given on its command line, or the background watch.
pub fn window_main() {
    std::panic::set_hook(Box::new(|info| {
        let bt = std::backtrace::Backtrace::force_capture();
        settings::log(&format!("Unexpected error: {}\n{}", info, bt));
    }));
    rules::init(&settings::load_noise_patterns());
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // Read by settings::data_dir
    settings::take_data_arg(&mut args);
    if args.len() == 1 && args[0] == background::ARG {
        std::process::exit(background::run());
    }
    // The user waits for what the window and the command line do (not for the background watch)
    win::prefer_speed();
    // A snapshot file given alone (Open with, or dropped on DeltaScope.exe) opens in the window
    if args.len() == 1 && args[0].to_ascii_lowercase().ends_with(".dsnap") && std::path::Path::new(&args[0]).is_file() {
        gui::run(Some(args[0].clone()));
        return;
    }
    if !args.is_empty() {
        std::process::exit(cli::run(args));
    }
    gui::run(None);
}

/// DeltaScope-cli.exe: the same commands without the window. Being a console program, the shell
/// waits for it and gets its exit code.
pub fn console_main() {
    std::panic::set_hook(Box::new(|info| {
        let bt = std::backtrace::Backtrace::force_capture();
        settings::log(&format!("Unexpected error: {}\n{}", info, bt));
        eprintln!("Unexpected error: {}", info);
    }));
    rules::init(&settings::load_noise_patterns());
    // The user waits for its results
    win::prefer_speed();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // Read by settings::data_dir
    settings::take_data_arg(&mut args);
    if args.is_empty() {
        cli::run(vec!["help".into()]);
        if own_console() {
            // Opened by a double-click: keep the window open until the help has been read.
            println!();
            println!("Press Enter to close this window.");
            let _ = std::io::stdin().read_line(&mut String::new());
        }
        return;
    }
    std::process::exit(cli::run(args));
}

/// True when this program is alone on its console: the console was opened just for it (a
/// double-click in Explorer) rather than borrowed from a terminal.
fn own_console() -> bool {
    use windows_sys::Win32::System::Console::GetConsoleProcessList;
    let mut ids = [0u32; 4];
    unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) == 1 }
}
