//! DeltaScope: sees everything that changes on a Windows PC. Snapshots and their comparison,
//! live monitoring, folder and backup comparison.

// The release build is a window application; it borrows the parent console for command-line use.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod background;
mod delete;
mod cli;
mod compare;
mod contents;
mod dircompare;
mod etw;
mod gui;
mod history;
mod loldrivers;
mod model;
mod monitor;
mod program_filter;
mod programs;
mod record;
mod recover;
mod report;
mod rules;
mod scan;
mod settings;
mod signature;
mod snapshot;
mod suspicious;
mod text;
mod nethistory;
mod netwatch;
mod proclog;
mod textdiff;
mod timeline;
mod undo;
mod usn;
mod vault;
mod win;

fn main() {
    std::panic::set_hook(Box::new(|info| {
        let bt = std::backtrace::Backtrace::force_capture();
        settings::log(&format!("Unexpected error: {}\n{}", info, bt));
    }));
    rules::init(&settings::load_noise_patterns());
    let args: Vec<String> = std::env::args().skip(1).collect();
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
