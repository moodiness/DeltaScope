//! DeltaScope-cli: the console version of DeltaScope, for terminals and scripts. It runs the same
//! commands as DeltaScope.exe, without the window. Being a console program, the shell waits for it
//! and gets its exit code.

// The modules are shared with DeltaScope.exe (src/main.rs): what only the window uses is unused here.
#![allow(dead_code)]

mod cli;
mod compare;
mod contents;
mod dircompare;
mod history;
mod etw;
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
        eprintln!("Unexpected error: {}", info);
    }));
    rules::init(&settings::load_noise_patterns());
    // The user waits for its results
    win::prefer_speed();
    let args: Vec<String> = std::env::args().skip(1).collect();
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
