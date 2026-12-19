//! DeltaScope.exe: the window application (everything is in the library, src/lib.rs).

// The release build is a window application; it borrows the parent console for command-line use.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    deltascope::window_main();
}
