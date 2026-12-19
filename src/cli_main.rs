//! DeltaScope-cli: the console version of DeltaScope, for terminals and scripts. It runs the same
//! commands as DeltaScope.exe, without the window (everything is in the library, src/lib.rs).

fn main() {
    deltascope::console_main();
}
