// rsfx-gui.exe - Windows/GUI-subsystem self-extracting stub.
// Linked with /SUBSYSTEM:WINDOWS so Windows never allocates a console window
// for it at all (no black box and no flash).  stdio is attached to a parent
// terminal when there is one, otherwise bound to NUL; fatal errors appear in a
// message box.
#![windows_subsystem = "windows"]

fn main() {
    rsfx_stub::run_gui();
}
