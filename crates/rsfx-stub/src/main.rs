// rsfx.exe - console-subsystem self-extracting stub.
// The stub logic lives in the rsfx_stub library; this binary only decides the
// Windows subsystem (console here, GUI in gui.rs).
fn main() {
    rsfx_stub::run();
}
