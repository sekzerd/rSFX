// Test payload for rSFX end-to-end tests. Built with:
//   rustc -O tests/fixture.rs -o <payload_dir>/app.exe

use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    println!("[fixture] hello");
    println!("[fixture] args={:?}", args);
    println!("[fixture] cwd={}", std::env::current_dir().unwrap().display());
    println!(
        "[fixture] exe={}",
        std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "?".to_string())
    );
    println!(
        "[fixture] data.txt={}",
        std::path::Path::new("data.txt").exists()
    );
    let unicode = std::path::Path::new("子目录").join("数据 文件.txt");
    match std::fs::read_to_string(&unicode) {
        Ok(text) => println!("[fixture] unicode={}", text.trim()),
        Err(_) => println!("[fixture] unicode=MISSING"),
    }

    // threads + heap + TLS exercise the mapped image's runtime
    let handle = std::thread::spawn(|| {
        let mut v = Vec::new();
        for i in 0..10000 {
            v.push(i * 3);
        }
        v.iter().sum::<i64>()
    });
    println!("[fixture] thread_sum={}", handle.join().unwrap());

    let _ = std::fs::File::create("fixture-ran.txt")
        .and_then(|mut f| writeln!(f, "ran"));

    let exit = args
        .iter()
        .position(|a| a == "--exit")
        .and_then(|pos| args.get(pos + 1))
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(0);
    std::process::exit(exit);
}
