// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Whole-process replacement for an explicitly configured cold guest reset.

pub(crate) fn exec() -> std::io::Error {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;

        match std::env::current_exe() {
            Ok(exe) => std::process::Command::new(exe)
                .args(std::env::args_os().skip(1))
                .exec(),
            Err(err) => err,
        }
    }
    #[cfg(not(target_os = "linux"))]
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "VM recreation requires Linux",
    )
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::Read;
    use std::io::Seek;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn recreates_process_without_losing_state() {
        const STATE: &str = "OPENVMM_TEST_RECREATE_STATE";
        let Some(path) = std::env::var_os(STATE) else {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("state");
            std::fs::write(&path, "0 0 0").unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "recreate::tests::recreates_process_without_losing_state",
                    "--nocapture",
                ])
                .env(STATE, &path)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                std::fs::read_to_string(path)
                    .unwrap()
                    .split_whitespace()
                    .next(),
                Some("3")
            );
            return;
        };

        let mut state = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        state.try_lock().expect("old storage handle survived exec");
        let mut contents = String::new();
        state.read_to_string(&mut contents).unwrap();
        let mut fields = contents.split_whitespace();
        let boot: u32 = fields.next().unwrap().parse().unwrap();
        let pid: u32 = fields.next().unwrap().parse().unwrap();
        let port: u16 = fields.next().unwrap().parse().unwrap();
        if boot != 0 {
            assert_eq!(pid, std::process::id());
        }
        let listener = TcpListener::bind(("127.0.0.1", port)).expect("old listener survived exec");
        let port = listener.local_addr().unwrap().port();
        for task in std::fs::read_dir("/proc/self/task").unwrap() {
            let name = std::fs::read_to_string(task.unwrap().path().join("comm")).unwrap();
            assert_ne!(name.trim(), "old-stdio");
        }
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let thread_barrier = barrier.clone();
        std::thread::Builder::new()
            .name("old-stdio".into())
            .spawn(move || {
                thread_barrier.wait();
                loop {
                    std::thread::park();
                }
            })
            .unwrap();
        barrier.wait();
        state.rewind().unwrap();
        state.set_len(0).unwrap();
        write!(state, "{} {} {port}", boot + 1, std::process::id()).unwrap();
        state.flush().unwrap();
        if boot < 2 {
            panic!("exec failed: {}", super::exec());
        }
    }
}
