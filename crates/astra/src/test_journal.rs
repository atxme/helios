//! Reads what a test leaves in the journal.
//!
//! What `tracing` remembers of each line is process-wide: a journal is read in
//! a process of its own.

use std::sync::{Arc, Mutex};

const CHILD: &str = "ASTRA_TEST_JOURNAL_CHILD";

/// Runs `test` again in a child process; `true` in that child.
pub(crate) fn in_child(test: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([test, "--exact", "--test-threads=1", "--nocapture"])
        .env(CHILD, "1")
        .output()
        .expect("child test");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && said.contains("1 passed"),
        "{said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

#[derive(Clone, Default)]
pub(crate) struct Journal(Arc<Mutex<Vec<u8>>>);

impl Journal {
    pub(crate) fn capture(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    /// The lines written so far that hold `cause`.
    pub(crate) fn lines(&self, cause: &str) -> Vec<String> {
        String::from_utf8(self.0.lock().expect("journal").clone())
            .expect("UTF-8")
            .lines()
            .filter(|line| line.contains(cause))
            .map(str::to_owned)
            .collect()
    }
}

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("journal").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
