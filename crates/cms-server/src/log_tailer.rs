use crate::crawler_pulse::parse_access_logs_with_source;
use crate::storage::CmsStorage;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TAILER_CURSORS_META_KEY: &str = "log_tailer_cursors_v1";
const INITIAL_BACKFILL_BYTES: u64 = 256 * 1024;
const MAX_READ_CHUNK_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogFileCursor {
    pub offset: u64,
    pub file_id: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogTailerStatus {
    pub enabled: bool,
    pub paths: Vec<String>,
    pub last_poll_epoch: Option<u64>,
    pub total_lines_read: u64,
    pub total_events_ingested: u64,
    pub last_error: Option<String>,
}

fn now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(unix)]
fn file_identifier(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn file_identifier(_meta: &fs::Metadata) -> u64 {
    0
}

fn load_cursors(storage: &CmsStorage) -> HashMap<String, LogFileCursor> {
    storage
        .get_crawl_meta(TAILER_CURSORS_META_KEY)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_cursors(storage: &CmsStorage, cursors: &HashMap<String, LogFileCursor>) {
    if let Ok(raw) = serde_json::to_string(cursors) {
        let _ = storage.set_crawl_meta(TAILER_CURSORS_META_KEY, &raw);
    }
}

/// Polls all configured access log paths once, persisting byte offsets and handling `logrotate` rollovers.
pub fn poll_log_paths_once(
    paths: &[PathBuf],
    storage: &CmsStorage,
    status: &Arc<Mutex<LogTailerStatus>>,
) -> usize {
    let mut cursors = load_cursors(storage);
    let mut ingested_total = 0usize;
    let mut lines_total = 0u64;
    let mut last_err: Option<String> = None;
    let mut cursors_changed = false;

    for path in paths {
        let key = path.to_string_lossy().to_string();
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) => {
                last_err = Some(format!("{key}: {e}"));
                continue;
            }
        };
        let len = meta.len();
        let fid = file_identifier(&meta);

        let mut is_initial_backfill = false;
        let mut cursor = match cursors.get(&key).cloned() {
            Some(c) => {
                if (fid != 0 && c.file_id != 0 && fid != c.file_id) || len < c.offset {
                    // File rotated or truncated (`logrotate` copytruncate/rename)
                    LogFileCursor {
                        offset: 0,
                        file_id: fid,
                    }
                } else {
                    c
                }
            }
            None => {
                is_initial_backfill = len > INITIAL_BACKFILL_BYTES;
                LogFileCursor {
                    offset: len.saturating_sub(INITIAL_BACKFILL_BYTES),
                    file_id: fid,
                }
            }
        };

        if cursor.offset >= len {
            if cursor.file_id != fid {
                cursor.file_id = fid;
                cursors.insert(key, cursor);
                cursors_changed = true;
            }
            continue;
        }

        let mut file = match File::open(path) {
            Ok(f) => f,
            Err(e) => {
                last_err = Some(format!("{key}: {e}"));
                continue;
            }
        };
        if let Err(e) = file.seek(SeekFrom::Start(cursor.offset)) {
            last_err = Some(format!("{key}: seek failed: {e}"));
            continue;
        }

        let to_read = (len - cursor.offset).min(MAX_READ_CHUNK_BYTES as u64) as usize;
        let mut buf = vec![0u8; to_read];
        let n = match file.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                last_err = Some(format!("{key}: read failed: {e}"));
                continue;
            }
        };
        buf.truncate(n);

        let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') else {
            // Wait for complete newline-terminated log entry
            continue;
        };
        let mut slice = &buf[..=last_nl];
        if is_initial_backfill {
            if let Some(first_nl) = slice.iter().position(|&b| b == b'\n') {
                slice = &slice[first_nl + 1..];
            } else {
                cursor.offset += (last_nl + 1) as u64;
                cursor.file_id = fid;
                cursors.insert(key, cursor);
                cursors_changed = true;
                continue;
            }
        }

        let chunk = String::from_utf8_lossy(slice);
        let line_count = chunk.lines().count() as u64;
        lines_total += line_count;
        let events = parse_access_logs_with_source(&chunk, "log_tailer");
        if !events.is_empty() {
            match storage.record_crawl_events_batch(&events) {
                Ok(count) => ingested_total += count,
                Err(e) => last_err = Some(format!("{key}: store failed: {e}")),
            }
        }

        cursor.offset += (last_nl + 1) as u64;
        cursor.file_id = fid;
        cursors.insert(key, cursor);
        cursors_changed = true;
    }

    if cursors_changed {
        save_cursors(storage, &cursors);
    }

    if let Ok(mut st) = status.lock() {
        st.last_poll_epoch = Some(now_epoch_sec());
        st.total_lines_read += lines_total;
        st.total_events_ingested += ingested_total as u64;
        st.last_error = last_err;
    }
    ingested_total
}

/// Spawns a lightweight background thread polling configured access log files.
pub fn spawn_log_tailer(
    paths: Vec<PathBuf>,
    poll_secs: u64,
    storage: Arc<CmsStorage>,
    status: Arc<Mutex<LogTailerStatus>>,
) {
    let interval = Duration::from_secs(poll_secs.clamp(5, 300));
    thread::spawn(move || loop {
        let _ = poll_log_paths_once(&paths, &storage, &status);
        thread::sleep(interval);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn tailer_reads_incrementally_and_recovers_after_truncation() {
        let dir = std::env::temp_dir().join(format!(
            "zeeml_cms_tailer_test_{}_{}",
            std::process::id(),
            now_epoch_sec()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let storage = CmsStorage::open(&dir).unwrap();
        let log_path = dir.join("access.log");
        let status = Arc::new(Mutex::new(LogTailerStatus {
            enabled: true,
            paths: vec![log_path.to_string_lossy().to_string()],
            ..Default::default()
        }));

        let line1 = "66.249.66.1 - - [25/Dec/2026:12:00:00 +0000] \"GET /one HTTP/1.1\" 200 100 \"-\" \"Googlebot/2.1\"\n";
        let line2 = "66.249.66.2 - - [25/Dec/2026:12:01:00 +0000] \"GET /two HTTP/1.1\" 200 200 \"-\" \"Googlebot/2.1\"\n";
        let line3 = "66.249.66.3 - - [25/Dec/2026:12:02:00 +0000] \"GET /three HTTP/1.1\" 404 50 \"-\" \"Googlebot/2.1\"\n";

        fs::write(&log_path, line1).unwrap();
        assert_eq!(poll_log_paths_once(&[log_path.clone()], &storage, &status), 1);
        // Re-polling unchanged file yields 0 duplicates
        assert_eq!(poll_log_paths_once(&[log_path.clone()], &storage, &status), 0);

        // Append complete line + partial line (partial must be held until newline)
        let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
        f.write_all(line2.as_bytes()).unwrap();
        f.write_all(b"66.249.66.9 - - [25/Dec").unwrap();
        f.flush().unwrap();
        assert_eq!(poll_log_paths_once(&[log_path.clone()], &storage, &status), 1);

        // Simulate logrotate copytruncate with a shorter file
        fs::write(&log_path, line3).unwrap();
        assert_eq!(poll_log_paths_once(&[log_path.clone()], &storage, &status), 1);

        let events = storage.list_crawl_events(10).unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].path, "/one");
        assert_eq!(events[1].path, "/two");
        assert_eq!(events[2].path, "/three");
        assert!(events.iter().all(|e| e.source == "log_tailer"));

        let _ = fs::remove_dir_all(&dir);
    }
}
