/// One outstanding save-before-close request. An acknowledgement is a correlation
/// token, not authorization: the command also checks the exact main viewer origin.
#[derive(Default)]
pub struct CloseGate {
    next: u64,
    pending: Option<(String, u64)>,
}

pub const CLOSE_TIMEOUT_MS: u64 = 30_000;

pub fn valid_ack_source(label: &str, url: &url::Url, origin: Option<&url::Url>) -> bool {
    label == "main" && crate::core::same_viewer(url, origin)
}

#[derive(Debug, PartialEq)]
pub enum CloseResult {
    Ignored,
    KeepOpen,
    Finish,
}

impl CloseGate {
    pub fn cancel(&mut self) {
        self.pending = None;
    }

    pub fn waiting(&self) -> bool {
        self.pending.is_some()
    }

    pub fn begin(&mut self, now: u64) -> Option<String> {
        if self.pending.is_some() {
            return None;
        }
        self.next += 1;
        let id = format!("close-{}", self.next);
        self.pending = Some((id.clone(), now));
        Some(id)
    }

    pub fn acknowledge(&mut self, id: &str, ok: bool, now: u64) -> CloseResult {
        let Some((expected, started)) = &self.pending else {
            return CloseResult::Ignored;
        };
        if id != expected {
            return CloseResult::Ignored;
        }
        let expired = now.saturating_sub(*started) >= CLOSE_TIMEOUT_MS;
        self.pending = None;
        if ok && !expired {
            CloseResult::Finish
        } else {
            CloseResult::KeepOpen
        }
    }

    pub fn expire(&mut self, now: u64) -> bool {
        if self
            .pending
            .as_ref()
            .is_some_and(|(_, started)| now.saturating_sub(*started) >= CLOSE_TIMEOUT_MS)
        {
            self.pending = None;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_close_is_singleflight_and_only_matching_success_can_finish() {
        let mut gate = CloseGate::default();
        let id = gate.begin(10).unwrap();
        assert!(gate.begin(11).is_none());
        assert_eq!(gate.acknowledge("wrong", true, 12), CloseResult::Ignored);
        assert!(gate.begin(13).is_none());
        assert_eq!(gate.acknowledge(&id, true, 14), CloseResult::Finish);
        assert_eq!(gate.acknowledge(&id, true, 15), CloseResult::Ignored);
    }

    #[test]
    fn failed_save_allows_retry_and_late_reply_cannot_close_the_retry() {
        let mut gate = CloseGate::default();
        let first = gate.begin(0).unwrap();
        assert_eq!(gate.acknowledge(&first, false, 1), CloseResult::KeepOpen);
        let retry = gate.begin(2).unwrap();
        assert_ne!(first, retry);
        assert_eq!(gate.acknowledge(&first, true, 3), CloseResult::Ignored);
        assert_eq!(gate.acknowledge(&retry, true, 4), CloseResult::Finish);
    }

    #[test]
    fn timeout_preserves_window_and_allows_retry_without_accepting_late_success() {
        let mut gate = CloseGate::default();
        let first = gate.begin(0).unwrap();
        assert!(!gate.expire(CLOSE_TIMEOUT_MS - 1));
        assert!(gate.expire(CLOSE_TIMEOUT_MS));
        assert_eq!(
            gate.acknowledge(&first, true, CLOSE_TIMEOUT_MS),
            CloseResult::Ignored
        );
        assert!(gate.begin(CLOSE_TIMEOUT_MS + 1).is_some());
    }

    #[test]
    fn success_at_deadline_does_not_race_timeout() {
        let mut gate = CloseGate::default();
        let id = gate.begin(0).unwrap();
        assert_eq!(
            gate.acknowledge(&id, true, CLOSE_TIMEOUT_MS),
            CloseResult::KeepOpen
        );
    }

    #[test]
    fn only_the_main_window_at_the_exact_viewer_origin_may_acknowledge() {
        let origin = url::Url::parse("http://127.0.0.1:28417/").unwrap();
        assert!(valid_ack_source("main", &origin, Some(&origin)));
        assert!(!valid_ack_source("other", &origin, Some(&origin)));
        assert!(!valid_ack_source("main", &origin, None));
        for other in [
            "http://127.0.0.1:28418/",
            "http://localhost:28417/",
            "tauri://localhost/index.html",
        ] {
            assert!(!valid_ack_source(
                "main",
                &url::Url::parse(other).unwrap(),
                Some(&origin)
            ));
        }
    }

    #[test]
    fn a_restarted_viewer_never_accepts_the_old_request() {
        let mut gate = CloseGate::default();
        let old = gate.begin(0).unwrap();
        gate.cancel();
        let current = gate.begin(1).unwrap();
        assert_ne!(old, current);
        assert_eq!(gate.acknowledge(&old, true, 2), CloseResult::Ignored);
        assert_eq!(gate.acknowledge(&current, true, 3), CloseResult::Finish);
    }
}
