//! What a run is doing, for the live screen, and the person's request to skip a layer or stop.
//! Without a live screen nobody listens and nothing is ever cancelled.

use crate::finding::{Finding, Report};
use crate::Result;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Mutex;

pub enum Event {
    /// The layers this run will go through, in order: (key, title).
    Plan(Vec<(&'static str, String)>),
    Start(&'static str),
    Done {
        layer: &'static str,
        ran: bool,
        line: String,
        findings: Vec<Finding>,
    },
}

/// One layer of a run: its key, its title, and the work.
pub type Step<'a> = (&'static str, &'static str, Box<dyn FnOnce() -> Result<Report> + 'a>);

static SINK: Mutex<Option<Sender<Event>>> = Mutex::new(None);
static CANCEL: AtomicU8 = AtomicU8::new(NONE);
const NONE: u8 = 0;
const SKIP: u8 = 1;
const STOP: u8 = 2;

pub fn listen(tx: Sender<Event>) {
    if let Ok(mut sink) = SINK.lock() {
        *sink = Some(tx);
    }
}

fn send(event: Event) {
    if let Ok(sink) = SINK.lock() {
        if let Some(tx) = sink.as_ref() {
            let _ = tx.send(event);
        }
    }
}

/// Stops the layer that is running; the next one starts.
pub fn skip() {
    let _ = CANCEL.compare_exchange(NONE, SKIP, Ordering::SeqCst, Ordering::SeqCst);
}

/// Stops the layer that is running and every one after it. What already ran is kept.
pub fn stop() {
    CANCEL.store(STOP, Ordering::SeqCst);
}

/// True while a skip or stop is asked for: every outside program is stopped then.
pub fn cancelled() -> bool {
    CANCEL.load(Ordering::SeqCst) != NONE
}

/// Runs each step into the report. A step the person skipped or stopped is recorded as not run,
/// never as clean: its partial result is dropped.
pub fn run_steps(report: &mut Report, steps: Vec<Step>) {
    send(Event::Plan(steps.iter().map(|s| (s.0, s.1.to_string())).collect()));
    for (key, title, step) in steps {
        let (sections, findings) = (report.sections.len(), report.findings.len());
        if CANCEL.load(Ordering::SeqCst) == STOP {
            report.could_not_run(key, title, "stopped by you before it started");
        } else {
            send(Event::Start(key));
            let result = step();
            match CANCEL.load(Ordering::SeqCst) {
                SKIP => {
                    report.could_not_run(key, title, "skipped by you");
                    CANCEL.store(NONE, Ordering::SeqCst);
                }
                STOP => report.could_not_run(key, title, "stopped by you"),
                _ => crate::audit::layer(report, key, title, result),
            }
        }
        let added = &report.sections[sections..];
        let ran = added.iter().all(|s| s.ran);
        let line = added.iter().find(|s| !s.ran).or(added.first()).and_then(|s| s.lines.first()).cloned();
        send(Event::Done {
            layer: key,
            ran,
            line: line.unwrap_or_default(),
            findings: report.findings[findings..].to_vec(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_skipped_or_stopped_layer_is_not_run_and_the_rest_follow_the_request() {
        let mut r = Report::new("audit", "shop".into(), "/tmp".into());
        let ok = || {
            let mut part = Report::new("audit", "shop".into(), "/tmp".into());
            part.open("deps", "Packages");
            Ok(part)
        };
        let steps: Vec<Step> = vec![
            (
                "scan",
                "Read the code",
                Box::new(|| {
                    skip();
                    ok()
                }),
            ),
            ("deps", "Packages", Box::new(ok)),
            (
                "secrets",
                "Secrets",
                Box::new(|| {
                    stop();
                    ok()
                }),
            ),
            ("infra", "Infrastructure", Box::new(ok)),
        ];
        run_steps(&mut r, steps);
        CANCEL.store(NONE, Ordering::SeqCst);
        let got: Vec<_> =
            r.sections.iter().map(|s| (s.layer, s.ran, s.lines.first().cloned().unwrap_or_default())).collect();
        assert_eq!(
            got,
            [
                ("scan", false, "skipped by you".to_string()),
                ("deps", true, String::new()),
                ("secrets", false, "stopped by you".to_string()),
                ("infra", false, "stopped by you before it started".to_string()),
            ]
        );
    }
}
