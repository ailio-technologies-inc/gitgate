//! Prometheus counters with labels. Label values come from configuration (modes, caller names) or fixed sets
//! (outcomes), never from request input, so the number of series stays bounded.

use std::{collections::BTreeMap, sync::Mutex};

#[derive(Default)]
pub struct Metrics {
    counters: Mutex<BTreeMap<(&'static str, String), u64>>,
    gauges: Mutex<BTreeMap<(&'static str, String), i64>>,
    histograms: Mutex<BTreeMap<(&'static str, String), Histogram>>,
    help: Mutex<BTreeMap<&'static str, &'static str>>,
}

/// Upper bounds of the latency buckets, in seconds.
const BUCKETS: [f64; 15] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0,
];

#[derive(Default, Clone)]
struct Histogram {
    counts: [u64; BUCKETS.len()],
    count: u64,
    sum: f64,
}

fn labels(l: &[(&str, &str)]) -> String {
    if l.is_empty() {
        return String::new();
    }
    let inner: Vec<String> = l
        .iter()
        .map(|(k, v)| {
            let v = v
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n");
            format!("{k}=\"{v}\"")
        })
        .collect();
    format!("{{{}}}", inner.join(","))
}

impl Metrics {
    /// Adds `by` to the counter `name` with these labels.
    pub fn add(&self, name: &'static str, l: &[(&str, &str)], by: u64) {
        *self
            .counters
            .lock()
            .unwrap()
            .entry((name, labels(l)))
            .or_default() += by;
    }

    pub fn inc(&self, name: &'static str, l: &[(&str, &str)]) {
        self.add(name, l, 1);
    }

    /// Sets the gauge `name` with these labels.
    pub fn set(&self, name: &'static str, l: &[(&str, &str)], v: i64) {
        self.gauges.lock().unwrap().insert((name, labels(l)), v);
    }

    /// Adds an observation (seconds) to the histogram `name` with these labels.
    pub fn observe(&self, name: &'static str, l: &[(&str, &str)], secs: f64) {
        let mut h = self.histograms.lock().unwrap();
        let e = h.entry((name, labels(l))).or_default();
        for (i, b) in BUCKETS.iter().enumerate() {
            if secs <= *b {
                e.counts[i] += 1;
            }
        }
        e.count += 1;
        e.sum += secs;
    }

    /// The `# HELP` text of a metric.
    pub fn help(&self, name: &'static str, help: &'static str) {
        self.help.lock().unwrap().insert(name, help);
    }

    pub fn get(&self, name: &'static str, l: &[(&str, &str)]) -> u64 {
        self.counters
            .lock()
            .unwrap()
            .get(&(name, labels(l)))
            .copied()
            .unwrap_or(0)
    }

    pub fn render(&self) -> String {
        let help = self.help.lock().unwrap().clone();
        let counters = self.counters.lock().unwrap();
        let mut s = String::new();
        let mut last = "";
        for ((name, l), v) in counters.iter() {
            if *name != last {
                if let Some(h) = help.get(name) {
                    s += &format!("# HELP {name} {h}\n");
                }
                s += &format!("# TYPE {name} counter\n");
                last = name;
            }
            s += &format!("{name}{l} {v}\n");
        }
        drop(counters);
        let mut last = "";
        for ((name, l), v) in self.gauges.lock().unwrap().iter() {
            if *name != last {
                if let Some(h) = help.get(name) {
                    s += &format!("# HELP {name} {h}\n");
                }
                s += &format!("# TYPE {name} gauge\n");
                last = name;
            }
            s += &format!("{name}{l} {v}\n");
        }
        let mut last = "";
        for ((name, l), h) in self.histograms.lock().unwrap().iter() {
            if *name != last {
                if let Some(t) = help.get(name) {
                    s += &format!("# HELP {name} {t}\n");
                }
                s += &format!("# TYPE {name} histogram\n");
                last = name;
            }
            // `le` joins the other labels.
            let with = |le: &str| {
                if l.is_empty() {
                    format!("{{le=\"{le}\"}}")
                } else {
                    format!("{},le=\"{le}\"}}", &l[..l.len() - 1])
                }
            };
            for (i, b) in BUCKETS.iter().enumerate() {
                s += &format!("{name}_bucket{} {}\n", with(&b.to_string()), h.counts[i]);
            }
            s += &format!("{name}_bucket{} {}\n", with("+Inf"), h.count);
            s += &format!("{name}_sum{l} {}\n{name}_count{l} {}\n", h.sum, h.count);
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders() {
        let m = Metrics::default();
        m.help("gitgate_x_total", "Things.");
        m.add("gitgate_x_total", &[("mode", "managed")], 0);
        m.inc("gitgate_x_total", &[("mode", "unmanaged")]);
        m.add("gitgate_x_total", &[("mode", "unmanaged")], 2);
        m.inc("gitgate_y_total", &[]);
        assert_eq!(
            m.render(),
            "# HELP gitgate_x_total Things.\n# TYPE gitgate_x_total counter\ngitgate_x_total{mode=\"managed\"} 0\n\
             gitgate_x_total{mode=\"unmanaged\"} 3\n# TYPE gitgate_y_total counter\ngitgate_y_total 1\n"
        );
        assert_eq!(m.get("gitgate_x_total", &[("mode", "unmanaged")]), 3);
    }

    #[test]
    fn renders_gauges_and_histograms() {
        let m = Metrics::default();
        m.set("gitgate_g", &[("resource", "core")], 4999);
        m.observe("gitgate_h_seconds", &[("mode", "managed")], 0.2);
        m.observe("gitgate_h_seconds", &[("mode", "managed")], 7.0);
        let r = m.render();
        assert!(
            r.contains("# TYPE gitgate_g gauge\ngitgate_g{resource=\"core\"} 4999\n"),
            "{r}"
        );
        assert!(
            r.contains("gitgate_h_seconds_bucket{mode=\"managed\",le=\"0.1\"} 0\n"),
            "{r}"
        );
        assert!(
            r.contains("gitgate_h_seconds_bucket{mode=\"managed\",le=\"0.25\"} 1\n"),
            "{r}"
        );
        assert!(
            r.contains("gitgate_h_seconds_bucket{mode=\"managed\",le=\"10\"} 2\n"),
            "{r}"
        );
        assert!(
            r.contains("gitgate_h_seconds_bucket{mode=\"managed\",le=\"+Inf\"} 2\n"),
            "{r}"
        );
        assert!(
            r.contains("gitgate_h_seconds_count{mode=\"managed\"} 2\n"),
            "{r}"
        );
    }
}
