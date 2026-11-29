//! Prometheus counters with labels. Label values come from configuration (modes, caller names) or fixed sets
//! (outcomes), never from request input, so the number of series stays bounded.

use std::{collections::BTreeMap, sync::Mutex};

#[derive(Default)]
pub struct Metrics {
    counters: Mutex<BTreeMap<(&'static str, String), u64>>,
    help: Mutex<BTreeMap<&'static str, &'static str>>,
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

    /// The `# HELP` text of a counter.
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
}
