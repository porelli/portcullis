//! A Python `dict` keyed by `str`: insertion order, `d[k] = v` keeps an
//! existing key's position and replaces its value, `setdefault`.

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub struct PyDict<V> {
    entries: Vec<(String, V)>,
    index: HashMap<String, usize>,
}

impl<V> Default for PyDict<V> {
    fn default() -> Self {
        PyDict {
            entries: Vec::new(),
            index: HashMap::new(),
        }
    }
}

impl<V> PyDict<V> {
    pub fn new() -> Self {
        PyDict::default()
    }

    /// `d[key] = value`.
    pub fn insert(&mut self, key: String, value: V) {
        match self.index.get(&key).and_then(|&i| self.entries.get_mut(i)) {
            Some(entry) => entry.1 = value,
            None => {
                self.index.insert(key.clone(), self.entries.len());
                self.entries.push((key, value));
            }
        }
    }

    /// `d.setdefault(key, default())`.
    pub fn setdefault(&mut self, key: &str, default: impl FnOnce() -> V) -> &mut V {
        let i = match self.index.get(key) {
            Some(&i) => i,
            None => {
                let i = self.entries.len();
                self.index.insert(key.to_string(), i);
                self.entries.push((key.to_string(), default()));
                i
            }
        };
        // `i` indexes `entries` (just checked or pushed).
        match self.entries.get_mut(i) {
            Some(entry) => &mut entry.1,
            None => unreachable_entry(),
        }
    }

    pub fn get(&self, key: &str) -> Option<&V> {
        self.index
            .get(key)
            .and_then(|&i| self.entries.get(i))
            .map(|e| &e.1)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.index.contains_key(key)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// (key, value) in dict order.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.iter().map(|(_, v)| v)
    }
}

#[allow(clippy::panic)]
fn unreachable_entry() -> ! {
    // Never reached: setdefault's index always points into `entries`.
    panic!("PyDict index out of sync")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dict_semantics() {
        let mut d = PyDict::new();
        d.insert("a".to_string(), 1);
        d.insert("b".to_string(), 2);
        d.insert("a".to_string(), 3);
        assert_eq!(
            d.iter().collect::<Vec<_>>(),
            vec![(&"a".to_string(), &3), (&"b".to_string(), &2)]
        );
        *d.setdefault("c", || 0) += 5;
        *d.setdefault("a", || 0) += 1;
        assert_eq!(d.get("a"), Some(&4));
        assert_eq!(d.get("c"), Some(&5));
        assert_eq!(d.len(), 3);
    }
}
