//! `Msg.Truncate` (msg_truncate.go of miekg/dns v1.1.74).

use std::collections::HashSet;

use super::add;
use super::compress::{domain_name_len, LenMap};
use super::msg::{Msg, HEADER_SIZE};
use super::rr::{rr_len, Rr};

/// `MinMsgSize`.
const MIN_MSG_SIZE: usize = 512;

/// `truncateLoop`, in Go's ints.
fn truncate_loop(rrs: &[Rr], size: i64, l: i64, comp: &mut LenMap) -> (i64, usize) {
    let mut l = l;
    for (i, r) in rrs.iter().enumerate() {
        let off = usize::try_from(l).unwrap_or(0);
        l = l.saturating_add(i64::try_from(r.len(off, comp)).unwrap_or(i64::MAX));
        if l > size {
            return (size, i);
        }
        if l == size {
            return (l, add(i, 1));
        }
    }
    (l, rrs.len())
}

impl Msg {
    /// `Truncate`: drop records until the compressed message fits `size`
    /// (at least 512), keeping the OPT record (moved last) and setting TC
    /// when anything was dropped. A TSIG-signed message is left alone.
    pub fn truncate(&mut self, size: usize) {
        if self.is_tsig() {
            return;
        }
        let size = size.max(MIN_MSG_SIZE);
        let mut none: LenMap = None;
        if self.len_with(&mut none) <= size {
            self.compress = false;
            return;
        }
        self.compress = true;
        let mut size = i64::try_from(size).unwrap_or(i64::MAX);
        let edns0 = self.is_edns0_index().map(|i| self.extra.remove(i));
        if let Some(o) = &edns0 {
            size = size.saturating_sub(i64::try_from(rr_len(o)).unwrap_or(i64::MAX));
        }
        let mut comp: LenMap = Some(HashSet::new());
        let mut l = HEADER_SIZE;
        for q in &self.question {
            l = add(l, add(domain_name_len(&q.name, l, &mut comp, true), 4));
        }
        let mut l = i64::try_from(l).unwrap_or(i64::MAX);
        let mut n_an = 0usize;
        if l < size {
            (l, n_an) = truncate_loop(&self.answer, size, l, &mut comp);
        }
        let mut n_ns = 0usize;
        if l < size {
            (l, n_ns) = truncate_loop(&self.ns, size, l, &mut comp);
        }
        let mut n_ex = 0usize;
        if l < size {
            (_, n_ex) = truncate_loop(&self.extra, size, l, &mut comp);
        }
        self.hdr.truncated = self.hdr.truncated
            || self.answer.len() > n_an
            || self.ns.len() > n_ns
            || self.extra.len() > n_ex;
        self.answer.truncate(n_an);
        self.ns.truncate(n_ns);
        self.extra.truncate(n_ex);
        if let Some(o) = edns0 {
            self.extra.push(o);
        }
    }
}
