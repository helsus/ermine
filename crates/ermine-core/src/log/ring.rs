//! The recent lines for `ermine log`: whole lines in a fixed byte budget, oldest dropped first.
use std::collections::VecDeque;

pub(super) const SIZE: usize = 64 * 1024;
const LINE_MAX: usize = 2048;

#[derive(Debug)]
pub(super) struct Ring {
    buf: VecDeque<u8>,
    cap: usize,
}

impl Ring {
    pub(super) const fn new() -> Self {
        Self {
            buf: VecDeque::new(),
            cap: 0,
        }
    }

    pub(super) fn enable(&mut self, cap: usize) {
        if self.cap == 0 && cap > 1 {
            self.cap = cap;
            self.buf.reserve_exact(cap);
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.cap != 0
    }

    pub(super) fn push(&mut self, line: &str) {
        if self.cap == 0 {
            return;
        }
        let line = &line[..line.floor_char_boundary(LINE_MAX.min(self.cap - 1))];
        while self.buf.len() + line.len() + 1 > self.cap {
            match self.buf.iter().position(|&b| b == b'\n') {
                Some(end) => drop(self.buf.drain(..=end)),
                None => self.buf.clear(),
            }
        }
        self.buf
            .extend(line.bytes().map(|b| if b == b'\n' { b' ' } else { b }));
        self.buf.push_back(b'\n');
    }

    pub(super) fn text(&self) -> String {
        let (a, b) = self.buf.as_slices();
        let mut bytes = Vec::with_capacity(a.len() + b.len());
        bytes.extend_from_slice(a);
        bytes.extend_from_slice(b);
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[cfg(test)]
    fn allocated(&self) -> usize {
        self.buf.capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_until_enabled() {
        let mut r = Ring::new();
        r.push("x");
        assert_eq!(r.text(), "");
        assert_eq!(r.allocated(), 0);
    }

    #[test]
    fn wraps_by_whole_lines_within_its_bound() {
        let mut r = Ring::new();
        r.enable(64);
        let allocated = r.allocated();
        for n in 0..1000 {
            r.push(&format!("line {n:04}"));
            assert!(r.buf.len() <= 64);
        }
        assert_eq!(
            r.text(),
            "line 0994\nline 0995\nline 0996\nline 0997\nline 0998\nline 0999\n"
        );
        assert_eq!(r.allocated(), allocated);
        r.push(&"\u{e9}".repeat(100));
        let text = r.text();
        assert!(text.len() <= 64 && text.ends_with('\n'), "{text}");
        assert!(!text.contains('\u{fffd}'), "{text}");
        r.push("a\nb");
        assert!(r.text().ends_with("a b\n"));
    }
}
