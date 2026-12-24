//! A fixed-size set of register or upvalue indices.

/// A set of `u8` register or upvalue indices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct IndexSet([u128; 2]);

impl IndexSet {
    pub(crate) fn range(start: u8, end: u8) -> Self {
        let mut set = Self::default();
        for index in start..=end {
            set.insert(index);
        }
        set
    }

    pub(crate) fn insert(&mut self, index: u8) {
        self.0[usize::from(index >> 7)] |= 1 << (index & 127);
    }

    pub(crate) fn contains(self, index: u8) -> bool {
        self.0[usize::from(index >> 7)] & (1 << (index & 127)) != 0
    }

    pub(crate) fn union(self, other: Self) -> Self {
        Self([self.0[0] | other.0[0], self.0[1] | other.0[1]])
    }

    /// Remove every index from `start` up.
    pub(crate) fn remove_from(&mut self, start: u8) {
        let removed = Self::range(start, u8::MAX);
        self.0[0] &= !removed.0[0];
        self.0[1] &= !removed.0[1];
    }

    /// At most `limit` inclusive ranges that together hold every index. They hold nothing
    /// else unless the set needs more than `limit`; then the last one runs to the largest
    /// index.
    pub(crate) fn covering_ranges(self, limit: usize) -> Vec<(u8, u8)> {
        let mut ranges: Vec<(u8, u8)> = Vec::new();
        if self == Self::default() {
            return ranges;
        }
        for index in (0..=u8::MAX).filter(|&index| self.contains(index)) {
            let full = ranges.len() == limit;
            match ranges.last_mut() {
                Some((_, end)) if full || *end + 1 == index => *end = index,
                _ => ranges.push((index, index)),
            }
        }
        ranges
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(indices: &[u8]) -> IndexSet {
        let mut set = IndexSet::default();
        indices.iter().for_each(|&index| set.insert(index));
        set
    }

    #[test]
    fn ranges_cover_the_set_and_widen_only_past_the_limit() {
        let indices = set(&[0, 1, 5, 127, 128, 200, 255]);
        let exact = vec![(0, 1), (5, 5), (127, 128), (200, 200), (255, 255)];
        assert_eq!(indices.covering_ranges(5), exact);
        assert_eq!(indices.covering_ranges(3), [(0, 1), (5, 5), (127, 255)]);
        assert!(IndexSet::default().covering_ranges(3).is_empty());
    }

    #[test]
    fn removing_from_an_index_keeps_the_smaller_ones() {
        let mut indices = set(&[3, 127, 128, 255]);
        indices.remove_from(128);
        assert_eq!(indices, set(&[3, 127]));
        indices.remove_from(0);
        assert_eq!(indices, IndexSet::default());
    }
}
