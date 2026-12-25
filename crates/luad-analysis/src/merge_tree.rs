//! Joining many values two at a time without joining each into an ever larger one.

/// Joins values as they come, always pairing results made from equally many values, so
/// evidence is copied a logarithmic number of times. The join must be associative.
pub(crate) struct MergeTree<T> {
    /// Joined runs with the base-two logarithm of their lengths, in strictly falling order.
    runs: Vec<(u32, T)>,
}

impl<T> Default for MergeTree<T> {
    fn default() -> Self {
        Self { runs: Vec::new() }
    }
}

impl<T> MergeTree<T> {
    pub(crate) fn push(&mut self, value: T, join: impl Fn(&T, &T) -> T) {
        let mut rank = 0;
        let mut value = value;
        while self.runs.last().is_some_and(|(last, _)| *last == rank) {
            if let Some((_, earlier)) = self.runs.pop() {
                value = join(&earlier, &value);
                rank += 1;
            }
        }
        self.runs.push((rank, value));
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    /// The join of all values, or `None` if there were none.
    pub(crate) fn finish(self, join: impl Fn(&T, &T) -> T) -> Option<T> {
        self.runs
            .into_iter()
            .rev()
            .map(|(_, value)| value)
            .reduce(|later, earlier| join(&earlier, &later))
    }
}

/// Fewest ways into a block for which joining them through a tree is worth it.
pub(crate) const MANY_PREDECESSORS: usize = 8;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_every_value_once_and_in_order() {
        let join = |left: &Vec<usize>, right: &Vec<usize>| [&left[..], &right[..]].concat();
        for count in 0..70 {
            let mut tree = MergeTree::default();
            for value in 0..count {
                tree.push(vec![value], join);
            }
            let expected = (count > 0).then(|| (0..count).collect());
            assert_eq!(tree.finish(join), expected);
        }
    }
}
