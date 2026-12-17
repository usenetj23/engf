
pub fn occurs(pattern: &[u8], mask: &[u8], first: usize, last: usize, data: &[u8]) -> bool {
    if pattern.is_empty() || pattern.len() != mask.len() || first > last {
        return false;
    }
    let starts = last.saturating_sub(first).saturating_add(1);
    data.get(first..).unwrap_or_default().windows(pattern.len()).take(starts)
        .any(|part| part.iter().zip(pattern).zip(mask).all(|((byte, wanted), mask)| byte & mask == wanted & mask))
}

#[cfg(test)]
mod tests {
    use super::occurs;

    #[test]
    fn only_a_start_in_the_range_counts() {
        let data = [0, 1, 2, 1, 9];
        assert!(occurs(&[1, 0, 1], &[255, 0, 255], 0, 4, &data));
        assert!(occurs(&[1, 9], &[255, 255], 3, 3, &data));
        for (pattern, mask, first, last) in [(&[1u8, 9][..], &[255u8, 255][..], 0, 2), (&[1, 9], &[255, 255], 4, 9), (&[9, 0], &[255, 0], 4, 4),
                                             (&[1], &[255], 3, 1), (&[], &[], 0, 4), (&[1], &[255], 99, 100), (&[1], &[], 0, 4)] {
            assert!(!occurs(pattern, mask, first, last, &data), "{pattern:?} {first} {last}");
        }
    }
}
