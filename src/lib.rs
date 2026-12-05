#![no_std]
#![doc = include_str!("../README.md")]

/// Whether `id` is an EBICS order ID (`OrderIDType` in `ebics_types_H005.xsd`).
///
/// Exactly four characters: an uppercase letter, then three uppercase letters or
/// digits. The bank assigns the order ID when it accepts an upload; a customer
/// system uses it to find the order again in the customer protocol (HAC).
///
/// ```
/// use ebics_kit::is_order_id;
///
/// assert!(is_order_id("A0X7"));
/// assert!(!is_order_id("0A12")); // starts with a digit
/// assert!(!is_order_id("a012")); // lowercase
/// assert!(!is_order_id("A01")); // too short
/// ```
#[must_use]
pub const fn is_order_id(id: &str) -> bool {
    let b = id.as_bytes();
    if b.len() != 4 || !b[0].is_ascii_uppercase() {
        return false;
    }
    let mut i = 1;
    while i < 4 {
        if !(b[i].is_ascii_uppercase() || b[i].is_ascii_digit()) {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::is_order_id;

    #[test]
    fn rejects_non_ascii_of_the_right_byte_length() {
        assert!(!is_order_id("AÄB")); // four bytes, three characters
    }

    #[test]
    fn rejects_whitespace_and_symbols() {
        assert!(!is_order_id("A 12"));
        assert!(!is_order_id("A-12"));
        assert!(!is_order_id("A0123"));
    }
}
