//! Resource limits for everything the bank sends.

/// Upper bounds on what the crate accepts from a bank.
///
/// The defaults fit every real EBICS exchange and stop a hostile or broken server from
/// exhausting memory. A limit that is hit ends the exchange with
/// [`ErrorKind::Limit`](crate::ErrorKind::Limit).
///
/// ```
/// use ebics_kit::Limits;
///
/// let limits = Limits { max_order_data_bytes: 1 << 30, ..Limits::default() };
/// assert_eq!(limits.max_segments, 1024);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Limits {
    /// The size of one HTTP response body. Default 4 MiB (a 1 MB segment is about 1.4 MB
    /// of XML).
    pub max_response_bytes: usize,
    /// The number of segments of one download. Default 1024.
    pub max_segments: u32,
    /// The size of downloaded order data after decompression. Default 256 MiB.
    pub max_order_data_bytes: usize,
    /// The number of files in one ZIP container, directories included. Default 1000.
    pub max_files: usize,
    /// The size of all files of one ZIP container together after unpacking. Default 256 MiB.
    pub max_unpacked_bytes: usize,
    /// The depth of the XML element tree. Default 32.
    pub max_xml_depth: usize,
    /// The number of XML elements in one document; in the customer protocol (HAC), in one
    /// step. Default 100 000.
    pub max_xml_elements: usize,
    /// The number of attributes on one element. Default 32.
    pub max_xml_attributes: usize,
    /// The size of one text node. Default 2 MiB.
    pub max_text_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_response_bytes: 4 << 20,
            max_segments: 1024,
            max_order_data_bytes: 256 << 20,
            max_files: 1000,
            max_unpacked_bytes: 256 << 20,
            max_xml_depth: 32,
            max_xml_elements: 100_000,
            max_xml_attributes: 32,
            max_text_bytes: 2 << 20,
        }
    }
}
