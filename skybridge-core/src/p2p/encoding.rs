//! Deterministic encoding helpers for handshake compatibility.

// These limits mirror the mature Apple MessageA capability decoder. Keeping
// them at this low-level boundary prevents every current caller from having to
// remember to validate attacker-controlled counts and lengths before
// allocating.
const MAX_STRING_ARRAY_COUNT: usize = 32;
const MAX_STRING_BYTE_LENGTH: usize = 512;
const MAX_TOTAL_STRING_BYTES: usize = 4_096;

#[derive(Debug, Default)]
pub struct DeterministicEncoder {
    data: Vec<u8>,
}

impl DeterministicEncoder {
    pub fn new() -> Self {
        Self { data: Vec::new() }
    }

    pub fn encode_u32(&mut self, value: u32) {
        self.data.extend_from_slice(&value.to_le_bytes());
    }

    pub fn encode_bool(&mut self, value: bool) {
        self.data.push(if value { 0x01 } else { 0x00 });
    }

    pub fn encode_bytes(&mut self, value: &[u8]) {
        self.encode_u32(value.len() as u32);
        self.data.extend_from_slice(value);
    }

    pub fn encode_string(&mut self, value: &str) {
        self.encode_bytes(value.as_bytes());
    }

    pub fn encode_string_array(&mut self, values: &[String]) {
        self.encode_u32(values.len() as u32);
        for value in values {
            self.encode_string(value);
        }
    }

    pub fn finalize(self) -> Vec<u8> {
        self.data
    }
}

#[derive(Debug)]
pub struct DeterministicDecoder<'a> {
    data: &'a [u8],
    offset: usize,
    decoded_string_bytes: usize,
}

impl<'a> DeterministicDecoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            offset: 0,
            decoded_string_bytes: 0,
        }
    }

    pub fn is_at_end(&self) -> bool {
        self.offset >= self.data.len()
    }

    pub fn decode_u8(&mut self) -> Option<u8> {
        if self.offset >= self.data.len() {
            return None;
        }
        let value = self.data[self.offset];
        self.offset += 1;
        Some(value)
    }

    pub fn decode_u32(&mut self) -> Option<u32> {
        if self.data.len().saturating_sub(self.offset) < 4 {
            return None;
        }
        let value = u32::from_le_bytes([
            self.data[self.offset],
            self.data[self.offset + 1],
            self.data[self.offset + 2],
            self.data[self.offset + 3],
        ]);
        self.offset += 4;
        Some(value)
    }

    pub fn decode_bool(&mut self) -> Option<bool> {
        match self.decode_u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub fn decode_bytes(&mut self) -> Option<Vec<u8>> {
        let len = self.decode_u32()? as usize;
        if len > self.data.len().saturating_sub(self.offset) {
            return None;
        }
        let end = self.offset + len;
        let bytes = self.data[self.offset..end].to_vec();
        self.offset = end;
        Some(bytes)
    }

    pub fn decode_string(&mut self) -> Option<String> {
        let prefix_end = self.offset.checked_add(4)?;
        if prefix_end > self.data.len() {
            return None;
        }
        let len = u32::from_le_bytes([
            self.data[self.offset],
            self.data[self.offset + 1],
            self.data[self.offset + 2],
            self.data[self.offset + 3],
        ]) as usize;
        let next_total = self.decoded_string_bytes.checked_add(len)?;
        if len > MAX_STRING_BYTE_LENGTH
            || next_total > MAX_TOTAL_STRING_BYTES
            || len > self.data.len().saturating_sub(prefix_end)
        {
            return None;
        }

        let value = String::from_utf8(self.decode_bytes()?).ok()?;
        self.decoded_string_bytes = next_total;
        Some(value)
    }

    pub fn decode_string_array(&mut self) -> Option<Vec<String>> {
        let count = self.decode_u32()? as usize;
        // Every encoded string consumes at least its four-byte length prefix.
        // Check that structural lower bound and the protocol count cap before
        // reserving any attacker-controlled capacity.
        let remaining = self.data.len().saturating_sub(self.offset);
        if count > MAX_STRING_ARRAY_COUNT || count > remaining / 4 {
            return None;
        }

        let mut values = Vec::new();
        values.try_reserve(count).ok()?;
        for _ in 0..count {
            values.push(self.decode_string()?);
        }
        Some(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoder_accepts_only_canonical_boolean_bytes() {
        for (wire, expected) in [(0_u8, false), (1_u8, true)] {
            let bytes = [wire];
            let mut decoder = DeterministicDecoder::new(&bytes);
            assert_eq!(decoder.decode_bool(), Some(expected));
            assert!(decoder.is_at_end());
        }

        for wire in [2_u8, u8::MAX] {
            let bytes = [wire];
            let mut decoder = DeterministicDecoder::new(&bytes);
            assert_eq!(decoder.decode_bool(), None);
        }
    }

    #[test]
    fn string_array_enforces_count_before_reserving() {
        let mut maximum = DeterministicEncoder::new();
        maximum.encode_string_array(&vec![String::new(); MAX_STRING_ARRAY_COUNT]);
        let maximum = maximum.finalize();
        assert_eq!(
            DeterministicDecoder::new(&maximum)
                .decode_string_array()
                .unwrap()
                .len(),
            MAX_STRING_ARRAY_COUNT
        );

        let mut too_many = DeterministicEncoder::new();
        too_many.encode_string_array(&vec![String::new(); MAX_STRING_ARRAY_COUNT + 1]);
        assert!(
            DeterministicDecoder::new(&too_many.finalize())
                .decode_string_array()
                .is_none()
        );

        let network_count = u32::MAX.to_le_bytes();
        let mut network_maximum = DeterministicDecoder::new(&network_count);
        assert!(network_maximum.decode_string_array().is_none());
    }

    #[test]
    fn string_array_enforces_per_item_byte_budget() {
        let mut maximum = DeterministicEncoder::new();
        maximum.encode_string_array(&["x".repeat(MAX_STRING_BYTE_LENGTH)]);
        assert!(
            DeterministicDecoder::new(&maximum.finalize())
                .decode_string_array()
                .is_some()
        );

        let mut too_large = DeterministicEncoder::new();
        too_large.encode_string_array(&["x".repeat(MAX_STRING_BYTE_LENGTH + 1)]);
        assert!(
            DeterministicDecoder::new(&too_large.finalize())
                .decode_string_array()
                .is_none()
        );
    }

    #[test]
    fn string_array_rejects_truncated_and_non_utf8_items() {
        let truncated = [1, 0, 0, 0, 2, 0, 0, 0, b'x'];
        assert!(
            DeterministicDecoder::new(&truncated)
                .decode_string_array()
                .is_none()
        );

        let non_utf8 = [1, 0, 0, 0, 1, 0, 0, 0, 0xFF];
        assert!(
            DeterministicDecoder::new(&non_utf8)
                .decode_string_array()
                .is_none()
        );
    }

    #[test]
    fn string_array_budget_is_aggregate_across_decoder() {
        let maximum_strings = vec![
            "x".repeat(MAX_STRING_BYTE_LENGTH);
            MAX_TOTAL_STRING_BYTES / MAX_STRING_BYTE_LENGTH
        ];
        let mut encoder = DeterministicEncoder::new();
        encoder.encode_string_array(&maximum_strings);
        encoder.encode_string_array(&["x".to_string()]);
        let bytes = encoder.finalize();

        let mut decoder = DeterministicDecoder::new(&bytes);
        assert_eq!(
            decoder.decode_string_array().unwrap().len(),
            maximum_strings.len()
        );
        assert!(decoder.decode_string_array().is_none());
    }
}
