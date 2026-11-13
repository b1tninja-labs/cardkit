//! Endpoint descriptor.

use crate::{DescriptorType, Kind};

/// Transfer direction, bit 7 of `bEndpointAddress`. USB 2.0 §9.6.6 Table 9-13.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Host to device (bit 7 clear).
    Out,
    /// Device to host (bit 7 set).
    In,
}

/// Transfer type, bits 1..0 of `bmAttributes`. USB 2.0 §9.6.6 Table 9-13.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum TransferType {
    /// `00`.
    Control,
    /// `01`.
    Isochronous,
    /// `10`.
    Bulk,
    /// `11`.
    Interrupt,
}

view! {
    /// Endpoint descriptor, 7 bytes. USB 2.0 §9.6.6 Table 9-13.
    ///
    /// There is never an endpoint descriptor for endpoint zero (USB 2.0 §9.6.6).
    EndpointDescriptor, kind: Kind::Endpoint, ty: DescriptorType::ENDPOINT, min: 7
}

impl EndpointDescriptor<'_> {
    accessors! {
        /// `bEndpointAddress`, offset 2, including the direction bit. USB 2.0 §9.6.6.
        address: u8 = u8_at @ 2;
        /// `bmAttributes`, offset 3. USB 2.0 §9.6.6.
        attributes: u8 = u8_at @ 3;
        /// `wMaxPacketSize`, offset 4, raw (all 16 bits). USB 2.0 §9.6.6.
        raw_max_packet_size: u16 = u16_at @ 4;
        /// `bInterval`, offset 6, raw; its meaning depends on transfer type and speed.
        /// USB 2.0 §9.6.6.
        interval: u8 = u8_at @ 6;
    }

    /// Endpoint number, bits 3..0 of `bEndpointAddress`. USB 2.0 §9.6.6.
    #[must_use]
    pub fn number(&self) -> u8 {
        self.address() & 0x0F
    }

    /// Direction, bit 7 of `bEndpointAddress`. USB 2.0 §9.6.6.
    #[must_use]
    pub fn direction(&self) -> Direction {
        if self.address() & 0x80 == 0 {
            Direction::Out
        } else {
            Direction::In
        }
    }

    /// Transfer type, bits 1..0 of `bmAttributes`. USB 2.0 §9.6.6.
    #[must_use]
    pub fn transfer_type(&self) -> TransferType {
        match self.attributes() & 0b11 {
            0 => TransferType::Control,
            1 => TransferType::Isochronous,
            2 => TransferType::Bulk,
            _ => TransferType::Interrupt,
        }
    }

    /// Maximum packet size in bytes, bits 10..0 of `wMaxPacketSize`. USB 2.0 §9.6.6.
    #[must_use]
    pub fn max_packet_size(&self) -> u16 {
        self.raw_max_packet_size() & 0x07FF
    }

    /// Additional transaction opportunities per microframe, bits 12..11 of `wMaxPacketSize`;
    /// the value 3 is reserved. USB 2.0 §9.6.6.
    #[must_use]
    pub fn additional_transactions(&self) -> u8 {
        // Masked to two bits, so the narrowing cannot lose information.
        u8::try_from((self.raw_max_packet_size() >> 11) & 0b11).unwrap_or(3)
    }

    /// True when every reserved bit is zero: address bits 6..4, `wMaxPacketSize` bits 15..13,
    /// `bmAttributes` bits 7..6, and (unless isochronous) `bmAttributes` bits 5..2.
    /// USB 2.0 §9.6.6.
    #[must_use]
    pub fn reserved_bits_clean(&self) -> bool {
        let attrs = self.attributes();
        let iso = self.transfer_type() == TransferType::Isochronous;
        let attr_mask: u8 = if iso { 0xC0 } else { 0xFC };
        self.address() & 0x70 == 0
            && self.raw_max_packet_size() & 0xE000 == 0
            && attrs & attr_mask == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(addr: u8, attrs: u8, mps: u16) -> [u8; 7] {
        let [lo, hi] = mps.to_le_bytes();
        [7, 5, addr, attrs, lo, hi, 0]
    }

    #[test]
    fn direction_is_bit_7_and_number_is_the_low_nibble() {
        let b = ep(0x8F, 2, 64);
        let e = EndpointDescriptor::from_bytes(&b).unwrap();
        assert_eq!((e.direction(), e.number()), (Direction::In, 15));
        let b = ep(0x0F, 2, 64);
        let e = EndpointDescriptor::from_bytes(&b).unwrap();
        assert_eq!(e.direction(), Direction::Out);
    }

    #[test]
    fn reserved_address_bits_neither_count_as_number_nor_pass_the_clean_check() {
        for addr in [0x91_u8, 0xA1, 0xC1] {
            let b = ep(addr, 2, 64);
            let e = EndpointDescriptor::from_bytes(&b).unwrap();
            assert_eq!(e.number(), 1, "address {addr:#04x}");
            assert!(!e.reserved_bits_clean(), "address {addr:#04x}");
        }
    }

    #[test]
    fn transfer_type_uses_the_two_low_attribute_bits_only() {
        for (attrs, want) in [
            (0b00, TransferType::Control),
            (0b01, TransferType::Isochronous),
            (0b10, TransferType::Bulk),
            (0b11, TransferType::Interrupt),
            (0b0000_1110, TransferType::Bulk), // sync/usage bits do not leak in
        ] {
            let b = ep(0x81, attrs, 8);
            assert_eq!(
                EndpointDescriptor::from_bytes(&b).unwrap().transfer_type(),
                want
            );
        }
    }

    #[test]
    fn max_packet_size_and_additional_transactions_split_the_word() {
        let b = ep(0x81, 3, 0b1110_1000_0000_0001); // bits 15..13, 12..11, 10..0
        let e = EndpointDescriptor::from_bytes(&b).unwrap();
        assert_eq!(e.max_packet_size(), 0x0001);
        assert_eq!(e.additional_transactions(), 1);
        assert!(!e.reserved_bits_clean());
    }

    #[test]
    fn isochronous_may_use_the_sync_and_usage_bits() {
        let b = ep(0x81, 0b0010_1001, 8);
        assert!(
            EndpointDescriptor::from_bytes(&b)
                .unwrap()
                .reserved_bits_clean()
        );
        let b = ep(0x81, 0b0010_1011, 8); // same bits on an interrupt endpoint: reserved
        assert!(
            !EndpointDescriptor::from_bytes(&b)
                .unwrap()
                .reserved_bits_clean()
        );
    }
}
