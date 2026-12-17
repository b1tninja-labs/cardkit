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

/// The speed an endpoint is used at. The descriptor bytes do not say, so the caller supplies it.
///
/// Source: USB 2.0 §9.6.6 Table 9-13 (`bInterval` depends on "the device operating speed").
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Speed {
    /// Low speed, 1.5 Mb/s.
    Low,
    /// Full speed, 12 Mb/s.
    Full,
    /// High speed, 480 Mb/s.
    High,
}

/// What `bInterval` means for one endpoint at one speed, after the range check.
///
/// Source: USB 2.0 §9.6.6 Table 9-13 (`bInterval`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum IntervalRule {
    /// A polling period of this many 1 ms frames.
    Frames(u16),
    /// A polling period of this many 125 µs microframes.
    Microframes(u32),
    /// A high-speed bulk or control OUT endpoint: at most one NAK per this many microframes, `0` meaning the
    /// endpoint never NAKs. The field is "only used for compliance purposes" (USB 2.0 §9.6.6).
    MaxNakRate(u8),
}

impl IntervalRule {
    /// The polling period in microseconds, or `None` for [`IntervalRule::MaxNakRate`], which is not a period.
    #[must_use]
    pub fn period_micros(self) -> Option<u32> {
        match self {
            Self::Frames(n) => Some(u32::from(n) * 1000),
            Self::Microframes(n) => Some(n * 125),
            Self::MaxNakRate(_) => None,
        }
    }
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

    /// What `bInterval` means at `speed`, or `None` when the field is out of the range USB 2.0 §9.6.6 gives for
    /// this transfer type and speed, or the combination has no meaning there (low-speed isochronous or bulk,
    /// full-speed bulk or control, a high-speed bulk IN endpoint).
    ///
    /// * full- and high-speed isochronous: 1 to 16, period `2^(bInterval-1)` frames (full) or microframes (high);
    /// * full- and low-speed interrupt: 1 to 255 frames;
    /// * high-speed interrupt: 1 to 16, period `2^(bInterval-1)` microframes;
    /// * high-speed bulk OUT and control: 0 to 255, [`IntervalRule::MaxNakRate`]. A control endpoint ignores
    ///   the direction bit, so a control endpoint of either direction is accepted.
    ///
    /// The raw byte stays available as [`interval`](Self::interval); this is a different name from the design's
    /// `interval(speed)` because that one is taken.
    ///
    /// Source: USB 2.0 §9.6.6 Table 9-13.
    #[must_use]
    pub fn interval_rule(&self, speed: Speed) -> Option<IntervalRule> {
        let b = self.interval();
        let exponent = |b: u8| (1..=16).contains(&b).then(|| 1u32 << (b - 1));
        match (self.transfer_type(), speed) {
            (TransferType::Isochronous, Speed::Full) => exponent(b)
                .and_then(|n| u16::try_from(n).ok())
                .map(IntervalRule::Frames),
            (TransferType::Isochronous | TransferType::Interrupt, Speed::High) => {
                exponent(b).map(IntervalRule::Microframes)
            }
            (TransferType::Interrupt, Speed::Full | Speed::Low) => {
                (b >= 1).then_some(IntervalRule::Frames(u16::from(b)))
            }
            (TransferType::Bulk, Speed::High) if self.direction() == Direction::Out => {
                Some(IntervalRule::MaxNakRate(b))
            }
            (TransferType::Control, Speed::High) => Some(IntervalRule::MaxNakRate(b)),
            _ => None,
        }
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

    fn ep_with_interval(addr: u8, attrs: u8, interval: u8) -> [u8; 7] {
        [7, 5, addr, attrs, 8, 0, interval]
    }

    #[test]
    fn isochronous_interval_is_a_power_of_two_from_one_to_sixteen() {
        // constructed: the standard's example is bInterval 4 -> period 8
        let b = ep_with_interval(0x81, 1, 4);
        let e = EndpointDescriptor::from_bytes(&b).unwrap();
        assert_eq!(e.interval_rule(Speed::Full), Some(IntervalRule::Frames(8)));
        assert_eq!(
            e.interval_rule(Speed::High),
            Some(IntervalRule::Microframes(8))
        );
        assert_eq!(
            e.interval_rule(Speed::High).unwrap().period_micros(),
            Some(1000)
        );
        for (bad, speed) in [
            (0, Speed::Full),
            (17, Speed::Full),
            (0, Speed::High),
            (17, Speed::High),
        ] {
            let b = ep_with_interval(0x81, 1, bad);
            let e = EndpointDescriptor::from_bytes(&b).unwrap();
            assert_eq!(e.interval_rule(speed), None, "{bad} at {speed:?}");
        }
        let b = ep_with_interval(0x81, 1, 16);
        let e = EndpointDescriptor::from_bytes(&b).unwrap();
        assert_eq!(
            e.interval_rule(Speed::Full),
            Some(IntervalRule::Frames(32768))
        );
        assert_eq!(
            e.interval_rule(Speed::Low),
            None,
            "no low-speed isochronous"
        );
    }

    #[test]
    fn interrupt_interval_is_linear_below_high_speed_and_exponential_at_it() {
        let b = ep_with_interval(0x81, 3, 255);
        let e = EndpointDescriptor::from_bytes(&b).unwrap();
        assert_eq!(
            e.interval_rule(Speed::Full),
            Some(IntervalRule::Frames(255))
        );
        assert_eq!(e.interval_rule(Speed::Low), Some(IntervalRule::Frames(255)));
        assert_eq!(
            e.interval_rule(Speed::High),
            None,
            "255 is above 16 at high speed"
        );
        let b = ep_with_interval(0x81, 3, 4);
        let e = EndpointDescriptor::from_bytes(&b).unwrap();
        assert_eq!(e.interval_rule(Speed::Full), Some(IntervalRule::Frames(4)));
        assert_eq!(
            e.interval_rule(Speed::High),
            Some(IntervalRule::Microframes(8))
        );
        let b = ep_with_interval(0x81, 3, 0);
        let e = EndpointDescriptor::from_bytes(&b).unwrap();
        assert_eq!(e.interval_rule(Speed::Full), None);
    }

    #[test]
    fn high_speed_bulk_out_and_control_carry_a_nak_rate_and_nothing_else_does() {
        let b = ep_with_interval(0x02, 2, 0);
        let e = EndpointDescriptor::from_bytes(&b).unwrap();
        assert_eq!(
            e.interval_rule(Speed::High),
            Some(IntervalRule::MaxNakRate(0))
        );
        assert_eq!(e.interval_rule(Speed::High).unwrap().period_micros(), None);
        assert_eq!(
            e.interval_rule(Speed::Full),
            None,
            "full-speed bulk ignores it"
        );
        let b = ep_with_interval(0x82, 2, 4);
        let e = EndpointDescriptor::from_bytes(&b).unwrap();
        assert_eq!(
            e.interval_rule(Speed::High),
            None,
            "the table names bulk OUT only"
        );
        let b = ep_with_interval(0x81, 0, 255);
        let e = EndpointDescriptor::from_bytes(&b).unwrap();
        assert_eq!(
            e.interval_rule(Speed::High),
            Some(IntervalRule::MaxNakRate(255))
        );
    }
}
