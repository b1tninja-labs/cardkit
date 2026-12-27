//! Checks for an interface that is meant to be an ICCD (USB-ICC) one: the values ICCD 1.0 fixes
//! where CCID 1.1 leaves them free.
//!
//! These do not decide whether an interface is ICCD; [`classify`](crate::classify) does that.
//! Call them on what it says is ICCD. Every finding is soft: the descriptor parsed.

use crate::util::{u16_at, u32_at};
use crate::{CcidDescriptor, DeviceDescriptor, Direction, InterfaceView, TransferType, class};

/// A value ICCD 1.0 fixes that a descriptor does not carry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IccdViolation {
    /// `bDeviceClass`, `bDeviceSubClass` or `bDeviceProtocol` is not zero. ICCD 1.0 §4.1
    /// Table 4.1-1.
    DeviceNotClassZero {
        /// `bDeviceClass`.
        class: u8,
        /// `bDeviceSubClass`.
        sub_class: u8,
        /// `bDeviceProtocol`.
        protocol: u8,
    },
    /// `bAlternateSetting` is not zero; "alternate settings are not supported". ICCD 1.0
    /// §4.3 Table 4.3-1.
    AlternateSettingNonZero(u8),
    /// A bulk endpoint's `wMaxPacketSize` is not 8, 16, 32 or 64. ICCD 1.0 §5.2.1, §5.2.2.
    BulkMaxPacketSize(u16),
    /// A bulk endpoint's `bInterval` is not zero ("does not apply to Bulk endpoints"). ICCD 1.0
    /// §5.2.1, §5.2.2.
    BulkIntervalNonZero(u8),
    /// `bNumEndpoints` is not one of the counts the interface's `bInterfaceProtocol` allows:
    /// protocol 00h (bulk, optional interrupt-IN) takes 2 or 3, 01h (version A, no interrupt-IN)
    /// takes 0, 02h (version B, optional interrupt-IN) takes 0 or 1. ICCD 1.0 §4.3
    /// Table 4.3-1.
    EndpointCount {
        /// `bInterfaceProtocol`.
        protocol: u8,
        /// `bNumEndpoints`.
        found: u8,
    },
    /// An Interrupt-IN endpoint's `bInterval` is zero; ICCD 1.0 §5.2.3 Table 5.2-4 requires 1
    /// to 255 milliseconds. (Any other value of the byte is in range.)
    InterruptIntervalZero,
    /// A class descriptor field that ICCD 1.0 fixes holds another value. ICCD 1.0 §5.1
    /// Table 5.1-1.
    FixedValue {
        /// The field, as the table names it.
        field: &'static str,
        /// The value found.
        found: u32,
    },
    /// `dwProtocols` and the exchange level of `dwFeatures` are not one of the pairs the table
    /// supports: T=0 with character level, T=1 with a short or extended APDU level. ICCD 1.0
    /// §5.1 Table 5.1-1 note.
    ProtocolLevelPair {
        /// `dwProtocols`.
        protocols: u32,
        /// The upper word of `dwFeatures`.
        level: u16,
    },
    /// `dwMaxCCIDMessageLength` is outside the range for the transfer mode. ICCD 1.0 §5.1
    /// Table 5.1-1.
    MessageLengthOutOfRange {
        /// The value found.
        value: u32,
        /// True for bulk transfers (261 + 10 to 65544 + 10), false for control transfers
        /// (261 to 65544).
        bulk: bool,
    },
}

/// Header size added to the message limits for bulk transfers. ICCD 1.0 §5.1.
const BULK_HEADER: u32 = 10;
/// Smallest `dwMaxCCIDMessageLength` before the bulk header. ICCD 1.0 §5.1.
const MESSAGE_MIN: u32 = 261;
/// Largest `dwMaxCCIDMessageLength` before the bulk header. ICCD 1.0 §5.1.
const MESSAGE_MAX: u32 = 65544;

/// Upper bound on the findings one class descriptor yields.
const MAX_FINDINGS: usize = 24;

impl DeviceDescriptor<'_> {
    /// The ICCD rule for the device descriptor: class, sub-class and protocol all zero.
    /// ICCD 1.0 §4.1.
    pub fn iccd_violations(&self) -> impl Iterator<Item = IccdViolation> + use<> {
        let (class, sub_class, protocol) = (
            self.device_class(),
            self.device_sub_class(),
            self.device_protocol(),
        );
        (class | sub_class | protocol != 0)
            .then_some(IccdViolation::DeviceNotClassZero {
                class,
                sub_class,
                protocol,
            })
            .into_iter()
    }
}

impl<'a> InterfaceView<'a> {
    /// The ICCD rules for this interface: alternate setting zero, bulk endpoints with a legal
    /// `wMaxPacketSize` and a zero `bInterval`, `bNumEndpoints` by protocol, a non-zero
    /// Interrupt-IN `bInterval`, and the class descriptor's fixed values (see
    /// [`CcidDescriptor::iccd_violations`]). ICCD 1.0 §4.3, §5.1, §5.2.
    ///
    /// Nothing is reported for an interface that is not class 0Bh.
    pub fn iccd_violations(&self) -> impl Iterator<Item = IccdViolation> + use<'a> {
        let smart_card = self.interface.class() == class::SMART_CARD;
        let alt = self.interface.alternate_setting();
        let protocol = self.interface.protocol();
        let declared = self.interface.num_endpoints();
        let count_ok = match protocol {
            0 => matches!(declared, 2 | 3),
            1 => declared == 0,
            2 => declared <= 1,
            _ => true,
        };
        let count = (smart_card && !count_ok).then_some(IccdViolation::EndpointCount {
            protocol,
            found: declared,
        });
        let interrupt = self
            .endpoints()
            .filter_map(Result::ok)
            .filter(move |e| {
                smart_card
                    && e.transfer_type() == TransferType::Interrupt
                    && e.direction() == Direction::In
                    && e.interval() == 0
            })
            .map(|_| IccdViolation::InterruptIntervalZero);
        let alternate =
            (smart_card && alt != 0).then_some(IccdViolation::AlternateSettingNonZero(alt));
        let endpoints = self
            .endpoints()
            .filter_map(Result::ok)
            .filter(move |e| smart_card && e.transfer_type() == TransferType::Bulk)
            .flat_map(|e| {
                let size = e.max_packet_size();
                let interval = e.interval();
                [
                    (!matches!(size, 8 | 16 | 32 | 64))
                        .then_some(IccdViolation::BulkMaxPacketSize(size)),
                    (interval != 0).then_some(IccdViolation::BulkIntervalNonZero(interval)),
                ]
                .into_iter()
                .flatten()
            });
        let descriptor = self
            .smart_card()
            .and_then(Result::ok)
            .map(|d| d.iccd_violations(protocol))
            .into_iter()
            .flatten();
        alternate
            .into_iter()
            .chain(count)
            .chain(endpoints)
            .chain(interrupt)
            .chain(descriptor)
    }
}

impl CcidDescriptor<'_> {
    /// Compares the descriptor with the values ICCD 1.0 §5.1 Table 5.1-1 fixes, `bLength`
    /// included (the typed view tolerates a longer descriptor, the table does not). `protocol` is
    /// the interface's `bInterfaceProtocol`: 00h is bulk transfers, 01h and 02h control
    /// transfers, which only moves the `dwMaxCCIDMessageLength` range; for another value that
    /// range is not checked.
    ///
    /// `dwMaxIFSD` is fixed at `FEh` only when `dwProtocols` says T=1; for T=0 "any value" is
    /// allowed.
    pub fn iccd_violations(&self, protocol: u8) -> impl Iterator<Item = IccdViolation> + use<> {
        let b = self.as_bytes();
        let mut out = [None; MAX_FINDINGS];
        let mut n = 0;
        let mut push = |v: IccdViolation| {
            if let Some(slot) = out.get_mut(n) {
                *slot = Some(v);
                n += 1;
            }
        };

        let protocols = u32_at(b, 6);
        let features = u32_at(b, 40);
        let (low, level) = ((features & 0xFFFF) as u16, (features >> 16) as u16);
        let fixed: [(&'static str, u32, u32); 15] = [
            ("bLength", u32::from(b[0]), 0x36),
            ("bcdCCID", u32::from(u16_at(b, 2)), 0x0110),
            ("bMaxSlotIndex", u32::from(b[4]), 0),
            ("bVoltageSupport", u32::from(b[5]), 1),
            ("dwDefaultClock", u32_at(b, 10), 0x0DFC),
            ("dwMaximumClock", u32_at(b, 14), 0x0DFC),
            ("bNumClockSupported", u32::from(b[18]), 0),
            ("dwDataRate", u32_at(b, 19), 0x2580),
            ("dwMaxDataRate", u32_at(b, 23), 0x2580),
            ("bNumDataRatesSupported", u32::from(b[27]), 0),
            ("dwSynchProtocols", u32_at(b, 32), 0),
            ("dwMechanical", u32_at(b, 36), 0),
            ("dwFeatures low word", u32::from(low), 0x0840),
            ("bClassGetResponse", u32::from(b[48]), 0xFF),
            ("bClassEnveloppe", u32::from(b[49]), 0xFF),
        ];
        for (field, found, want) in fixed {
            if found != want {
                push(IccdViolation::FixedValue { field, found });
            }
        }
        for (field, found, want) in [
            ("wLcdLayout", u32::from(u16_at(b, 50)), 0),
            ("bPINSupport", u32::from(b[52]), 0),
            ("bMaxCCIDBusySlots", u32::from(b[53]), 1),
        ] {
            if found != want {
                push(IccdViolation::FixedValue { field, found });
            }
        }

        // T=0 is character level, T=1 an APDU level; nothing else is supported.
        let pair_ok = match protocols {
            1 => level == 0,
            2 => matches!(level, 2 | 4),
            _ => false,
        };
        if !pair_ok {
            push(IccdViolation::ProtocolLevelPair { protocols, level });
        }
        let ifsd = u32_at(b, 28);
        if protocols == 2 && ifsd != 0xFE {
            push(IccdViolation::FixedValue {
                field: "dwMaxIFSD",
                found: ifsd,
            });
        }

        let message = u32_at(b, 44);
        let bulk = protocol == 0;
        if protocol <= 2 {
            let extra = if bulk { BULK_HEADER } else { 0 };
            if !(MESSAGE_MIN + extra..=MESSAGE_MAX + extra).contains(&message) {
                push(IccdViolation::MessageLengthOutOfRange {
                    value: message,
                    bulk,
                });
            }
        }
        out.into_iter().flatten()
    }
}
