//! Bytes captured with `USBPcap` from an Alcorlink reader (USB `058F:9540`) driven by the Windows CCID
//! driver, on 2026-12-27. They are not constructed. Each test names what the reader or driver did.
//!
//! The reader reports no serial number. Nothing that identifies the card holder or the card instance is
//! included: no certificate, container name, card identifier or signature.

use apdu_core::Atr;
use ccid_usb::proto::{Command, CommandBody, ErrorKind, Interrupt, Limits, Response};
use ccid_usb::{FiDiChoice, parameters_from_atr, select_protocol};
use usb_descriptors::{
    CcidContext, CcidViolation, Configuration, Descriptor, DeviceDescriptor, ExchangeLevel,
    classify,
};

fn h(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

/// The device descriptor.
const DEVICE: &str = "12 01 01 02 00 00 00 08 8f 05 40 95 20 01 01 02 00 01";

/// The configuration descriptor with its interface, class and endpoint descriptors.
const CONFIGURATION: &str = "09 02 5d 00 01 01 00 a0 19 09 04 00 00 03 0b 00 00 00 36 21 10 01 00 07 \
    03 00 00 00 74 0e 00 00 e0 2e 00 00 03 da 26 00 00 2c 80 0a 00 8a fe 00 00 00 07 00 00 00 00 00 \
    00 00 be 04 04 00 10 01 00 00 ff ff 00 00 00 01 07 05 81 03 04 00 01 07 05 02 02 10 00 00 07 05 \
    83 02 10 00 00";

/// The answer to power-on once the card was seated.
const DATA_BLOCK_ATR: &str = "80 16 00 00 00 00 59 00 00 00 3b fc 18 00 00 81 31 80 45 90 67 46 4a 00 \
    64 16 06 f2 72 7e 00 e0";

/// What the driver sent after that answer.
const SET_PARAMETERS: &str = "61 07 00 00 00 00 5a 01 00 00 18 10 00 45 00 80 00";

#[test]
fn the_descriptors_are_a_ccid_reader_at_apdu_level() {
    let device = h(DEVICE);
    assert!(DeviceDescriptor::from_bytes(&device).is_ok());

    let blob = h(CONFIGURATION);
    let configuration = Configuration::parse(&blob).unwrap();
    assert_eq!(configuration.trailing(), []);
    let class = configuration
        .descriptors()
        .find_map(|d| match d.unwrap() {
            Descriptor::SmartCard(class) => Some(class),
            _ => None,
        })
        .unwrap();
    assert_eq!(class.features().bits(), 0x0004_04BE);
    assert_eq!(
        class.features().exchange_level(),
        ExchangeLevel::ShortAndExtendedApdu
    );
    assert_eq!(class.slot_count(), 1);
    // The reader claims synchronous card protocols, which section 5.1 footnote 1 says is zero. It is
    // reported and does not stop the descriptor being used.
    assert_eq!(
        class.validate(&CcidContext::default()).collect::<Vec<_>>(),
        [CcidViolation::SynchProtocolsNonZero(7)]
    );
    let interface = configuration.interfaces().next().unwrap().unwrap();
    assert!(classify(&interface).is_some());
}

#[test]
fn the_slot_change_notifications_parse() {
    // Card pulled out, then put back.
    for bytes in [[0x50, 0x02], [0x50, 0x03]] {
        assert!(matches!(
            Interrupt::parse(&bytes),
            Ok(Interrupt::NotifySlotChange(_))
        ));
    }
}

#[test]
fn the_failed_power_ons_name_the_errors() {
    // The card was not seated: the reader first heard nothing, then a bad first byte.
    for (bytes, kind) in [
        ("80 00 00 00 00 00 17 41 fe 00", ErrorKind::IccMute),
        ("80 00 00 00 00 00 1b 41 f8 00", ErrorKind::BadAtrTs),
    ] {
        let message = h(bytes);
        let response = Response::parse(&message, &Limits::default()).unwrap();
        assert_eq!(response.error.kind(), kind);
    }
}

#[test]
fn the_derived_parameters_are_the_ones_the_driver_set() {
    let message = h(DATA_BLOCK_ATR);
    let atr = Atr::parse(&message[10..]).unwrap();
    let protocol = select_protocol(&atr).unwrap();
    assert_eq!(protocol, 1);
    let derived = parameters_from_atr(&atr, protocol, FiDiChoice::Indicated, false).unwrap();

    let message = h(SET_PARAMETERS);
    let command = Command::parse(&message, &Limits::default()).unwrap();
    assert!(
        matches!(command.body, CommandBody::SetParameters(sent) if sent == derived),
        "driver sent {:?}, derived {derived:?}",
        command.body
    );
}
