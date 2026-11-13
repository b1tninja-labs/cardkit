//! Reading the configuration descriptor: which readers are accepted and which refused, and why.
//! All descriptor bytes are `constructed` (see `common`).

mod common;

use apdu_exchange::Capabilities;
use ccid_usb::{ApduLevel, ReaderInfo, SetupError};
use common::{
    OFF_MAX_SLOT_INDEX, OFF_SYNCH_PROTOCOLS, assemble, blob, blob_features_max, blob_with_class,
    ccid_iccd_bulk, ccid_short_apdu, class_with, ep_bulk_in, ep_bulk_out, ep_int, h, if_ccid,
};
use usb_descriptors::{CcidViolation, ExchangeLevel, SmartCardKind};

#[test]
fn the_shared_blob_is_read_field_by_field() {
    // constructed: the 93 byte blob of usb-descriptors design 6.3
    let b = blob();
    assert_eq!(b.len(), 93);
    let info = ReaderInfo::from_configuration(&b).unwrap();
    assert_eq!(info.interface_number, 0);
    assert_eq!(info.alternate_setting, 0);
    assert_eq!(info.bulk_out.address, 0x01);
    assert_eq!(info.bulk_out.max_packet_size, 64);
    assert_eq!(info.bulk_in.address, 0x82);
    assert_eq!(info.bulk_in.max_packet_size, 64);
    let int = info.interrupt_in.unwrap();
    assert_eq!((int.address, int.max_packet_size), (0x83, 8));
    assert_eq!(info.max_slot_index, 0);
    assert_eq!(info.features.bits(), 0x0012_00BE);
    assert_eq!(info.level, ApduLevel::Short);
    assert_eq!(info.max_message_length, 271);
    assert_eq!(info.max_data_per_message(), 261);
    assert!(info.protocols.t0() && info.protocols.t1());
    assert_eq!(info.max_busy_slots, 1);
}

#[test]
fn short_level_capabilities_follow_the_message_length() {
    // constructed: dwMaxCCIDMessageLength 271 gives the full short APDU, 64 gives 54
    let info = ReaderInfo::from_configuration(&blob()).unwrap();
    assert_eq!(
        info.capabilities(),
        Capabilities::SHORT_APDU
            .with_max_command(261)
            .with_max_response(258)
            .with_reader_resolves(true)
    );
    let small = ReaderInfo::from_configuration(&blob_features_max(0x0002_00BE, 64)).unwrap();
    let caps = small.capabilities();
    assert_eq!((caps.max_command, caps.max_response), (54, 54));
    assert!(caps.reader_resolves && !caps.extended);
}

#[test]
fn extended_level_capabilities_allow_chaining() {
    // constructed: dwFeatures 000400BEh, extended APDU level
    let info = ReaderInfo::from_configuration(&blob_features_max(0x0004_00BE, 271)).unwrap();
    assert_eq!(info.level, ApduLevel::Extended);
    let caps = info.capabilities();
    assert!(caps.extended && caps.reader_resolves);
    assert_eq!((caps.max_command, caps.max_response), (65_544, 65_538));
}

#[test]
fn a_configuration_without_a_ccid_interface_is_refused() {
    // constructed: a HID interface (class 03h) with one interrupt endpoint
    let hid = h("09 04 00 00 01 03 00 00 00");
    let b = assemble(&[&hid, &ep_int()]);
    assert_eq!(
        ReaderInfo::from_configuration(&b),
        Err(SetupError::NoCcidInterface)
    );
}

#[test]
fn an_iccd_bulk_descriptor_is_refused_as_iccd() {
    // constructed: the ICCD fingerprint of ICCD 1.0 Table 5.1-1 in a protocol 00h interface
    let b = blob_with_class(&ccid_iccd_bulk());
    assert_eq!(
        ReaderInfo::from_configuration(&b),
        Err(SetupError::IccdInterface(SmartCardKind::IccdBulk))
    );
}

#[test]
fn an_iccd_control_interface_is_refused_as_iccd() {
    // constructed: interface protocol 01h with no endpoints
    let iccd_a = h("09 04 00 00 00 0B 00 01 00");
    let b = assemble(&[&iccd_a, &ccid_short_apdu()]);
    assert_eq!(
        ReaderInfo::from_configuration(&b),
        Err(SetupError::IccdInterface(SmartCardKind::IccdControlA))
    );
}

#[test]
fn a_tpdu_level_reader_is_unsupported() {
    // constructed: dwFeatures 000100BEh
    let b = blob_features_max(0x0001_00BE, 271);
    assert_eq!(
        ReaderInfo::from_configuration(&b),
        Err(SetupError::UnsupportedExchangeLevel(ExchangeLevel::Tpdu))
    );
}

#[test]
fn a_character_level_reader_is_unsupported() {
    // constructed: no level bit set
    let b = blob_features_max(0x0000_00BE, 271);
    assert_eq!(
        ReaderInfo::from_configuration(&b),
        Err(SetupError::UnsupportedExchangeLevel(
            ExchangeLevel::Character
        ))
    );
}

#[test]
fn a_descriptor_that_fails_validate_is_refused_unless_lenient() {
    // constructed: dwSynchProtocols 00000001h, which CCID 1.1 §5.1 footnote 1 forbids
    let b = blob_with_class(&class_with(OFF_SYNCH_PROTOCOLS, &[1, 0, 0, 0]));
    assert_eq!(
        ReaderInfo::from_configuration(&b),
        Err(SetupError::InvalidDescriptor(
            CcidViolation::SynchProtocolsNonZero(1)
        ))
    );
    assert!(ReaderInfo::from_configuration_lenient(&b).is_ok());
}

#[test]
fn an_endpoint_count_of_one_is_refused() {
    // constructed: bNumEndpoints 1 in the interface descriptor
    let one = h("09 04 00 00 01 0B 00 00 04");
    let b = assemble(&[&one, &ccid_short_apdu(), &ep_bulk_out()]);
    assert_eq!(
        ReaderInfo::from_configuration(&b),
        Err(SetupError::EndpointCount(1))
    );
}

#[test]
fn a_missing_bulk_in_endpoint_is_refused() {
    // constructed: bulk OUT and interrupt IN only, bNumEndpoints 2
    let two = h("09 04 00 00 02 0B 00 00 04");
    let b = assemble(&[&two, &ccid_short_apdu(), &ep_bulk_out(), &ep_int()]);
    assert_eq!(
        ReaderInfo::from_configuration(&b),
        Err(SetupError::MissingBulkIn)
    );
    let b = assemble(&[&two, &ccid_short_apdu(), &ep_bulk_in(), &ep_int()]);
    assert_eq!(
        ReaderInfo::from_configuration(&b),
        Err(SetupError::MissingBulkOut)
    );
}

#[test]
fn a_ccid_interface_without_a_class_descriptor_is_refused() {
    // constructed: the interface is followed by its endpoints only
    let b = assemble(&[&if_ccid(), &ep_bulk_out(), &ep_bulk_in(), &ep_int()]);
    assert_eq!(
        ReaderInfo::from_configuration(&b),
        Err(SetupError::NoClassDescriptor)
    );
}

#[test]
fn a_message_length_of_ten_leaves_no_room() {
    // constructed: dwMaxCCIDMessageLength 10, lenient so that validate does not speak first
    let b = blob_features_max(0x0002_00BE, 10);
    assert_eq!(
        ReaderInfo::from_configuration_lenient(&b),
        Err(SetupError::MaxMessageLengthTooSmall(10))
    );
}

#[test]
fn a_truncated_blob_is_a_framing_error() {
    // constructed: the blob cut inside the class descriptor
    let b = blob();
    assert!(matches!(
        ReaderInfo::from_configuration(&b[..40]),
        Err(SetupError::Descriptor(_))
    ));
}

#[test]
fn the_slot_must_not_exceed_the_highest_slot_index() {
    // constructed: bMaxSlotIndex 1 allows slots 0 and 1
    let b = blob_with_class(&class_with(OFF_MAX_SLOT_INDEX, &[1]));
    let info = ReaderInfo::from_configuration(&b).unwrap();
    assert_eq!(info.max_slot_index, 1);
    let mut scratch = [0u8; 300];
    let mut r = ccid_usb::Reader::new(common::Script::new(vec![]), info, &mut scratch);
    assert_eq!(r.set_slot(1), Ok(()));
    assert_eq!(
        r.set_slot(2),
        Err(SetupError::SlotOutOfRange {
            slot: 2,
            max_slot_index: 1
        })
    );
    assert_eq!(r.slot(), 1);
}
