//! `ConfigurationBuilder::build_vec`, only with the non-default `alloc` feature.
//! Run with `cargo test -p usb-descriptors --features alloc`.
#![cfg(feature = "alloc")]

use usb_descriptors::{
    BuildError, Configuration, ConfigurationBuilder, ConfigurationFields, EndpointFields, Error,
    InterfaceFields,
};

fn header() -> ConfigurationFields {
    ConfigurationFields {
        other_speed: false,
        total_length: 0,
        num_interfaces: 1,
        configuration_value: 1,
        configuration_index: 0,
        attributes: 0xA0,
        max_power: 0x32,
    }
}

#[test]
fn build_vec_returns_exactly_the_bytes_the_slice_builder_writes() {
    let interface = InterfaceFields {
        number: 0,
        alternate_setting: 0,
        num_endpoints: 1,
        class: 0x0B,
        sub_class: 0,
        protocol: 0,
        index: 0,
    };
    let endpoint = EndpointFields {
        address: 0x81,
        attributes: 2,
        max_packet_size: 64,
        interval: 0,
    };
    let built = ConfigurationBuilder::build_vec(&header(), |b| {
        b.push(&interface)?;
        b.push(&endpoint)?;
        Ok(())
    })
    .unwrap();
    // 9 + 9 + 7 bytes, and `wTotalLength` (offset 2) says so.
    assert_eq!(built.len(), 25);
    assert_eq!(built[2..4], [25, 0]);
    let mut slice = [0u8; 64];
    let mut b = ConfigurationBuilder::new(&mut slice, &header()).unwrap();
    b.push(&interface).unwrap().push(&endpoint).unwrap();
    assert_eq!(b.finish(), &built[..]);
    assert_eq!(Configuration::parse(&built).unwrap().as_bytes().len(), 25);
}

#[test]
fn build_vec_with_nothing_pushed_is_the_header() {
    let built = ConfigurationBuilder::build_vec(&header(), |_| Ok(())).unwrap();
    // constructed: the 9-byte header with wTotalLength 9.
    assert_eq!(built, [9, 2, 9, 0, 1, 1, 0, 0xA0, 0x32]);
}

#[test]
fn build_vec_passes_the_closures_error_through() {
    let e = ConfigurationBuilder::build_vec(&header(), |b| b.push_raw(&[5, 0x24]).map(|_| ()))
        .unwrap_err();
    assert_eq!(
        e,
        Error::Build(BuildError::RawNotFramed {
            b_length: 5,
            len: 2
        })
    );
}

#[test]
fn build_vec_refuses_a_total_over_u16_max() {
    let e = ConfigurationBuilder::build_vec(&header(), |b| {
        let chunk = [255u8; 255];
        let mut raw = chunk;
        raw[0] = 255;
        loop {
            b.push_raw(&raw)?;
        }
    })
    .unwrap_err();
    assert!(matches!(
        e,
        Error::Build(BuildError::TotalLengthOverflow { .. })
    ));
}
