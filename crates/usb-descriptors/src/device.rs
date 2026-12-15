//! Device and `Device_Qualifier` descriptors.

use crate::{DescriptorType, Issue, Kind};

/// True when every nibble of `bcd` is a decimal digit. USB 2.0 §9.6.1 gives `bcdUSB` as
/// "0xJJMN", a binary-coded decimal number.
fn is_bcd(bcd: u16) -> bool {
    (0..4).all(|i| (bcd >> (4 * i)) & 0xF <= 9)
}

view! {
    /// Standard device descriptor, 18 bytes. USB 2.0 §9.6.1 Table 9-8.
    ///
    /// A smart card reader is recognised from its interface, never from this descriptor
    /// (CCID 1.1 §4.1, ICCD 1.0 §4.1).
    DeviceDescriptor, kind: Kind::Device, ty: DescriptorType::DEVICE, min: 18
}

impl DeviceDescriptor<'_> {
    accessors! {
        /// `bcdUSB`, offset 2: USB specification release in BCD (0x0200 is 2.0). USB 2.0 §9.6.1.
        bcd_usb: u16 = u16_at @ 2;
        /// `bDeviceClass`, offset 4. USB 2.0 §9.6.1.
        device_class: u8 = u8_at @ 4;
        /// `bDeviceSubClass`, offset 5. USB 2.0 §9.6.1.
        device_sub_class: u8 = u8_at @ 5;
        /// `bDeviceProtocol`, offset 6. USB 2.0 §9.6.1.
        device_protocol: u8 = u8_at @ 6;
        /// `bMaxPacketSize0`, offset 7: maximum packet size for endpoint zero. USB 2.0 §9.6.1.
        max_packet_size0: u8 = u8_at @ 7;
        /// `idVendor`, offset 8. USB 2.0 §9.6.1.
        vendor_id: u16 = u16_at @ 8;
        /// `idProduct`, offset 10. USB 2.0 §9.6.1.
        product_id: u16 = u16_at @ 10;
        /// `bcdDevice`, offset 12: device release number in BCD. USB 2.0 §9.6.1.
        bcd_device: u16 = u16_at @ 12;
        /// `iManufacturer`, offset 14: string index, 0 for none. USB 2.0 §9.6.1.
        manufacturer_index: u8 = u8_at @ 14;
        /// `iProduct`, offset 15: string index, 0 for none. USB 2.0 §9.6.1.
        product_index: u8 = u8_at @ 15;
        /// `iSerialNumber`, offset 16: string index, 0 for none. USB 2.0 §9.6.1.
        serial_index: u8 = u8_at @ 16;
        /// `bNumConfigurations`, offset 17. USB 2.0 §9.6.1.
        num_configurations: u8 = u8_at @ 17;
    }

    /// Soft checks from USB 2.0 §9.6.1: `bMaxPacketSize0` in {8, 16, 32, 64}, a zero
    /// sub-class when the class is zero, and `bcdUSB` made of decimal digits.
    ///
    /// No lower bound is put on `bcdUSB`: a full-speed device may legitimately report 1.1.
    pub fn issues(&self) -> impl Iterator<Item = Issue> + use<> {
        let mps = self.max_packet_size0();
        let sub = self.device_sub_class();
        let bcd = self.bcd_usb();
        [
            (!is_bcd(bcd)).then_some(Issue::BcdUsbNotBcd { value: bcd }),
            (!matches!(mps, 8 | 16 | 32 | 64)).then_some(Issue::MaxPacketSize0 { value: mps }),
            (self.device_class() == 0 && sub != 0)
                .then_some(Issue::SubClassWithoutClass { sub_class: sub }),
        ]
        .into_iter()
        .flatten()
    }
}

view! {
    /// `Device_Qualifier` descriptor, 10 bytes. USB 2.0 §9.6.2 Table 9-9.
    DeviceQualifier, kind: Kind::DeviceQualifier, ty: DescriptorType::DEVICE_QUALIFIER, min: 10
}

impl DeviceQualifier<'_> {
    accessors! {
        /// `bcdUSB`, offset 2; "must be at least 2.0 (0200H)". USB 2.0 §9.6.2.
        bcd_usb: u16 = u16_at @ 2;
        /// `bDeviceClass`, offset 4. USB 2.0 §9.6.2.
        device_class: u8 = u8_at @ 4;
        /// `bDeviceSubClass`, offset 5. USB 2.0 §9.6.2.
        device_sub_class: u8 = u8_at @ 5;
        /// `bDeviceProtocol`, offset 6. USB 2.0 §9.6.2.
        device_protocol: u8 = u8_at @ 6;
        /// `bMaxPacketSize0` for the other speed, offset 7. USB 2.0 §9.6.2.
        max_packet_size0: u8 = u8_at @ 7;
        /// `bNumConfigurations` for the other speed, offset 8. USB 2.0 §9.6.2.
        num_configurations: u8 = u8_at @ 8;
        /// `bReserved`, offset 9; "must be zero". USB 2.0 §9.6.2.
        reserved: u8 = u8_at @ 9;
    }

    /// Soft checks: `bcdUSB` at least 0200h and made of decimal digits, and `bReserved` zero.
    /// USB 2.0 §9.6.2.
    pub fn issues(&self) -> impl Iterator<Item = Issue> + use<> {
        let r = self.reserved();
        let bcd = self.bcd_usb();
        [
            (bcd < 0x0200).then_some(Issue::QualifierBcdUsbBelow2_0 { value: bcd }),
            (!is_bcd(bcd)).then_some(Issue::BcdUsbNotBcd { value: bcd }),
            (r != 0).then_some(Issue::QualifierReservedNonZero { value: r }),
        ]
        .into_iter()
        .flatten()
    }
}
