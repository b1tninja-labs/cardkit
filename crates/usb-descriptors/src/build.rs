//! Encoders: write exactly the bytes a field table defines (design §4).
//!
//! Nothing here judges a value. A field struct holds what goes on the wire, `bLength` and
//! `bDescriptorType` are written by the encoder, and every multi-byte field is written
//! little-endian (USB 2.0 §8.1). The output goes into a caller-supplied slice, so the crate
//! still allocates nothing.

use crate::{CCID_DESCRIPTOR_LEN, DescriptorType, Error};

/// Why a descriptor could not be written.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    /// The output slice is shorter than the bytes to write.
    BufferTooSmall {
        /// Bytes the write needs, counted from the start of the slice.
        needed: usize,
        /// Bytes the slice has.
        available: usize,
    },
    /// The configuration's total, header included, does not fit the two-byte `wTotalLength`.
    /// USB 2.0 §9.6.3 Table 9-10.
    TotalLengthOverflow {
        /// The total that was reached.
        total: usize,
    },
    /// A raw descriptor handed to the builder is shorter than 2 bytes, longer than the 255 a
    /// one-byte `bLength` can state, or its first byte is not its own length. USB 2.0 §9.5.
    RawNotFramed {
        /// First byte of the raw descriptor, 0 when it is empty.
        b_length: u8,
        /// Number of bytes supplied.
        len: usize,
    },
    /// A string, or a list of LANGIDs, needs more 16-bit units than a one-byte `bLength` can
    /// state: `bLength` is at most 255, the two-byte header leaves 253, and a unit is two bytes,
    /// so at most [`MAX_STRING_UNITS`] (126) units, 254 bytes in all. USB 2.0 §9.6.7
    /// Tables 9-15 and 9-16 give `bLength` as one byte.
    StringTooLong {
        /// Number of 16-bit units the text or list needs.
        units: usize,
    },
}

/// The most 16-bit units a string descriptor can carry: `(255 - 2) / 2`, so 126 units and a
/// `bLength` of 254. USB 2.0 §9.6.7 (`bLength` is one byte; the payload is `bLength - 2`
/// bytes, two per unit).
pub const MAX_STRING_UNITS: usize = 126;

/// A descriptor that can write itself into a byte slice.
pub trait Encode {
    /// The number of bytes written, which is also the `bLength` written.
    const LEN: usize;

    /// Writes the descriptor at the start of `out` and returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// `Error::Build(BuildError::BufferTooSmall)` when `out` is shorter than [`Self::LEN`];
    /// nothing is written in that case.
    fn encode_into(&self, out: &mut [u8]) -> Result<usize, Error>;
}

/// Checks the room and hands back the first `LEN` bytes, zeroed.
fn room(out: &mut [u8], len: usize) -> Result<&mut [u8], Error> {
    let available = out.len();
    match out.get_mut(..len) {
        Some(dst) => {
            dst.fill(0);
            Ok(dst)
        }
        None => Err(Error::Build(BuildError::BufferTooSmall {
            needed: len,
            available,
        })),
    }
}

fn header(dst: &mut [u8], ty: DescriptorType) {
    // Every `LEN` below is at most 54, so the narrowing cannot lose bits.
    dst[0] = u8::try_from(dst.len()).unwrap_or(u8::MAX);
    dst[1] = ty.0;
}

fn put16(dst: &mut [u8], at: usize, v: u16) {
    dst[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(dst: &mut [u8], at: usize, v: u32) {
    dst[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Writes a UNICODE string descriptor for `text` at the start of `out` and returns the bytes
/// written: `bLength`, type 3, then the text as 16-bit little-endian units, with no
/// terminator. USB 2.0 §9.6.7 Table 9-16, §8.1 for the byte order.
///
/// The standard says "UNICODE" (The Unicode Standard 3.0) and does not name the encoding form;
/// this crate writes UTF-16 (a character outside the Basic Multilingual Plane becomes a
/// surrogate pair), which is what [`StringDescriptor::chars`] reads back. The text is not
/// judged: a NUL is written like any other character.
///
/// # Errors
///
/// `StringTooLong` when the text needs more than [`MAX_STRING_UNITS`] units, and
/// `BufferTooSmall` when `out` is shorter than the descriptor; nothing is written either way.
///
/// [`StringDescriptor::chars`]: crate::StringDescriptor::chars
pub fn encode_string(text: &str, out: &mut [u8]) -> Result<usize, Error> {
    encode_units(text.encode_utf16(), out)
}

/// Writes string descriptor zero for `lang_ids` at the start of `out`: `bLength`, type 3, then
/// one little-endian LANGID per two bytes, not terminated. USB 2.0 §9.6.7 Table 9-15. The
/// LANGIDs are not judged, and an empty list writes the two-byte header alone.
///
/// # Errors
///
/// `StringTooLong` for more than [`MAX_STRING_UNITS`] LANGIDs, and `BufferTooSmall`; nothing
/// is written either way.
pub fn encode_lang_ids(lang_ids: &[u16], out: &mut [u8]) -> Result<usize, Error> {
    encode_units(lang_ids.iter().copied(), out)
}

fn encode_units<I>(units: I, out: &mut [u8]) -> Result<usize, Error>
where
    I: Iterator<Item = u16> + Clone,
{
    let count = units.clone().count();
    if count > MAX_STRING_UNITS {
        return Err(Error::Build(BuildError::StringTooLong { units: count }));
    }
    let dst = room(out, 2 + 2 * count)?;
    header(dst, DescriptorType::STRING);
    for (chunk, unit) in dst[2..].chunks_exact_mut(2).zip(units) {
        chunk.copy_from_slice(&unit.to_le_bytes());
    }
    Ok(dst.len())
}

/// Fields of a standard device descriptor. USB 2.0 §9.6.1 Table 9-8.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceFields {
    /// `bcdUSB`, offset 2.
    pub bcd_usb: u16,
    /// `bDeviceClass`, offset 4.
    pub device_class: u8,
    /// `bDeviceSubClass`, offset 5.
    pub device_sub_class: u8,
    /// `bDeviceProtocol`, offset 6.
    pub device_protocol: u8,
    /// `bMaxPacketSize0`, offset 7.
    pub max_packet_size0: u8,
    /// `idVendor`, offset 8.
    pub vendor_id: u16,
    /// `idProduct`, offset 10.
    pub product_id: u16,
    /// `bcdDevice`, offset 12.
    pub bcd_device: u16,
    /// `iManufacturer`, offset 14.
    pub manufacturer_index: u8,
    /// `iProduct`, offset 15.
    pub product_index: u8,
    /// `iSerialNumber`, offset 16.
    pub serial_index: u8,
    /// `bNumConfigurations`, offset 17.
    pub num_configurations: u8,
}

impl Encode for DeviceFields {
    const LEN: usize = 18;

    fn encode_into(&self, out: &mut [u8]) -> Result<usize, Error> {
        let d = room(out, Self::LEN)?;
        header(d, DescriptorType::DEVICE);
        put16(d, 2, self.bcd_usb);
        d[4] = self.device_class;
        d[5] = self.device_sub_class;
        d[6] = self.device_protocol;
        d[7] = self.max_packet_size0;
        put16(d, 8, self.vendor_id);
        put16(d, 10, self.product_id);
        put16(d, 12, self.bcd_device);
        d[14] = self.manufacturer_index;
        d[15] = self.product_index;
        d[16] = self.serial_index;
        d[17] = self.num_configurations;
        Ok(Self::LEN)
    }
}

/// Fields of a `Device_Qualifier` descriptor; `bReserved` is written as zero. USB 2.0 §9.6.2
/// Table 9-9.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct QualifierFields {
    /// `bcdUSB`, offset 2.
    pub bcd_usb: u16,
    /// `bDeviceClass`, offset 4.
    pub device_class: u8,
    /// `bDeviceSubClass`, offset 5.
    pub device_sub_class: u8,
    /// `bDeviceProtocol`, offset 6.
    pub device_protocol: u8,
    /// `bMaxPacketSize0`, offset 7.
    pub max_packet_size0: u8,
    /// `bNumConfigurations`, offset 8.
    pub num_configurations: u8,
}

impl Encode for QualifierFields {
    const LEN: usize = 10;

    fn encode_into(&self, out: &mut [u8]) -> Result<usize, Error> {
        let d = room(out, Self::LEN)?;
        header(d, DescriptorType::DEVICE_QUALIFIER);
        put16(d, 2, self.bcd_usb);
        d[4] = self.device_class;
        d[5] = self.device_sub_class;
        d[6] = self.device_protocol;
        d[7] = self.max_packet_size0;
        d[8] = self.num_configurations;
        Ok(Self::LEN)
    }
}

/// Fields of a configuration or other-speed configuration descriptor. USB 2.0 §9.6.3
/// Table 9-10 and §9.6.4 Table 9-11.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigurationFields {
    /// Type 7 (`OTHER_SPEED_CONFIGURATION`) instead of type 2.
    pub other_speed: bool,
    /// `wTotalLength`, offset 2. [`ConfigurationBuilder`] overwrites it with the real total.
    pub total_length: u16,
    /// `bNumInterfaces`, offset 4.
    pub num_interfaces: u8,
    /// `bConfigurationValue`, offset 5.
    pub configuration_value: u8,
    /// `iConfiguration`, offset 6.
    pub configuration_index: u8,
    /// `bmAttributes`, offset 7, written as given (D7 is "set to one" by the standard; this
    /// encoder does not force it).
    pub attributes: u8,
    /// `bMaxPower`, offset 8, in the 2 mA units the field uses.
    pub max_power: u8,
}

impl Encode for ConfigurationFields {
    const LEN: usize = 9;

    fn encode_into(&self, out: &mut [u8]) -> Result<usize, Error> {
        let d = room(out, Self::LEN)?;
        header(
            d,
            if self.other_speed {
                DescriptorType::OTHER_SPEED_CONFIGURATION
            } else {
                DescriptorType::CONFIGURATION
            },
        );
        put16(d, 2, self.total_length);
        d[4] = self.num_interfaces;
        d[5] = self.configuration_value;
        d[6] = self.configuration_index;
        d[7] = self.attributes;
        d[8] = self.max_power;
        Ok(Self::LEN)
    }
}

/// Fields of an interface descriptor. USB 2.0 §9.6.5 Table 9-12.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct InterfaceFields {
    /// `bInterfaceNumber`, offset 2.
    pub number: u8,
    /// `bAlternateSetting`, offset 3.
    pub alternate_setting: u8,
    /// `bNumEndpoints`, offset 4.
    pub num_endpoints: u8,
    /// `bInterfaceClass`, offset 5.
    pub class: u8,
    /// `bInterfaceSubClass`, offset 6.
    pub sub_class: u8,
    /// `bInterfaceProtocol`, offset 7.
    pub protocol: u8,
    /// `iInterface`, offset 8.
    pub index: u8,
}

impl Encode for InterfaceFields {
    const LEN: usize = 9;

    fn encode_into(&self, out: &mut [u8]) -> Result<usize, Error> {
        let d = room(out, Self::LEN)?;
        header(d, DescriptorType::INTERFACE);
        d[2] = self.number;
        d[3] = self.alternate_setting;
        d[4] = self.num_endpoints;
        d[5] = self.class;
        d[6] = self.sub_class;
        d[7] = self.protocol;
        d[8] = self.index;
        Ok(Self::LEN)
    }
}

/// Fields of an endpoint descriptor. USB 2.0 §9.6.6 Table 9-13.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EndpointFields {
    /// `bEndpointAddress`, offset 2: number in bits 3..0, direction in bit 7.
    pub address: u8,
    /// `bmAttributes`, offset 3.
    pub attributes: u8,
    /// `wMaxPacketSize`, offset 4, the whole word including the bits 12..11 of high-speed
    /// endpoints.
    pub max_packet_size: u16,
    /// `bInterval`, offset 6.
    pub interval: u8,
}

impl Encode for EndpointFields {
    const LEN: usize = 7;

    fn encode_into(&self, out: &mut [u8]) -> Result<usize, Error> {
        let d = room(out, Self::LEN)?;
        header(d, DescriptorType::ENDPOINT);
        d[2] = self.address;
        d[3] = self.attributes;
        put16(d, 4, self.max_packet_size);
        d[6] = self.interval;
        Ok(Self::LEN)
    }
}

/// Fields of an Interface Association descriptor. USB 3.2 §9.6.4 Table 9-24.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AssociationFields {
    /// `bFirstInterface`, offset 2.
    pub first_interface: u8,
    /// `bInterfaceCount`, offset 3.
    pub interface_count: u8,
    /// `bFunctionClass`, offset 4.
    pub function_class: u8,
    /// `bFunctionSubClass`, offset 5.
    pub function_sub_class: u8,
    /// `bFunctionProtocol`, offset 6.
    pub function_protocol: u8,
    /// `iFunction`, offset 7.
    pub function_index: u8,
}

impl Encode for AssociationFields {
    const LEN: usize = 8;

    fn encode_into(&self, out: &mut [u8]) -> Result<usize, Error> {
        let d = room(out, Self::LEN)?;
        header(d, DescriptorType::INTERFACE_ASSOCIATION);
        d[2] = self.first_interface;
        d[3] = self.interface_count;
        d[4] = self.function_class;
        d[5] = self.function_sub_class;
        d[6] = self.function_protocol;
        d[7] = self.function_index;
        Ok(Self::LEN)
    }
}

/// Fields of the Smart Card Device Class descriptor. CCID 1.1 §5.1 Table 5.1-1; ICCD 1.0
/// §5.1 Table 5.1-1 has the same layout.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CcidFields {
    /// `bcdCCID`, offset 2.
    pub bcd_ccid: u16,
    /// `bMaxSlotIndex`, offset 4.
    pub max_slot_index: u8,
    /// `bVoltageSupport`, offset 5.
    pub voltage_support: u8,
    /// `dwProtocols`, offset 6.
    pub protocols: u32,
    /// `dwDefaultClock`, offset 10.
    pub default_clock_khz: u32,
    /// `dwMaximumClock`, offset 14.
    pub maximum_clock_khz: u32,
    /// `bNumClockSupported`, offset 18.
    pub num_clocks_supported: u8,
    /// `dwDataRate`, offset 19.
    pub data_rate_bps: u32,
    /// `dwMaxDataRate`, offset 23.
    pub max_data_rate_bps: u32,
    /// `bNumDataRatesSupported`, offset 27.
    pub num_data_rates_supported: u8,
    /// `dwMaxIFSD`, offset 28.
    pub max_ifsd: u32,
    /// `dwSynchProtocols`, offset 32.
    pub synch_protocols: u32,
    /// `dwMechanical`, offset 36.
    pub mechanical: u32,
    /// `dwFeatures`, offset 40.
    pub features: u32,
    /// `dwMaxCCIDMessageLength`, offset 44.
    pub max_message_length: u32,
    /// `bClassGetResponse`, offset 48.
    pub class_get_response: u8,
    /// `bClassEnveloppe`, offset 49.
    pub class_envelope: u8,
    /// `wLcdLayout`, offset 50, as the word on the wire: XX lines in the high byte, YY
    /// characters per line in the low byte.
    pub lcd_layout: u16,
    /// `bPINSupport`, offset 52.
    pub pin_support: u8,
    /// `bMaxCCIDBusySlots`, offset 53.
    pub max_busy_slots: u8,
}

impl Encode for CcidFields {
    const LEN: usize = CCID_DESCRIPTOR_LEN;

    fn encode_into(&self, out: &mut [u8]) -> Result<usize, Error> {
        let d = room(out, Self::LEN)?;
        header(d, DescriptorType::SMART_CARD);
        put16(d, 2, self.bcd_ccid);
        d[4] = self.max_slot_index;
        d[5] = self.voltage_support;
        put32(d, 6, self.protocols);
        put32(d, 10, self.default_clock_khz);
        put32(d, 14, self.maximum_clock_khz);
        d[18] = self.num_clocks_supported;
        put32(d, 19, self.data_rate_bps);
        put32(d, 23, self.max_data_rate_bps);
        d[27] = self.num_data_rates_supported;
        put32(d, 28, self.max_ifsd);
        put32(d, 32, self.synch_protocols);
        put32(d, 36, self.mechanical);
        put32(d, 40, self.features);
        put32(d, 44, self.max_message_length);
        d[48] = self.class_get_response;
        d[49] = self.class_envelope;
        put16(d, 50, self.lcd_layout);
        d[52] = self.pin_support;
        d[53] = self.max_busy_slots;
        Ok(Self::LEN)
    }
}

/// Assembles a configuration blob in a caller's buffer and fills `wTotalLength` itself.
/// USB 2.0 §9.6.3: the field counts "the combined length of all descriptors" including the
/// configuration descriptor.
///
/// Descriptors are appended in call order, so the grouping rules of USB 2.0 §9.4.3 and §9.5
/// (class descriptors after the standard descriptor they extend, an Interface Association
/// ahead of its interfaces) are the caller's to keep; [`Configuration::parse`] and its
/// `association_issues` check the result.
///
/// [`Configuration::parse`]: crate::Configuration::parse
#[derive(Debug)]
pub struct ConfigurationBuilder<'b> {
    out: &'b mut [u8],
    len: usize,
}

impl<'b> ConfigurationBuilder<'b> {
    /// Starts a configuration in `out` with `header` as its first descriptor.
    ///
    /// # Errors
    ///
    /// `BufferTooSmall` when `out` cannot hold the 9-byte header.
    pub fn new(out: &'b mut [u8], header: &ConfigurationFields) -> Result<Self, Error> {
        let len = header.encode_into(out)?;
        Ok(Self { out, len })
    }

    /// Appends one descriptor.
    ///
    /// # Errors
    ///
    /// `BufferTooSmall` when it does not fit, or `TotalLengthOverflow` when the total would
    /// pass `u16::MAX`. Nothing is appended on error.
    pub fn push<E: Encode>(&mut self, descriptor: &E) -> Result<&mut Self, Error> {
        self.check_total(E::LEN)?;
        let rest = self.out.get_mut(self.len..).unwrap_or_default();
        let wrote = descriptor.encode_into(rest).map_err(|e| match e {
            Error::Build(BuildError::BufferTooSmall { needed, available }) => {
                Error::Build(BuildError::BufferTooSmall {
                    needed: self.len + needed,
                    available: self.len + available,
                })
            }
            other => other,
        })?;
        self.len += wrote;
        Ok(self)
    }

    /// Appends a descriptor that is already framed, such as a vendor- or class-specific one
    /// this crate has no fields for. Its first byte must be its own length and the length at
    /// least 2. USB 2.0 §9.5.
    ///
    /// # Errors
    ///
    /// `RawNotFramed`, `BufferTooSmall` or `TotalLengthOverflow`; nothing is appended.
    pub fn push_raw(&mut self, descriptor: &[u8]) -> Result<&mut Self, Error> {
        let b_length = descriptor.first().copied().unwrap_or(0);
        if descriptor.len() < 2 || usize::from(b_length) != descriptor.len() {
            return Err(Error::Build(BuildError::RawNotFramed {
                b_length,
                len: descriptor.len(),
            }));
        }
        self.check_total(descriptor.len())?;
        let end = self.len + descriptor.len();
        let available = self.out.len();
        let Some(dst) = self.out.get_mut(self.len..end) else {
            return Err(Error::Build(BuildError::BufferTooSmall {
                needed: end,
                available,
            }));
        };
        dst.copy_from_slice(descriptor);
        self.len = end;
        Ok(self)
    }

    fn check_total(&self, adding: usize) -> Result<(), Error> {
        let total = self.len + adding;
        if total > usize::from(u16::MAX) {
            return Err(Error::Build(BuildError::TotalLengthOverflow { total }));
        }
        Ok(())
    }

    /// Bytes written so far, header included.
    #[must_use]
    pub fn written(&self) -> usize {
        self.len
    }

    /// Writes `wTotalLength` and returns the finished configuration.
    #[must_use]
    pub fn finish(self) -> &'b [u8] {
        // `check_total` keeps `len` within `u16`, so the conversion cannot fail.
        let total = u16::try_from(self.len).unwrap_or(u16::MAX);
        put16(self.out, 2, total);
        let out: &'b [u8] = self.out;
        &out[..self.len]
    }

    /// Builds a configuration into a new `Vec`: writes `header`, lets `fill` push the rest,
    /// and returns the bytes with `wTotalLength` filled in. Only with the `alloc` feature.
    ///
    /// The scratch space is the largest a configuration can be (`u16::MAX` bytes), released
    /// down to the real length before returning; use [`new`](Self::new) with a slice of your
    /// own to avoid that.
    ///
    /// # Errors
    ///
    /// Whatever `fill` returns, plus the errors of [`push`](Self::push).
    #[cfg(feature = "alloc")]
    pub fn build_vec<F>(header: &ConfigurationFields, fill: F) -> Result<alloc::vec::Vec<u8>, Error>
    where
        F: FnOnce(&mut ConfigurationBuilder<'_>) -> Result<(), Error>,
    {
        let mut buf = alloc::vec![0u8; usize::from(u16::MAX)];
        let mut builder = ConfigurationBuilder::new(&mut buf, header)?;
        fill(&mut builder)?;
        let len = builder.finish().len();
        buf.truncate(len);
        buf.shrink_to_fit();
        Ok(buf)
    }
}
