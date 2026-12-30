//! Configuration header and the context-aware walker over a whole configuration blob.

use crate::CcidDescriptor;
use crate::{
    DescriptorType, EndpointDescriptor, Error, InterfaceAssociation, InterfaceDescriptor, Issue,
    Kind, RawDescriptor, RawDescriptors, TotalLengthProblem, class,
};

/// The `bmAttributes` byte of a configuration descriptor. USB 2.0 §9.6.3 Table 9-10.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ConfigAttributes(pub u8);

impl ConfigAttributes {
    /// D6: self-powered. USB 2.0 §9.6.3.
    #[must_use]
    pub fn self_powered(self) -> bool {
        self.0 & 0x40 != 0
    }

    /// D5: remote wakeup. USB 2.0 §9.6.3.
    #[must_use]
    pub fn remote_wakeup(self) -> bool {
        self.0 & 0x20 != 0
    }

    /// D7, which "must be set to one" for historical reasons. USB 2.0 §9.6.3.
    #[must_use]
    pub fn reserved_bit7_set(self) -> bool {
        self.0 & 0x80 != 0
    }

    /// The raw byte.
    #[must_use]
    pub fn bits(self) -> u8 {
        self.0
    }
}

/// Header of a CONFIGURATION or `OTHER_SPEED_CONFIGURATION` descriptor, 9 bytes.
/// USB 2.0 §9.6.3 Table 9-10 and §9.6.4 Table 9-11 (the latter is identical but for the type).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ConfigurationHeader<'a>(&'a [u8]);

impl<'a> ConfigurationHeader<'a> {
    /// Smallest `bLength`. USB 2.0 §9.6.3.
    pub const MIN_LEN: u8 = 9;

    /// Interprets one framed descriptor of type 2 or 7.
    ///
    /// # Errors
    ///
    /// `BadType` for any other type, `BadLength` below 9 bytes.
    pub fn parse(raw: RawDescriptor<'a>) -> Result<Self, Error> {
        let kind = match raw.descriptor_type {
            DescriptorType::CONFIGURATION => Kind::Configuration,
            DescriptorType::OTHER_SPEED_CONFIGURATION => Kind::OtherSpeedConfiguration,
            other => {
                return Err(Error::BadType {
                    offset: raw.offset,
                    found: other.0,
                    expected: DescriptorType::CONFIGURATION,
                });
            }
        };
        if raw.bytes.len() < usize::from(Self::MIN_LEN) {
            return Err(Error::BadLength {
                offset: raw.offset,
                kind,
                b_length: raw.b_length(),
                min: Self::MIN_LEN,
            });
        }
        Ok(Self(raw.bytes))
    }

    /// Parses the first descriptor found at the start of `bytes`.
    ///
    /// # Errors
    ///
    /// Framing errors of [`RawDescriptors`], or those of [`parse`](Self::parse).
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, Error> {
        match RawDescriptors::new(bytes).next() {
            Some(Ok(raw)) => Self::parse(raw),
            Some(Err(e)) => Err(e),
            None => Err(Error::Truncated {
                offset: 0,
                needed: 2,
                available: 0,
            }),
        }
    }

    /// The descriptor's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// True for `OTHER_SPEED_CONFIGURATION` (type 7). USB 2.0 §9.6.4.
    #[must_use]
    pub fn is_other_speed(&self) -> bool {
        DescriptorType::from_received(self.0[1]) == DescriptorType::OTHER_SPEED_CONFIGURATION
    }

    accessors! {
        /// `wTotalLength`, offset 2: length of all descriptors returned for this configuration,
        /// including this one. USB 2.0 §9.6.3.
        total_length: u16 = u16_at @ 2;
        /// `bNumInterfaces`, offset 4. USB 2.0 §9.6.3.
        num_interfaces: u8 = u8_at @ 4;
        /// `bConfigurationValue`, offset 5: the argument to `SetConfiguration()`. USB 2.0 §9.6.3.
        configuration_value: u8 = u8_at @ 5;
        /// `iConfiguration`, offset 6: string index. USB 2.0 §9.6.3.
        configuration_index: u8 = u8_at @ 6;
    }

    /// `bmAttributes`, offset 7. USB 2.0 §9.6.3.
    #[must_use]
    pub fn attributes(&self) -> ConfigAttributes {
        ConfigAttributes(self.0[7])
    }

    /// `bMaxPower`, offset 8, converted from 2 mA units to milliamperes. USB 2.0 §9.6.3.
    #[must_use]
    pub fn max_power_ma(&self) -> u16 {
        u16::from(self.0[8]) * 2
    }

    /// Soft check: D7 of `bmAttributes` must be one. USB 2.0 §9.6.3.
    pub fn issues(&self) -> impl Iterator<Item = Issue> + use<> {
        (!self.attributes().reserved_bit7_set())
            .then_some(Issue::ConfigurationBit7Clear)
            .into_iter()
    }
}

/// One descriptor inside a configuration, interpreted in context.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Descriptor<'a> {
    /// INTERFACE. USB 2.0 §9.6.5.
    Interface(InterfaceDescriptor<'a>),
    /// `INTERFACE_ASSOCIATION`. USB 3.2 §9.6.4.
    InterfaceAssociation(InterfaceAssociation<'a>),
    /// ENDPOINT. USB 2.0 §9.6.6.
    Endpoint(EndpointDescriptor<'a>),
    /// Type 0x21 inside an interface of class 0Bh. CCID 1.1 §5.1.
    SmartCard(CcidDescriptor<'a>),
    /// Standard-framed but not understood here (class- or vendor-specific, a 0x21 outside a
    /// smart card interface, USB 3.x, ...). Skipped by `bLength`. USB 2.0 §9.5.
    Other(RawDescriptor<'a>),
}

/// A configuration blob whose header and `wTotalLength` have been checked. USB 2.0 §9.4.3,
/// §9.6.3.
///
/// `parse` checks the header and the length only; the descriptors are validated as they are
/// walked.
#[derive(Copy, Clone, Debug)]
pub struct Configuration<'a> {
    header: ConfigurationHeader<'a>,
    body: &'a [u8],
    trailing: &'a [u8],
}

impl<'a> Configuration<'a> {
    /// Checks that `blob` starts with a configuration (or other-speed configuration)
    /// descriptor and that `wTotalLength` is at least the header's own `bLength` and at most
    /// the bytes supplied.
    ///
    /// # Errors
    ///
    /// `Truncated` when fewer than 9 bytes are supplied, the header errors of
    /// [`ConfigurationHeader::parse`], and `BadTotalLength` (`BelowHeader` or
    /// `ExceedsInput`).
    pub fn parse(blob: &'a [u8]) -> Result<Self, Error> {
        let header = ConfigurationHeader::from_bytes(blob)?;
        let w_total_length = header.total_length();
        let total = usize::from(w_total_length);
        if total < header.as_bytes().len() {
            return Err(Error::BadTotalLength {
                w_total_length,
                reason: TotalLengthProblem::BelowHeader,
            });
        }
        if total > blob.len() {
            return Err(Error::BadTotalLength {
                w_total_length,
                reason: TotalLengthProblem::ExceedsInput {
                    available: blob.len(),
                },
            });
        }
        let (body, trailing) = blob.split_at(total);
        Ok(Self {
            header,
            body,
            trailing,
        })
    }

    /// The configuration descriptor itself.
    #[must_use]
    pub fn header(&self) -> ConfigurationHeader<'a> {
        self.header
    }

    /// Bytes after `wTotalLength`, ignored but exposed.
    #[must_use]
    pub fn trailing(&self) -> &'a [u8] {
        self.trailing
    }

    /// The `wTotalLength` bytes that make up the configuration, header included.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.body
    }

    fn bounded(&self, skip: usize) -> RawDescriptors<'a> {
        RawDescriptors::bounded(&self.body[skip..], skip, self.header.total_length())
    }

    /// Every descriptor in the configuration as framed bytes, the header first. A descriptor
    /// that crosses `wTotalLength` yields `BadTotalLength` (`EndsInsideDescriptor`).
    #[must_use]
    pub fn raw_descriptors(&self) -> RawDescriptors<'a> {
        self.bounded(0)
    }

    /// The descriptors between the configuration descriptor and the first interface or
    /// Interface Association descriptor. Those are "global": system software gives them to the
    /// driver of every function in the configuration, together with the function's own
    /// descriptors. Interface Association Descriptor ECN (Revision 1.0) §2, the paragraph under
    /// Figure 2-1. USB 2.0 §9.5 requires class- and vendor-specific descriptors to follow a
    /// related standard descriptor; the configuration descriptor is the one they follow here.
    ///
    /// The walk ends at the first interface or association descriptor, or at the first framing
    /// error (which it yields). A configuration with no interface at all yields everything
    /// after the header.
    #[must_use]
    pub fn global_descriptors(&self) -> GlobalDescriptors<'a> {
        GlobalDescriptors {
            raw: self.bounded(self.header.as_bytes().len()),
            done: false,
        }
    }

    /// The descriptors after the header, typed where this crate understands them.
    ///
    /// A framing error ends the iteration; a typed error (a short interface or endpoint)
    /// is yielded and iteration continues, since `bLength` still locates the next descriptor.
    #[must_use]
    pub fn descriptors(&self) -> Descriptors<'a> {
        Descriptors {
            raw: self.bounded(self.header.as_bytes().len()),
            interface_class: None,
        }
    }

    /// Soft checks on every Interface Association in the configuration, in descriptor order:
    /// `bFunctionClass` non-zero, every interface number in `bFirstInterface ..
    /// bFirstInterface + bInterfaceCount` present in the configuration (the set is
    /// contiguous), and the association ahead of the interfaces it covers. USB 3.2 §9.6.4.
    ///
    /// A descriptor that does not frame or type is skipped here; [`descriptors`] reports it.
    ///
    /// [`descriptors`]: Self::descriptors
    pub fn association_issues(&self) -> impl Iterator<Item = Issue> + use<'a> {
        // Where each interface number first appears, from one walk: the device chooses how many
        // associations there are and how many numbers each claims, so a walk per number would
        // cost the product of the three.
        let mut first_at: [Option<u16>; 256] = [None; 256];
        for d in self.raw_descriptors().filter_map(Result::ok) {
            if d.descriptor_type != DescriptorType::INTERFACE {
                continue;
            }
            if let Ok(i) = InterfaceDescriptor::parse(d) {
                // an offset inside `wTotalLength` fits 16 bits
                let at = u16::try_from(d.offset).unwrap_or(u16::MAX);
                first_at[usize::from(i.number())].get_or_insert(at);
            }
        }
        self.raw_descriptors()
            .filter_map(Result::ok)
            .filter(|d| d.descriptor_type == DescriptorType::INTERFACE_ASSOCIATION)
            .filter_map(|d| InterfaceAssociation::parse(d).ok().map(|a| (d.offset, a)))
            .flat_map(move |(at, a)| {
                let first = a.first_interface();
                let end = u16::from(first) + u16::from(a.interface_count());
                let range =
                    (u16::from(first)..end).filter_map(move |n| placement(&first_at, at, first, n));
                a.issues().chain(range)
            })
    }

    /// The interfaces, one item per (interface, alternate setting), each with its run of
    /// following descriptors and any Interface Association that covers it.
    #[must_use]
    pub fn interfaces(&self) -> Interfaces<'a> {
        Interfaces {
            raw: self.bounded(self.header.as_bytes().len()),
            association: None,
            done: false,
        }
    }
}

/// Where the first interface descriptor numbered `n` sits relative to the association at
/// offset `at`: `None` when it follows, an issue when it is absent or comes first.
/// `first_at` holds the offset of the first interface descriptor of each number.
fn placement(first_at: &[Option<u16>; 256], at: usize, first: u8, n: u16) -> Option<Issue> {
    let found = u8::try_from(n)
        .ok()
        .and_then(|n8| first_at[usize::from(n8)].map(|offset| (n8, usize::from(offset))));
    match found {
        None => Some(Issue::AssociationInterfaceMissing {
            first_interface: first,
            number: n,
        }),
        Some((number, offset)) if offset < at => Some(Issue::AssociationFollowsInterface {
            first_interface: first,
            number,
        }),
        Some(_) => None,
    }
}

/// The descriptors ahead of the first interface or association. See
/// [`Configuration::global_descriptors`].
#[derive(Clone, Debug)]
pub struct GlobalDescriptors<'a> {
    raw: RawDescriptors<'a>,
    done: bool,
}

impl<'a> Iterator for GlobalDescriptors<'a> {
    type Item = Result<RawDescriptor<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.raw.next()? {
            Ok(d)
                if d.descriptor_type == DescriptorType::INTERFACE
                    || d.descriptor_type == DescriptorType::INTERFACE_ASSOCIATION =>
            {
                self.done = true;
                None
            }
            Ok(d) => Some(Ok(d)),
            // `RawDescriptors` yields one framing error and then ends.
            Err(e) => Some(Err(e)),
        }
    }
}

/// Typed walk over a configuration. See [`Configuration::descriptors`].
#[derive(Clone, Debug)]
pub struct Descriptors<'a> {
    raw: RawDescriptors<'a>,
    /// Class of the most recent interface descriptor; decides what type 0x21 means.
    interface_class: Option<u8>,
}

impl<'a> Iterator for Descriptors<'a> {
    type Item = Result<Descriptor<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let raw = match self.raw.next()? {
            Ok(raw) => raw,
            Err(e) => return Some(Err(e)),
        };
        Some(match raw.descriptor_type {
            DescriptorType::INTERFACE => {
                // what follows a malformed interface is not the previous interface's
                self.interface_class = None;
                InterfaceDescriptor::parse(raw).map(|i| {
                    self.interface_class = Some(i.class());
                    Descriptor::Interface(i)
                })
            }
            DescriptorType::INTERFACE_ASSOCIATION => {
                InterfaceAssociation::parse(raw).map(Descriptor::InterfaceAssociation)
            }
            DescriptorType::ENDPOINT => EndpointDescriptor::parse(raw).map(Descriptor::Endpoint),
            // Class scoping of 0x21 (design §5.3): only inside a smart card interface.
            DescriptorType::SMART_CARD if self.interface_class == Some(class::SMART_CARD) => {
                CcidDescriptor::parse(raw).map(Descriptor::SmartCard)
            }
            _ => Ok(Descriptor::Other(raw)),
        })
    }
}

/// One interface (one alternate setting) and everything that follows it up to the next
/// interface, Interface Association or the end of `wTotalLength`. USB 2.0 §9.4.3, §9.5.
#[derive(Copy, Clone, Debug)]
pub struct InterfaceView<'a> {
    /// The interface descriptor.
    pub interface: InterfaceDescriptor<'a>,
    /// The Interface Association descriptor whose range covers this interface, if any.
    pub association: Option<InterfaceAssociation<'a>>,
    run: &'a [u8],
    run_offset: usize,
}

impl<'a> InterfaceView<'a> {
    fn run(&self) -> RawDescriptors<'a> {
        // The run was framed while grouping, so a plain walk cannot fail.
        RawDescriptors::bounded(self.run, self.run_offset, u16::MAX)
    }

    /// The descriptors in the run that are not endpoints, in order (class-specific and
    /// vendor-specific descriptors that follow the standard descriptor they extend,
    /// USB 2.0 §9.5).
    #[must_use]
    pub fn class_specific(&self) -> ClassSpecific<'a> {
        ClassSpecific { raw: self.run() }
    }

    /// The endpoint descriptors in the run, in order. USB 2.0 §9.6.6.
    #[must_use]
    pub fn endpoints(&self) -> Endpoints<'a> {
        Endpoints { raw: self.run() }
    }

    /// The Smart Card class descriptor, when the interface class is 0Bh and a type-0x21
    /// descriptor is present. `None` otherwise, which includes HID's 0x21 under another
    /// class. CCID 1.1 §5.1.
    #[must_use]
    pub fn smart_card(&self) -> Option<Result<CcidDescriptor<'a>, Error>> {
        if self.interface.class() != class::SMART_CARD {
            return None;
        }
        self.class_specific()
            .find(|d| d.descriptor_type == DescriptorType::SMART_CARD)
            .map(CcidDescriptor::parse)
    }

    /// Soft checks: the declared `bNumEndpoints` against the endpoint descriptors found, and
    /// a sub-class set under class zero. USB 2.0 §9.6.5.
    pub fn issues(&self) -> impl Iterator<Item = Issue> + use<> {
        let declared = self.interface.num_endpoints();
        let found = self
            .run()
            .filter_map(Result::ok)
            .filter(|d| d.descriptor_type == DescriptorType::ENDPOINT)
            .count();
        let sub = self.interface.sub_class();
        [
            (usize::from(declared) != found)
                .then_some(Issue::EndpointCountMismatch { declared, found }),
            (self.interface.class() == 0 && sub != 0)
                .then_some(Issue::SubClassWithoutClass { sub_class: sub }),
        ]
        .into_iter()
        .flatten()
    }
}

/// Non-endpoint descriptors of an [`InterfaceView`].
#[derive(Clone, Debug)]
pub struct ClassSpecific<'a> {
    raw: RawDescriptors<'a>,
}

impl<'a> Iterator for ClassSpecific<'a> {
    type Item = RawDescriptor<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.raw
            .by_ref()
            .map_while(Result::ok)
            .find(|d| d.descriptor_type != DescriptorType::ENDPOINT)
    }
}

/// Endpoint descriptors of an [`InterfaceView`]; a short one is yielded as an error.
#[derive(Clone, Debug)]
pub struct Endpoints<'a> {
    raw: RawDescriptors<'a>,
}

impl<'a> Iterator for Endpoints<'a> {
    type Item = Result<EndpointDescriptor<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.raw
            .by_ref()
            .map_while(Result::ok)
            .find(|d| d.descriptor_type == DescriptorType::ENDPOINT)
            .map(EndpointDescriptor::parse)
    }
}

/// Grouped walk. See [`Configuration::interfaces`].
#[derive(Clone, Debug)]
pub struct Interfaces<'a> {
    raw: RawDescriptors<'a>,
    association: Option<InterfaceAssociation<'a>>,
    done: bool,
}

impl Interfaces<'_> {
    fn framing(&mut self, e: Error) -> Error {
        self.done = true;
        e
    }
}

impl<'a> Iterator for Interfaces<'a> {
    type Item = Result<InterfaceView<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            let raw = match self.raw.next()? {
                Ok(raw) => raw,
                Err(e) => return Some(Err(self.framing(e))),
            };
            match raw.descriptor_type {
                DescriptorType::INTERFACE_ASSOCIATION => match InterfaceAssociation::parse(raw) {
                    Ok(a) => self.association = Some(a),
                    Err(e) => return Some(Err(e)),
                },
                DescriptorType::INTERFACE => {
                    let interface = match InterfaceDescriptor::parse(raw) {
                        Ok(i) => i,
                        Err(e) => return Some(Err(e)),
                    };
                    let before_len = self.raw.rest_len();
                    let run_offset = self.raw.offset();
                    let mut look = self.raw.clone();
                    loop {
                        let mut probe = look.clone();
                        match probe.next() {
                            None => break,
                            Some(Err(e)) => return Some(Err(self.framing(e))),
                            Some(Ok(d))
                                if d.descriptor_type == DescriptorType::INTERFACE
                                    || d.descriptor_type
                                        == DescriptorType::INTERFACE_ASSOCIATION =>
                            {
                                break;
                            }
                            Some(Ok(_)) => look = probe,
                        }
                    }
                    let run_len = before_len - look.rest_len();
                    let run = self.raw.take_bytes(run_len);
                    return Some(Ok(InterfaceView {
                        interface,
                        association: self.association.filter(|a| a.covers(interface.number())),
                        run,
                        run_offset,
                    }));
                }
                _ => {}
            }
        }
    }
}
