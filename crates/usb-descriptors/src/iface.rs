//! Interface and Interface Association descriptors.

use crate::{DescriptorType, Issue, Kind};

view! {
    /// Interface descriptor, 9 bytes. USB 2.0 §9.6.5 Table 9-12.
    ///
    /// An interface descriptor is always returned as part of a configuration (USB 2.0 §9.6.5).
    InterfaceDescriptor, kind: Kind::Interface, ty: DescriptorType::INTERFACE, min: 9
}

impl InterfaceDescriptor<'_> {
    accessors! {
        /// `bInterfaceNumber`, offset 2. USB 2.0 §9.6.5.
        number: u8 = u8_at @ 2;
        /// `bAlternateSetting`, offset 3. USB 2.0 §9.6.5.
        alternate_setting: u8 = u8_at @ 3;
        /// `bNumEndpoints`, offset 4: endpoints used, excluding endpoint zero. USB 2.0 §9.6.5.
        num_endpoints: u8 = u8_at @ 4;
        /// `bInterfaceClass`, offset 5. USB 2.0 §9.6.5; 0Bh is Smart Card, CCID 1.1 §4.3.
        class: u8 = u8_at @ 5;
        /// `bInterfaceSubClass`, offset 6. USB 2.0 §9.6.5.
        sub_class: u8 = u8_at @ 6;
        /// `bInterfaceProtocol`, offset 7. USB 2.0 §9.6.5; for class 0Bh, 00h is CCID and 01h
        /// and 02h are the ICCD control-transfer protocols (CCID 1.1 §4.3, ICCD 1.0 §4.3).
        protocol: u8 = u8_at @ 7;
        /// `iInterface`, offset 8: string index. USB 2.0 §9.6.5.
        index: u8 = u8_at @ 8;
    }
}

view! {
    /// Interface Association descriptor, 8 bytes. USB 3.2 §9.6.4 Table 9-24.
    ///
    /// The layout is not in USB 2.0, whose text (April 2000) has no such descriptor; it is
    /// Table 9-24 of USB 3.2, read from the PDF text in raw mode, and the type code is
    /// Table 9-6 of the same document. The 8-byte length is the sum of that table's offsets
    /// (0 to 7, one byte each), not a quoted figure.
    InterfaceAssociation, kind: Kind::InterfaceAssociation,
    ty: DescriptorType::INTERFACE_ASSOCIATION, min: 8
}

impl InterfaceAssociation<'_> {
    accessors! {
        /// `bFirstInterface`, offset 2. USB 3.2 §9.6.4.
        first_interface: u8 = u8_at @ 2;
        /// `bInterfaceCount`, offset 3: contiguous interfaces associated (not alternate
        /// settings). USB 3.2 §9.6.4.
        interface_count: u8 = u8_at @ 3;
        /// `bFunctionClass`, offset 4; zero is not allowed. USB 3.2 §9.6.4.
        function_class: u8 = u8_at @ 4;
        /// `bFunctionSubClass`, offset 5. USB 3.2 §9.6.4.
        function_sub_class: u8 = u8_at @ 5;
        /// `bFunctionProtocol`, offset 6. USB 3.2 §9.6.4.
        function_protocol: u8 = u8_at @ 6;
        /// `iFunction`, offset 7: string index. USB 3.2 §9.6.4.
        function_index: u8 = u8_at @ 7;
    }

    /// Soft check: `bFunctionClass` must not be zero. USB 3.2 §9.6.4 Table 9-24. The checks
    /// that need the rest of the configuration are [`Configuration::association_issues`].
    ///
    /// [`Configuration::association_issues`]: crate::Configuration::association_issues
    pub fn issues(&self) -> impl Iterator<Item = Issue> + use<> {
        (self.function_class() == 0)
            .then_some(Issue::AssociationFunctionClassZero {
                first_interface: self.first_interface(),
            })
            .into_iter()
    }

    /// True when `interface_number` lies in `bFirstInterface .. bFirstInterface +
    /// bInterfaceCount`. USB 3.2 §9.6.4.
    #[must_use]
    pub fn covers(&self, interface_number: u8) -> bool {
        let first = usize::from(self.first_interface());
        let n = usize::from(interface_number);
        n >= first && n < first + usize::from(self.interface_count())
    }
}
