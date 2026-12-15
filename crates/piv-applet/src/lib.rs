//! The card side of the PIV Card Application: command bytes in, response bytes out. No I/O, no
//! allocation, no keys, `unsafe` forbidden.
//!
//! Sources, cited in every item's documentation:
//!
//! * `SP 800-73-5 Part 1 §x` and `SP 800-73-5 Part 2 §x` are NIST SP 800-73-5 (July 2024), read through
//!   the `primarysource` `nist_*` tools.
//! * `ISO/IEC 7816-3:2006 §x` is read through the `primarysource` `iso_*` tools. ISO/IEC 7816-4 is not
//!   served there; a rule whose only source is 7816-4 was read from a local PDF and is `[unread]` in
//!   `ROADMAP.md`.
//!
//! This is rung V1 of the virtual smart card ladder: SELECT of the PIV application and GET DATA of the
//! CHUID and of objects that exist but are empty. Every other command is refused with a status word: from
//! the SP 800-73-5 Part 2 tables where they list one, else from Part 1 Table 7 or ISO/IEC 7816; the
//! ROADMAP marks each word the standard does not give. See `docs/design/piv-applet.md`.
//!
//! ```
//! use piv_applet::PivApplet;
//! use piv_model::PIV_AID;
//!
//! let mut applet = PivApplet::new();
//! let mut select = vec![0x00, 0xA4, 0x04, 0x00, 11];
//! select.extend_from_slice(&PIV_AID);
//! select.push(0x00);
//! let mut out = [0u8; 258];
//! let n = applet.process(&select, &mut out).unwrap();
//! assert_eq!(&out[n - 2..n], [0x90, 0x00]);
//! assert!(applet.is_selected());
//! ```

#![no_std]

mod applet;

pub use applet::{APT_LEN, MAX_OBJECT_VALUE_LEN, MAX_RESPONSE_LEN, ObjectTooLong, PivApplet};
