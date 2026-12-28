//! The card side of the PIV Card Application: command bytes in, response bytes out. No I/O, no
//! allocation, no keys and no cryptography (they are behind [`KeyBackend`]), `unsafe` forbidden.
//!
//! Sources, cited in every item's documentation:
//!
//! * `SP 800-73-5 Part 1 §x` and `SP 800-73-5 Part 2 §x` are NIST SP 800-73-5 (July 2024), read through
//!   the `primarysource` `nist_*` tools.
//! * `ISO/IEC 7816-3:2006 §x` and `ISO/IEC 7816-4:2005 §x` are read through the `primarysource` `iso_*`
//!   tools. The 2020 edition of 7816-4 was not read.
//!
//! This is rung V3 of the virtual smart card ladder: SELECT of the PIV application, GET DATA under the
//! object's read rule and of the Discovery Object (`7E`, if configured), VERIFY of the PIV Card Application PIN with its retry counter, CHANGE REFERENCE DATA of
//! the PIN and the PIN Unblocking Key, RESET RETRY COUNTER with the PUK, GENERAL AUTHENTICATE
//! with the asymmetric keys (with command chaining), GENERAL AUTHENTICATE with the administration key `9B`
//! (the cipher and the random bytes are the backend's), PUT DATA into an [`ObjectStore`] and GENERATE
//! ASYMMETRIC KEY PAIR behind it, and GET RESPONSE of a response longer than 256 bytes. MANAGE CHANNEL opens
//! and closes logical channels 1 to 19, each with its own selection and security status (the table is
//! `apdu_core::CardChannels`). Every other command is refused with a status word: from
//! the SP 800-73-5 Part 2 tables where they list one, else from Part 1 Table 7 or ISO/IEC 7816; the
//! ROADMAP marks each word the standard does not give. See `docs/design/piv-applet.md`.
//!
//! ```
//! use piv_applet::PivApplet;
//! use piv_model::PIV_AID;
//!
//! let mut applet = PivApplet::new().with_pin(b"000000", 3).unwrap();
//! let mut select = vec![0x00, 0xA4, 0x04, 0x00, 11];
//! select.extend_from_slice(&PIV_AID);
//! select.push(0x00);
//! let mut out = [0u8; 258];
//! let n = applet.process(&select, &mut out).unwrap();
//! assert_eq!(&out[n - 2..n], [0x90, 0x00]);
//! assert!(applet.is_selected());
//!
//! // VERIFY with no data asks for the retry counter: `63 C3`.
//! let n = applet.process(&[0x00, 0x20, 0x00, 0x80], &mut out).unwrap();
//! assert_eq!(&out[..n], [0x63, 0xC3]);
//! ```

#![no_std]

mod admin;
mod applet;
mod backend;
mod keys;
mod pending;
mod pin;
mod store;
mod wipe;

pub use applet::{
    APT_LEN, CHANNEL_CAPABILITY_BITS, DISCOVERY_LEN, DISCOVERY_OBJECT, LOGICAL_CHANNELS,
    MAX_OBJECT_VALUE_LEN, MAX_RESPONSE_LEN, ObjectTooLong, PivApplet,
};
pub use backend::{KeyBackend, KeyError, NoKeys};
pub use keys::MAX_CHAINED_DATA_LEN;
pub use pending::MAX_RESPONSE_DATA_LEN;
pub use pin::{MAX_PIN_RETRIES, MAX_PUK_RETRIES, PinConfigError, PukConfigError};
pub use store::{NoStore, ObjectStore, StoreError};
