//! Shared test material: a scripted `UsbBulk`, the descriptor vectors, message builders.
//!
//! Every byte string in these tests is `constructed`: CCID 1.1 contains no hex dump of any
//! message, so each message was assembled by hand from the layout tables of CCID 1.1 §6.1 and
//! §6.2 (offsets: 0 `bMessageType`, 1..=4 `dwLength` little endian, 5 `bSlot`, 6 `bSeq`, 7..=9
//! message specific). The descriptor vectors are copies of `usb-descriptors/tests/common`
//! (also constructed; the vendor and product IDs are placeholders). The scripted pipe PANICS when
//! the bytes sent differ from the script, so a test asserts the exact wire traffic.

#![allow(dead_code)] // each test binary uses a different subset

use std::collections::VecDeque;
use std::fmt;

use ccid_usb::{UsbBulk, UsbControl, UsbControlIn, UsbInterrupt};

/// The backend error the script injects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockError(pub u8);

impl fmt::Display for MockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mock error {}", self.0)
    }
}

impl std::error::Error for MockError {}

/// One step of the script.
pub enum Step {
    /// The crate must send exactly these Bulk-OUT bytes.
    Out(Vec<u8>),
    /// The Bulk-OUT transfer fails.
    OutFail(MockError),
    /// The next Bulk-IN transfer is these bytes.
    In(Vec<u8>),
    /// The next Bulk-IN transfer fails.
    InFail(MockError),
    /// The next Bulk-IN transfer reports this length whatever it wrote.
    InClaim(usize),
    /// The crate must send exactly this control setup packet.
    Control([u8; 8]),
    /// The crate must send exactly this control-IN setup packet; its data stage is these bytes.
    ControlIn([u8; 8], Vec<u8>),
    /// As `ControlIn`, but the request fails (a stall, say).
    ControlInFail([u8; 8], MockError),
    /// As `ControlIn`, but the backend reports this many bytes whatever it wrote.
    ControlInClaim([u8; 8], usize),
    /// The next Interrupt-IN read returns this (`None` is a timeout).
    Interrupt(Option<Vec<u8>>),
}

/// A pipe that replays a script and records what was sent.
pub struct Script {
    steps: VecDeque<Step>,
    /// Every Bulk-OUT message sent, in order.
    pub sent: Vec<Vec<u8>>,
}

impl Script {
    pub fn new(steps: Vec<Step>) -> Self {
        Self {
            steps: steps.into(),
            sent: Vec::new(),
        }
    }

    /// Asserts that every step was used.
    pub fn finish(&self) {
        assert!(
            self.steps.is_empty(),
            "{} scripted steps were not used",
            self.steps.len()
        );
    }
}

impl UsbBulk for Script {
    type Error = MockError;

    fn bulk_out(&mut self, data: &[u8]) -> Result<(), MockError> {
        match self.steps.pop_front() {
            Some(Step::Out(expected)) => {
                assert_eq!(
                    data, expected,
                    "Bulk-OUT bytes differ from the script:\n sent     {data:02X?}\n expected {expected:02X?}"
                );
                self.sent.push(data.to_vec());
                Ok(())
            }
            Some(Step::OutFail(e)) => Err(e),
            Some(_) => panic!("the crate sent Bulk-OUT {data:02X?} where the script wanted a read"),
            None => panic!("the crate sent Bulk-OUT {data:02X?} after the script ended"),
        }
    }

    fn bulk_in(&mut self, buf: &mut [u8]) -> Result<usize, MockError> {
        match self.steps.pop_front() {
            Some(Step::In(bytes)) => {
                if bytes.len() > buf.len() {
                    return Err(MockError(0xEE));
                }
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
            Some(Step::InFail(e)) => Err(e),
            Some(Step::InClaim(n)) => Ok(n),
            Some(_) => panic!("the crate read Bulk-IN where the script wanted a send"),
            None => panic!("the crate read Bulk-IN after the script ended"),
        }
    }
}

impl UsbControl for Script {
    fn control_out_no_data(&mut self, setup: [u8; 8]) -> Result<(), MockError> {
        match self.steps.pop_front() {
            Some(Step::Control(expected)) => {
                assert_eq!(setup, expected, "control setup packet differs");
                Ok(())
            }
            other => panic!(
                "unexpected control request {setup:02X?}, script has {}",
                other.is_some()
            ),
        }
    }
}

impl UsbControlIn for Script {
    fn control_in(&mut self, setup: [u8; 8], buf: &mut [u8]) -> Result<usize, MockError> {
        match self.steps.pop_front() {
            Some(Step::ControlIn(expected, data)) => {
                assert_eq!(setup, expected, "control-IN setup packet differs");
                assert!(
                    data.len() <= buf.len(),
                    "device data {} exceeds wLength-sized buffer {}",
                    data.len(),
                    buf.len()
                );
                buf[..data.len()].copy_from_slice(&data);
                Ok(data.len())
            }
            Some(Step::ControlInFail(expected, e)) => {
                assert_eq!(setup, expected, "control-IN setup packet differs");
                Err(e)
            }
            Some(Step::ControlInClaim(expected, n)) => {
                assert_eq!(setup, expected, "control-IN setup packet differs");
                Ok(n)
            }
            _ => panic!("unexpected control-IN request {setup:02X?}"),
        }
    }
}

impl UsbInterrupt for Script {
    fn interrupt_in(&mut self, buf: &mut [u8]) -> Result<Option<usize>, MockError> {
        match self.steps.pop_front() {
            Some(Step::Interrupt(Some(bytes))) => {
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(Some(bytes.len()))
            }
            Some(Step::Interrupt(None)) => Ok(None),
            _ => panic!("unexpected interrupt read"),
        }
    }
}

/// Parses a whitespace-separated hex string.
pub fn h(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).expect("hex byte"))
        .collect()
}

/// Concatenates byte strings.
pub fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

/// The Bulk-OUT message of an `XfrBlock`, built with the `proto` encoder.
pub fn xfr(slot: u8, seq: u8, level: u16, data: &[u8]) -> Vec<u8> {
    encode_command(&ccid_usb::proto::Command {
        slot,
        seq,
        body: ccid_usb::proto::CommandBody::XfrBlock {
            bwi: 0,
            level_parameter: level,
            data,
        },
    })
}

pub fn encode_command(c: &ccid_usb::proto::Command<'_>) -> Vec<u8> {
    let mut v = vec![0u8; 10 + 70_000];
    let n = c.encode_into(&mut v).unwrap();
    v.truncate(n);
    v
}

/// A `RDR_to_PC_DataBlock` built with the `proto` encoder.
pub fn data_block(slot: u8, seq: u8, status: u8, error: u8, chain: u8, data: &[u8]) -> Vec<u8> {
    let r = ccid_usb::proto::Response {
        slot,
        seq,
        status: ccid_usb::proto::SlotStatus(status),
        error: ccid_usb::proto::SlotError(error),
        body: ccid_usb::proto::ResponseBody::DataBlock {
            chain_parameter: chain,
            data,
        },
    };
    let mut v = vec![0u8; 10 + data.len()];
    let n = r.encode_into(&mut v).unwrap();
    v.truncate(n);
    v
}

/// A `RDR_to_PC_SlotStatus` built with the `proto` encoder.
pub fn slot_status(slot: u8, seq: u8, status: u8, error: u8, clock: u8) -> Vec<u8> {
    let r = ccid_usb::proto::Response {
        slot,
        seq,
        status: ccid_usb::proto::SlotStatus(status),
        error: ccid_usb::proto::SlotError(error),
        body: ccid_usb::proto::ResponseBody::SlotStatus {
            clock_status: ccid_usb::proto::ClockStatus::from_u8(clock),
        },
    };
    let mut v = vec![0u8; 10];
    let n = r.encode_into(&mut v).unwrap();
    v.truncate(n);
    v
}

// ---- descriptor vectors (copied from usb-descriptors/tests/common, constructed) -----------

/// constructed: V-CFG, 9 bytes.
pub fn cfg() -> Vec<u8> {
    h("09 02 5D 00 01 01 00 A0 32")
}

/// constructed: V-IF-CCID, 9 bytes (3 endpoints, class 0Bh, protocol 00h).
pub fn if_ccid() -> Vec<u8> {
    h("09 04 00 00 03 0B 00 00 04")
}

/// constructed: V-EP-BO, 7 bytes: endpoint 01h, bulk, 64 bytes.
pub fn ep_bulk_out() -> Vec<u8> {
    h("07 05 01 02 40 00 00")
}

/// constructed: V-EP-BI, 7 bytes: endpoint 82h, bulk, 64 bytes.
pub fn ep_bulk_in() -> Vec<u8> {
    h("07 05 82 02 40 00 00")
}

/// constructed: V-EP-INT, 7 bytes: endpoint 83h, interrupt.
pub fn ep_int() -> Vec<u8> {
    h("07 05 83 03 08 00 FF")
}

/// constructed: V-CCID-SHORTAPDU, 54 bytes. `dwFeatures` 001200BEh (short APDU, auto PPS),
/// `dwMaxCCIDMessageLength` 271, `bMaxSlotIndex` 0, `dwProtocols` 3.
pub fn ccid_short_apdu() -> Vec<u8> {
    h("36 21 10 01 00 07 03 00 00 00 FC 0D 00 00 F0 37 00 00 00 80 25 00 00 00 C2 01 00 00 FE 00 00 00
       00 00 00 00 00 00 00 00 BE 00 12 00 0F 01 00 00 FF FF 00 00 00 01")
}

/// constructed: V-ICCD-BULK, 54 bytes (the values of ICCD 1.0 Table 5.1-1).
pub fn ccid_iccd_bulk() -> Vec<u8> {
    h("36 21 10 01 00 01 02 00 00 00 FC 0D 00 00 FC 0D 00 00 00 80 25 00 00 80 25 00 00 00 FE 00 00 00
       00 00 00 00 00 00 00 00 40 08 02 00 0F 01 00 00 FF FF 00 00 00 01")
}

/// Offsets inside the 54-byte class descriptor.
pub const OFF_MAX_SLOT_INDEX: usize = 4;
pub const OFF_SYNCH_PROTOCOLS: usize = 32;
pub const OFF_FEATURES: usize = 40;
pub const OFF_MAX_MESSAGE: usize = 44;

/// constructed: the 93-byte configuration blob of usb-descriptors design section 6.3.
pub fn blob() -> Vec<u8> {
    assemble(&[
        &if_ccid(),
        &ccid_short_apdu(),
        &ep_bulk_out(),
        &ep_bulk_in(),
        &ep_int(),
    ])
}

/// A configuration header followed by `parts`, with `wTotalLength` set to the real total.
pub fn assemble(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = cfg();
    for p in parts {
        v.extend_from_slice(p);
    }
    let total = u16::try_from(v.len()).expect("fits");
    v[2..4].copy_from_slice(&total.to_le_bytes());
    v
}

/// The class descriptor with `bytes` written at `off`.
pub fn class_with(off: usize, bytes: &[u8]) -> Vec<u8> {
    let mut d = ccid_short_apdu();
    d[off..off + bytes.len()].copy_from_slice(bytes);
    d
}

/// The standard blob with a modified class descriptor.
pub fn blob_with_class(class: &[u8]) -> Vec<u8> {
    assemble(&[&if_ccid(), class, &ep_bulk_out(), &ep_bulk_in(), &ep_int()])
}

/// The standard blob with `dwFeatures` and `dwMaxCCIDMessageLength` replaced.
pub fn blob_features_max(features: u32, max_message: u32) -> Vec<u8> {
    let mut d = ccid_short_apdu();
    d[OFF_FEATURES..OFF_FEATURES + 4].copy_from_slice(&features.to_le_bytes());
    d[OFF_MAX_MESSAGE..OFF_MAX_MESSAGE + 4].copy_from_slice(&max_message.to_le_bytes());
    blob_with_class(&d)
}
