//! Helpers shared by the integration tests. Public API only.
#![allow(dead_code)]

use ccid_usb::proto::{Command, Error, Interrupt, Limits, Response};

pub fn lim() -> Limits {
    Limits::default()
}

/// Parse, compare, re-encode byte for byte, and check the framing properties of the vector:
/// every proper prefix is `Truncated`, one extra byte is `TrailingBytes`.
pub fn check_command(bytes: &[u8], expected: &Command<'_>) {
    let parsed = Command::parse(bytes, &lim()).expect("vector must parse");
    assert_eq!(&parsed, expected, "parsed value");
    assert_eq!(expected.encoded_len(), bytes.len(), "encoded_len");
    let mut buf = vec![0xEEu8; bytes.len() + 8];
    let n = expected.encode_into(&mut buf).expect("vector must encode");
    assert_eq!(&buf[..n], bytes, "wire form");
    // the encoder must not write past what it reports
    assert!(
        buf[n..].iter().all(|&b| b == 0xEE),
        "encoder wrote past its length"
    );
    for cut in 0..bytes.len() {
        assert!(
            matches!(
                Command::parse(&bytes[..cut], &lim()),
                Err(Error::Truncated { .. })
            ),
            "prefix of {cut} bytes"
        );
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert_eq!(
        Command::parse(&longer, &lim()),
        Err(Error::TrailingBytes { extra: 1 })
    );
}

pub fn check_response(bytes: &[u8], expected: &Response<'_>) {
    let parsed = Response::parse(bytes, &lim()).expect("vector must parse");
    assert_eq!(&parsed, expected, "parsed value");
    assert_eq!(expected.encoded_len(), bytes.len(), "encoded_len");
    let mut buf = vec![0xEEu8; bytes.len() + 8];
    let n = expected.encode_into(&mut buf).expect("vector must encode");
    assert_eq!(&buf[..n], bytes, "wire form");
    assert!(
        buf[n..].iter().all(|&b| b == 0xEE),
        "encoder wrote past its length"
    );
    for cut in 0..bytes.len() {
        assert!(
            matches!(
                Response::parse(&bytes[..cut], &lim()),
                Err(Error::Truncated { .. })
            ),
            "prefix of {cut} bytes"
        );
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert_eq!(
        Response::parse(&longer, &lim()),
        Err(Error::TrailingBytes { extra: 1 })
    );
}

pub fn check_interrupt(bytes: &[u8], expected: &Interrupt<'_>) {
    let parsed = Interrupt::parse(bytes).expect("vector must parse");
    assert_eq!(&parsed, expected, "parsed value");
    let mut buf = vec![0xEEu8; bytes.len() + 4];
    let n = expected.encode_into(&mut buf).expect("vector must encode");
    assert_eq!(&buf[..n], bytes, "wire form");
}
