//! `AtrSpec`, the writer of an Answer-to-Reset (ISO/IEC 7816-3:2006 §8), checked against `Atr::parse` and against
//! bytes worked by hand from §8.2. Every vector here is `constructed`; the standard shows no Answer-to-Reset.

use apdu_core::{Atr, AtrGroup, AtrSpec, AtrWriteError, FiDiError, MAX_ATR_LEN};

fn write(spec: &AtrSpec<'_>) -> Result<Vec<u8>, AtrWriteError> {
    let mut out = [0xEE; MAX_ATR_LEN];
    let n = spec.encode_into(&mut out)?;
    Ok(out[..n].to_vec())
}

fn group(t: u8, ta: Option<u8>, tb: Option<u8>, tc: Option<u8>) -> AtrGroup {
    AtrGroup { t, ta, tb, tc }
}

#[test]
fn the_default_is_3b_00_without_tck() {
    assert_eq!(write(&AtrSpec::DEFAULT).unwrap(), [0x3B, 0x00]);
}

#[test]
fn the_td_chain_and_tck_are_computed() {
    // constructed: T0 80; TD1 81 (TD2 follows, T=1); TD2 31 (TA3 TB3, T=1); TA3 FE; TB3 45; TCK.
    let t1 = [group(1, Some(0xFE), Some(0x45), None)];
    let spec = AtrSpec {
        first_protocol: Some(1),
        groups: &t1,
        ..AtrSpec::DEFAULT
    };
    let tck = 0x80 ^ 0x81 ^ 0x31 ^ 0xFE ^ 0x45;
    assert_eq!(
        write(&spec).unwrap(),
        [0x3B, 0x80, 0x81, 0x31, 0xFE, 0x45, tck]
    );
    // constructed: every global byte and two historical bytes. T0 D2: TA1 TC1 TD1, K = 2; TD1 D0: TA2 TC2 TD2,
    // T=0; TD2 1F: TA3, T=15.
    let t15 = [group(15, Some(0xC7), None, None)];
    let spec = AtrSpec {
        ts: 0x3F,
        ta1: Some(0x96),
        tc1: Some(0x02),
        first_protocol: Some(0),
        ta2: Some(0x80),
        tc2: Some(0x0A),
        groups: &t15,
        historical: &[0x80, 0x31],
    };
    let body = [0xD2, 0x96, 0x02, 0xD0, 0x80, 0x0A, 0x1F, 0xC7, 0x80, 0x31];
    let mut want = vec![0x3F];
    want.extend_from_slice(&body);
    want.push(body.iter().fold(0, |a, b| a ^ b));
    assert_eq!(write(&spec).unwrap(), want);
}

#[test]
fn tck_is_written_exactly_when_a_type_other_than_0_is_indicated() {
    let t0_only = AtrSpec {
        first_protocol: Some(0),
        ..AtrSpec::DEFAULT
    };
    assert_eq!(write(&t0_only).unwrap(), [0x3B, 0x80, 0x00]);
    let t1_only = AtrSpec {
        first_protocol: Some(1),
        ..AtrSpec::DEFAULT
    };
    assert_eq!(write(&t1_only).unwrap(), [0x3B, 0x80, 0x01, 0x81]);
    let both = [group(1, None, None, None)];
    let both = AtrSpec {
        first_protocol: Some(0),
        groups: &both,
        ..AtrSpec::DEFAULT
    };
    assert_eq!(write(&both).unwrap(), [0x3B, 0x80, 0x80, 0x01, 0x01]);
}

/// A small deterministic generator (xorshift), so a failure repeats.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn byte(&mut self) -> u8 {
        u8::try_from(self.below(256)).unwrap()
    }

    fn some(&mut self, value: u8) -> Option<u8> {
        (self.below(2) == 0).then_some(value)
    }
}

#[test]
// `ta1`, `tc1` and `tc2` are the standard's names.
#[allow(clippy::similar_names)]
fn what_is_written_parses_back_to_what_was_said() {
    let mut rng = Rng(0x7816_0003);
    let mut written = 0;
    for _ in 0..20_000 {
        let first_protocol = (rng.below(5) != 0).then(|| u8::try_from(rng.below(3)).unwrap());
        let mut types: Vec<u8> = (0..rng.below(4))
            .map(|_| [0, 1, 2, 14][usize::try_from(rng.below(4)).unwrap()])
            .filter(|&t| t >= first_protocol.unwrap_or(0))
            .collect();
        types.sort_unstable();
        let mut groups: Vec<AtrGroup> = types
            .iter()
            .map(|&t| {
                let (a, b, c) = (rng.byte(), rng.byte(), rng.byte());
                group(t, rng.some(a), rng.some(b), rng.some(c))
            })
            .collect();
        if rng.below(3) == 0 {
            groups.push(group(15, rng.some(0x47), rng.some(0x80), None));
        }
        if first_protocol.is_none() {
            groups.clear();
        }
        let historical: Vec<u8> = (0..rng.below(16)).map(|_| rng.byte()).collect();
        let ta1 = [None, Some(0x11), Some(0x13), Some(0x96), Some(0xD9)];
        let tc1 = rng.byte();
        let ta2 = first_protocol.and_then(|t| rng.some(0x80 | t));
        let tc2 = first_protocol.and_then(|_| rng.some(0x0A));
        let spec = AtrSpec {
            ts: if rng.below(2) == 0 { 0x3B } else { 0x3F },
            ta1: ta1[usize::try_from(rng.below(5)).unwrap()],
            tc1: rng.some(tc1),
            first_protocol,
            ta2,
            tc2,
            groups: &groups,
            historical: &historical,
        };
        let bytes = match write(&spec) {
            Ok(bytes) => bytes,
            Err(AtrWriteError::TooLong) => continue,
            Err(e) => panic!("{spec:?}: {e}"),
        };
        written += 1;
        let atr = Atr::parse(&bytes).unwrap_or_else(|e| panic!("{bytes:02X?}: {e}"));
        assert_eq!(atr.ts(), spec.ts);
        assert_eq!(atr.historical_bytes(), spec.historical);
        assert_eq!(atr.first_protocol(), first_protocol.unwrap_or(0));
        // `Atr::groups` does not list a last group that has no byte.
        let count = first_protocol.map_or(1, |_| 2 + groups.len());
        assert!(atr.groups().len() <= count, "{bytes:02X?}");
        let got = |i: usize| atr.groups().get(i).copied().unwrap_or_default();
        assert_eq!(
            (got(0).ta, got(0).tb, got(0).tc),
            (spec.ta1, None, spec.tc1)
        );
        assert_eq!(got(0).td_type(), first_protocol);
        if first_protocol.is_some() {
            assert_eq!(
                (got(1).ta, got(1).tb, got(1).tc),
                (spec.ta2, None, spec.tc2)
            );
            for (i, g) in groups.iter().enumerate() {
                assert_eq!(got(i + 1).td_type(), Some(g.t), "{bytes:02X?}");
                let p = got(i + 2);
                assert_eq!((p.ta, p.tb, p.tc), (g.ta, g.tb, g.tc), "{bytes:02X?}");
            }
        }
    }
    assert!(written > 15_000, "{written}");
}

/// A spec with `TD1`, so that the later bytes can be given.
const BASE: AtrSpec<'static> = AtrSpec {
    first_protocol: Some(0),
    ..AtrSpec::DEFAULT
};

const EMPTY: AtrGroup = AtrGroup {
    t: 0,
    ta: None,
    tb: None,
    tc: None,
};

const fn t15(ta: Option<u8>, tb: Option<u8>, tc: Option<u8>) -> AtrGroup {
    AtrGroup { t: 15, ta, tb, tc }
}

fn refused(cases: &[(AtrSpec<'_>, AtrWriteError)]) {
    for &(spec, want) in cases {
        let mut out = [0xEE; MAX_ATR_LEN];
        assert_eq!(spec.encode_into(&mut out), Err(want), "{spec:?}");
        assert_eq!(out, [0xEE; MAX_ATR_LEN]);
    }
}

#[test]
fn a_structure_that_cannot_be_encoded_is_refused_and_nothing_is_written() {
    refused(&[
        (
            AtrSpec { ts: 0x3C, ..BASE },
            AtrWriteError::BadInitialByte { ts: 0x3C },
        ),
        (
            AtrSpec {
                historical: &[0; 16],
                ..BASE
            },
            AtrWriteError::HistoricalTooLong { len: 16 },
        ),
        (
            AtrSpec {
                first_protocol: Some(16),
                ..BASE
            },
            AtrWriteError::InvalidType { t: 16 },
        ),
        (
            AtrSpec {
                groups: &[AtrGroup { t: 16, ..EMPTY }],
                ..BASE
            },
            AtrWriteError::InvalidType { t: 16 },
        ),
        (
            AtrSpec {
                first_protocol: Some(15),
                ..BASE
            },
            AtrWriteError::Type15InTd1,
        ),
        (
            AtrSpec {
                groups: &[AtrGroup { t: 2, ..EMPTY }, AtrGroup { t: 1, ..EMPTY }],
                ..BASE
            },
            AtrWriteError::ProtocolOrder,
        ),
        (
            AtrSpec {
                ta2: Some(0),
                ..AtrSpec::DEFAULT
            },
            AtrWriteError::NoFirstProtocol,
        ),
        (
            AtrSpec {
                tc2: Some(10),
                ..AtrSpec::DEFAULT
            },
            AtrWriteError::NoFirstProtocol,
        ),
        (
            AtrSpec {
                groups: &[EMPTY],
                ..AtrSpec::DEFAULT
            },
            AtrWriteError::NoFirstProtocol,
        ),
    ]);
}

/// T=0 after T=1 is as much out of order as any other descent.
#[test]
fn t0_after_t1_is_out_of_order() {
    refused(&[
        (
            AtrSpec {
                first_protocol: Some(1),
                groups: &[EMPTY],
                ..BASE
            },
            AtrWriteError::ProtocolOrder,
        ),
        (
            AtrSpec {
                groups: &[AtrGroup { t: 1, ..EMPTY }, EMPTY],
                ..BASE
            },
            AtrWriteError::ProtocolOrder,
        ),
    ]);
}

#[test]
fn a_ta2_naming_t15_is_refused_and_one_naming_a_type_not_offered_is_written() {
    for ta2 in [0x0F, 0x8F, 0x1F] {
        let spec = AtrSpec {
            ta2: Some(ta2),
            ..BASE
        };
        refused(&[(spec, AtrWriteError::Ta2Type15 { ta2 })]);
    }
    // No clause says the type of TA2 is one the TD bytes offer. constructed: T=0 offered, TA2 names T=1.
    let spec = AtrSpec {
        ta2: Some(0x01),
        ..BASE
    };
    assert_eq!(write(&spec).unwrap(), [0x3B, 0x80, 0x10, 0x01]);
}

/// After T=15 only the first `TA` and the first `TB` are defined; a `TB` with bit 8 clear is reserved unless `00`.
#[test]
fn every_undefined_byte_after_t15_is_refused() {
    let first = t15(Some(0x01), Some(0x81), None);
    let again_b = [first, t15(None, Some(0x81), None)];
    let with_tc_again = [first, t15(None, None, Some(0x00))];
    for groups in [&again_b, &with_tc_again] {
        let spec = AtrSpec { groups, ..BASE };
        refused(&[(spec, AtrWriteError::ReservedGlobalByte)]);
    }
    for tb in [0x40, 0x7F] {
        let groups = [t15(None, Some(tb), None)];
        let spec = AtrSpec {
            groups: &groups,
            ..BASE
        };
        refused(&[(spec, AtrWriteError::ReservedSpu { tb })]);
    }
}

#[test]
fn a_reserved_value_of_a_global_byte_is_refused() {
    refused(&[
        (
            AtrSpec {
                ta1: Some(0x71),
                ..BASE
            },
            AtrWriteError::ReservedTa1(FiDiError::ReservedFi { bits: 7 }),
        ),
        (
            AtrSpec {
                ta2: Some(0x20),
                ..BASE
            },
            AtrWriteError::ReservedTa2 { ta2: 0x20 },
        ),
        (
            AtrSpec {
                ta2: Some(0x40),
                ..BASE
            },
            AtrWriteError::ReservedTa2 { ta2: 0x40 },
        ),
        (
            AtrSpec {
                tc2: Some(0),
                ..BASE
            },
            AtrWriteError::ReservedTc2,
        ),
        (
            AtrSpec {
                groups: &[t15(Some(0x05), None, None)],
                ..BASE
            },
            AtrWriteError::ReservedClasses { ta: 0x05 },
        ),
        (
            AtrSpec {
                groups: &[t15(None, Some(0x01), None)],
                ..BASE
            },
            AtrWriteError::ReservedSpu { tb: 0x01 },
        ),
        (
            AtrSpec {
                groups: &[t15(None, None, Some(0x00))],
                ..BASE
            },
            AtrWriteError::ReservedGlobalByte,
        ),
        (
            AtrSpec {
                groups: &[t15(None, None, None), t15(Some(0x01), None, None)],
                ..BASE
            },
            AtrWriteError::ReservedGlobalByte,
        ),
    ]);
}

#[test]
fn the_length_limit_and_the_buffer_are_enforced() {
    // constructed: TS, T0, TD1, then one TD for each group, K = 0 and TCK: 4 + n bytes.
    let many = [group(1, None, None, None); 30];
    let spec = |n| AtrSpec {
        first_protocol: Some(1),
        groups: &many[..n],
        ..AtrSpec::DEFAULT
    };
    let longest = write(&spec(29)).unwrap();
    assert_eq!(longest.len(), MAX_ATR_LEN);
    // The 31st group is empty and `Atr::groups` does not list it.
    assert_eq!(Atr::parse(&longest).unwrap().groups().len(), 30);
    assert_eq!(write(&spec(30)), Err(AtrWriteError::TooLong));

    let mut out = [0xEE; 3];
    assert_eq!(
        spec(0).encode_into(&mut out),
        Err(AtrWriteError::BufferTooSmall {
            needed: 4,
            available: 3
        })
    );
    assert_eq!(out, [0xEE; 3]);
}
