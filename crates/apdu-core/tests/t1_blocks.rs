//! T=1 block framing against ISO/IEC 7816-3:2006 §11.3 and §11.4.
//!
//! The standard prints no complete block with bytes (Annex A shows scenarios as figures only), so every
//! byte vector here is `constructed`: each LRC was worked out by hand from the rule in §11.3.4 and is
//! written as a literal, not computed by the code under test.

use apdu_core::Atr;
use apdu_core::t1::{
    Block, BlockError, DEFAULT_BWI, DEFAULT_CWI, DEFAULT_IFS, Edc, MAX_BLOCK_LEN_CRC,
    MAX_BLOCK_LEN_LRC, MAX_INF_LEN, Params, ParamsError, Pcb, RCode, SKind, crc16, dad, lrc, nad,
    sad,
};

// --- the protocol control byte (§11.3.2.2) -------------------------------------------------------

#[test]
fn i_block_pcb_is_ns_at_bit_7_and_m_at_bit_6() {
    // constructed from Figure 18 text: bit 8 = 0, bit 7 = N(S), bit 6 = M, bits 5..1 = 0
    let table = [
        (0x00, false, false),
        (0x40, true, false),
        (0x20, false, true),
        (0x60, true, true),
    ];
    for (byte, ns, more) in table {
        assert_eq!(
            Pcb::from_byte(byte),
            Some(Pcb::I { ns, more }),
            "{byte:02X}"
        );
        assert_eq!(Pcb::I { ns, more }.to_byte(), byte);
    }
}

#[test]
fn r_block_pcb_is_10_then_zero_then_nr_then_the_code() {
    // constructed from Figure 19 text: 0-N(R)-0000 ack, 0-N(R)-0001 EDC or parity, 0-N(R)-0010 other
    let table = [
        (0x80, false, RCode::Ack),
        (0x90, true, RCode::Ack),
        (0x81, false, RCode::EdcOrParity),
        (0x91, true, RCode::EdcOrParity),
        (0x82, false, RCode::Other),
        (0x92, true, RCode::Other),
        (0x83, false, RCode::Reserved(3)),
    ];
    for (byte, nr, code) in table {
        assert_eq!(
            Pcb::from_byte(byte),
            Some(Pcb::R { nr, code }),
            "{byte:02X}"
        );
        assert_eq!(Pcb::R { nr, code }.to_byte(), byte);
    }
}

#[test]
fn s_block_pcb_is_11_then_the_response_bit_then_the_function() {
    // constructed from Figure 20 text: 000000 RESYNCH, 000001 IFS, 000010 ABORT, 000011 WTX; bit 6 response
    let table = [
        (0xC0, SKind::Resynch, false),
        (0xE0, SKind::Resynch, true),
        (0xC1, SKind::Ifs, false),
        (0xE1, SKind::Ifs, true),
        (0xC2, SKind::Abort, false),
        (0xE2, SKind::Abort, true),
        (0xC3, SKind::Wtx, false),
        (0xE3, SKind::Wtx, true),
    ];
    for (byte, kind, response) in table {
        assert_eq!(
            Pcb::from_byte(byte),
            Some(Pcb::S { kind, response }),
            "{byte:02X}"
        );
        assert_eq!(Pcb::S { kind, response }.to_byte(), byte);
    }
}

#[test]
fn reserved_and_deprecated_pcb_encodings_are_invalid() {
    // I with a reserved bit, R with bit 6, the deprecated S `100100` (E4), S functions 4 and up
    for byte in [0x01, 0x10, 0x1F, 0xA0, 0xB0, 0xE4, 0xC4, 0xC5, 0xFF, 0xDF] {
        assert_eq!(Pcb::from_byte(byte), None, "{byte:02X}");
    }
}

#[test]
fn every_valid_pcb_byte_round_trips() {
    let mut valid = 0;
    for byte in 0..=255u8 {
        if let Some(pcb) = Pcb::from_byte(byte) {
            valid += 1;
            assert_eq!(pcb.to_byte(), byte);
        }
    }
    // counted from the rules: I 4, R 2 x 16 nibbles, S 8
    assert_eq!(valid, 4 + 32 + 8);
}

// --- NAD (§11.3.2.1) --------------------------------------------------------------------------

#[test]
fn nad_packs_sad_in_bits_1_to_3_and_dad_in_bits_5_to_7() {
    // constructed: SAD 1, DAD 2 is 0b0010_0001
    assert_eq!(nad(1, 2), 0x21);
    assert_eq!(sad(0x21), 1);
    assert_eq!(dad(0x21), 2);
    // bits 4 and 8 are ignored on reading and written as zero
    assert_eq!(sad(0x89), 1);
    assert_eq!(dad(0xA1), 2);
    assert_eq!(nad(0xFF, 0xFF), 0x77);
    assert_eq!(nad(0, 0), 0x00);
}

// --- the LRC (§11.3.4) -------------------------------------------------------------------------

#[test]
fn lrc_is_the_exclusive_or_and_a_whole_block_xors_to_zero() {
    // constructed: 00 00 04 00 A4 04 00 -> 04 ^ A4 ^ 04 = A4
    let body = [0x00, 0x00, 0x04, 0x00, 0xA4, 0x04, 0x00];
    assert_eq!(lrc(&body), 0xA4);
    let block = [0x00, 0x00, 0x04, 0x00, 0xA4, 0x04, 0x00, 0xA4];
    assert_eq!(lrc(&block), 0x00);
    assert_eq!(lrc(&[]), 0x00);
}

// --- parse and encode (§11.3.1) ----------------------------------------------------------------

#[test]
fn i_block_with_a_select_header_encodes_to_the_hand_computed_bytes() {
    // constructed: I(0,0), NAD 00, INF = 00 A4 04 00
    let inf = [0x00, 0xA4, 0x04, 0x00];
    let block = Block {
        nad: 0x00,
        pcb: Pcb::I {
            ns: false,
            more: false,
        },
        inf: &inf,
    };
    let mut out = [0u8; 16];
    let n = block.encode_into(Edc::Lrc, &mut out).unwrap();
    assert_eq!(&out[..n], [0x00, 0x00, 0x04, 0x00, 0xA4, 0x04, 0x00, 0xA4]);
    assert_eq!(Block::parse(&out[..n], Edc::Lrc).unwrap(), block);
}

#[test]
fn s_and_r_blocks_encode_to_the_hand_computed_bytes() {
    let mut out = [0u8; 8];
    // constructed: R(1), LEN 00: 90 ^ 00 = 90
    let r = Block {
        nad: 0x00,
        pcb: Pcb::R {
            nr: true,
            code: RCode::Ack,
        },
        inf: &[],
    };
    let n = r.encode_into(Edc::Lrc, &mut out).unwrap();
    assert_eq!(&out[..n], [0x00, 0x90, 0x00, 0x90]);
    // constructed: S(WTX request) INF 01: C3 ^ 01 ^ 01 = C3
    let wtx = Block {
        nad: 0x00,
        pcb: Pcb::S {
            kind: SKind::Wtx,
            response: false,
        },
        inf: &[0x01],
    };
    let n = wtx.encode_into(Edc::Lrc, &mut out).unwrap();
    assert_eq!(&out[..n], [0x00, 0xC3, 0x01, 0x01, 0xC3]);
    // constructed: S(IFS request) IFS FE: C1 ^ 01 ^ FE = 3E
    let ifs = Block {
        nad: 0x00,
        pcb: Pcb::S {
            kind: SKind::Ifs,
            response: false,
        },
        inf: &[0xFE],
    };
    let n = ifs.encode_into(Edc::Lrc, &mut out).unwrap();
    assert_eq!(&out[..n], [0x00, 0xC1, 0x01, 0xFE, 0x3E]);
}

#[test]
fn parse_rejects_each_broken_block_with_its_own_error() {
    fn p(b: &[u8]) -> Result<Block<'_>, BlockError> {
        Block::parse(b, Edc::Lrc)
    }
    assert_eq!(p(&[0x00, 0x00, 0x00]), Err(BlockError::TooShort { len: 3 }));
    assert_eq!(p(&[]), Err(BlockError::TooShort { len: 0 }));
    // LEN FF
    assert_eq!(p(&[0x00, 0x00, 0xFF, 0xFF]), Err(BlockError::ReservedLen));
    // LEN 02 but one information byte
    assert_eq!(
        p(&[0x00, 0x00, 0x02, 0xAA, 0xA8]),
        Err(BlockError::BadLength {
            declared: 2,
            available: 1
        })
    );
    // LEN 00 but one extra byte
    assert_eq!(
        p(&[0x00, 0x00, 0x00, 0xAA, 0xAA]),
        Err(BlockError::BadLength {
            declared: 0,
            available: 1
        })
    );
    // wrong LRC: 00 00 00 needs 00
    assert_eq!(
        p(&[0x00, 0x00, 0x00, 0x01]),
        Err(BlockError::BadEdc {
            expected: 0x00,
            found: 0x01
        })
    );
    // NAD FF with a right LRC (FF ^ 00 ^ 00 = FF)
    assert_eq!(p(&[0xFF, 0x00, 0x00, 0xFF]), Err(BlockError::InvalidNad));
    // PCB 01 (reserved bit) with a right LRC
    assert_eq!(
        p(&[0x00, 0x01, 0x00, 0x01]),
        Err(BlockError::InvalidPcb(0x01))
    );
    // R-block with an information byte: 80 ^ 01 ^ 00 = 81
    assert_eq!(p(&[0x00, 0x80, 0x01, 0x00, 0x81]), Err(BlockError::BadInf));
    // S(WTX) without its byte
    assert_eq!(p(&[0x00, 0xC3, 0x00, 0xC3]), Err(BlockError::BadInf));
    // S(RESYNCH request) with a byte: C0 ^ 01 ^ 05 = C4
    assert_eq!(p(&[0x00, 0xC0, 0x01, 0x05, 0xC4]), Err(BlockError::BadInf));
    // S(IFS) with two bytes: C1 ^ 02 ^ 20 ^ 20 = C3
    assert_eq!(
        p(&[0x00, 0xC1, 0x02, 0x20, 0x20, 0xC3]),
        Err(BlockError::BadInf)
    );
}

#[test]
fn a_corrupted_pcb_reads_as_an_lrc_error_not_an_unknown_encoding() {
    // I(0,0) with LRC computed for PCB 00; flipping PCB to 01 breaks the LRC first
    let good = [0x00, 0x00, 0x01, 0x55, 0x54];
    assert!(Block::parse(&good, Edc::Lrc).is_ok());
    let bad = [0x00, 0x01, 0x01, 0x55, 0x54];
    assert!(matches!(
        Block::parse(&bad, Edc::Lrc),
        Err(BlockError::BadEdc { .. })
    ));
}

#[test]
fn the_largest_block_is_254_bytes_of_information_in_258() {
    let inf = [0x5A; MAX_INF_LEN];
    let block = Block {
        nad: 0x00,
        pcb: Pcb::I {
            ns: true,
            more: true,
        },
        inf: &inf,
    };
    let mut out = [0u8; MAX_BLOCK_LEN_LRC];
    let n = block.encode_into(Edc::Lrc, &mut out).unwrap();
    assert_eq!(n, 258);
    assert_eq!(out[2], 0xFE);
    assert_eq!(Block::parse(&out[..n], Edc::Lrc).unwrap(), block);

    let too_long = [0u8; 255];
    let big = Block {
        inf: &too_long,
        ..block
    };
    assert_eq!(
        big.encode_into(Edc::Lrc, &mut [0u8; 300]),
        Err(BlockError::InfTooLong { len: 255 })
    );
}

#[test]
fn encode_into_a_small_buffer_writes_nothing() {
    let block = Block {
        nad: 0x00,
        pcb: Pcb::I {
            ns: false,
            more: false,
        },
        inf: &[1, 2, 3],
    };
    let mut out = [0xEE; 6];
    assert_eq!(
        block.encode_into(Edc::Lrc, &mut out),
        Err(BlockError::BufferTooSmall {
            needed: 7,
            available: 6
        })
    );
    assert_eq!(out, [0xEE; 6]);
}

#[test]
fn encode_refuses_nad_ff_and_information_that_does_not_fit_the_type() {
    let mut out = [0u8; 8];
    let i = Pcb::I {
        ns: false,
        more: false,
    };
    assert_eq!(
        Block {
            nad: 0xFF,
            pcb: i,
            inf: &[]
        }
        .encode_into(Edc::Lrc, &mut out),
        Err(BlockError::InvalidNad)
    );
    let r = Pcb::R {
        nr: false,
        code: RCode::Ack,
    };
    assert_eq!(
        Block {
            nad: 0,
            pcb: r,
            inf: &[1]
        }
        .encode_into(Edc::Lrc, &mut out),
        Err(BlockError::BadInf)
    );
}

// --- the CRC epilogue (§11.3.4, ISO/IEC 13239:2002 §4.2.5.2) ------------------------------------
//
// The standards print no CRC example. The reference below is written from the algebra of 13239 §4.2.5.2 and
// Annex A (polynomial long division on a vector of bits, first bit transmitted is the highest degree), a
// different structure from the table-driven register in the crate, and the literals that follow were
// computed by a third, separate bitwise script. All are `constructed`. The one value the standard does print,
// the receiver's remainder `0001 1101 0000 1111`, is checked against the reference.

/// The terms of the generator polynomial `x^16 + x^12 + x^5 + 1`, as printed in 13239 §4.2.5.2.
const EXPONENTS: [usize; 4] = [16, 12, 5, 0];

/// Octets as the bit stream of 13239 §4.4.1: low-order bit of each octet first.
fn bit_stream(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .flat_map(|b| (0..8).map(move |i| (b >> i) & 1))
        .collect()
}

/// Remainder (x^15 first) of `bits` (highest degree first, at least 16 long) divided modulo 2 by the
/// generator polynomial.
fn remainder(mut bits: Vec<u8>) -> Vec<u8> {
    let poly: Vec<u8> = (0..=16)
        .map(|i| u8::from(EXPONENTS.contains(&(16 - i))))
        .collect();
    for i in 0..bits.len() - 16 {
        if bits[i] == 1 {
            for (j, p) in poly.iter().enumerate() {
                bits[i + j] ^= p;
            }
        }
    }
    bits.split_off(bits.len() - 16)
}

/// `x^16 * stream(x) + x^n * (x^15 + ... + 1)` as a bit vector: 16 zeros appended, the top 16 bits inverted.
fn dividend(stream: &[u8]) -> Vec<u8> {
    let mut v = stream.to_vec();
    v.extend([0; 16]);
    for bit in &mut v[..16] {
        *bit ^= 1;
    }
    v
}

/// The two FCS bytes as they go on the line: ones complement of the remainder, x^15 first, each octet filled
/// from its low-order bit.
fn model_fcs(message: &[u8]) -> [u8; 2] {
    let fcs: Vec<u8> = remainder(dividend(&bit_stream(message)))
        .iter()
        .map(|b| 1 - b)
        .collect();
    let byte = |chunk: &[u8]| chunk.iter().enumerate().fold(0u8, |a, (i, b)| a | (b << i));
    [byte(&fcs[..8]), byte(&fcs[8..])]
}

const CRC_MESSAGES: [&[u8]; 6] = [
    &[],
    &[0x00],
    &[0x00, 0x00, 0x00],
    &[0x00, 0xA4, 0x04, 0x00, 0xA4, 0x04, 0x00],
    &[0x12, 0x34],
    &[0xFF; 40],
];

#[test]
fn crc16_follows_the_division_of_13239_clause_4_2_5_2() {
    for m in CRC_MESSAGES {
        assert_eq!(crc16(m).to_le_bytes(), model_fcs(m), "{m:02X?}");
    }
}

#[test]
fn crc16_of_known_inputs_is_the_value_computed_by_the_independent_script() {
    // constructed; the empty message is also worked by hand: the remainder is x^15 + ... + 1 itself (degree
    // below 16), its complement is 0000
    assert_eq!(crc16(&[]), 0x0000);
    assert_eq!(crc16(&[0x00]).to_le_bytes(), [0x78, 0xF0]);
    assert_eq!(crc16(&[0x00, 0x00, 0x00]).to_le_bytes(), [0xCC, 0xC6]);
    assert_eq!(
        crc16(&[0x00, 0xA4, 0x04, 0x00, 0xA4, 0x04, 0x00]).to_le_bytes(),
        [0xD8, 0x3A]
    );
    assert_eq!(crc16(&[0x12, 0x34]).to_le_bytes(), [0xC1, 0xDE]);
}

#[test]
fn a_message_followed_by_its_fcs_leaves_the_standards_remainder() {
    // 13239 §4.2.5.2: "0001 1101 0000 1111 (x15 through x0, respectively)" in the absence of errors
    for m in CRC_MESSAGES {
        let mut whole = m.to_vec();
        whole.extend(crc16(m).to_le_bytes());
        assert_eq!(
            remainder(dividend(&bit_stream(&whole))),
            [0, 0, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0, 1, 1, 1, 1],
            "{m:02X?}"
        );
    }
}

#[test]
fn a_crc_block_is_the_body_then_the_fcs_low_byte_first() {
    // constructed: I(0,0), INF 00 A4 04 00 -> NAD 00, PCB 00, LEN 04
    let inf = [0x00, 0xA4, 0x04, 0x00];
    let block = Block {
        nad: 0,
        pcb: Pcb::I {
            ns: false,
            more: false,
        },
        inf: &inf,
    };
    let mut out = [0u8; 16];
    let n = block.encode_into(Edc::Crc, &mut out).unwrap();
    assert_eq!(n, 9);
    assert_eq!(block.encoded_len(Edc::Crc), 9);
    assert_eq!(&out[..7], &[0x00, 0x00, 0x04, 0x00, 0xA4, 0x04, 0x00]);
    assert_eq!(&out[7..9], &model_fcs(&out[..7]));
    assert_eq!(&out[7..9], &[0xB6, 0xAA]); // the independent script
    assert_eq!(Block::parse(&out[..n], Edc::Crc), Ok(block));
}

#[test]
fn every_single_bit_error_in_a_crc_block_is_refused() {
    let inf: Vec<u8> = (0..20).collect();
    let block = Block {
        nad: 0x21,
        pcb: Pcb::I {
            ns: true,
            more: true,
        },
        inf: &inf,
    };
    let mut out = [0u8; MAX_BLOCK_LEN_CRC];
    let n = block.encode_into(Edc::Crc, &mut out).unwrap();
    for bit in 0..n * 8 {
        let mut bad = out[..n].to_vec();
        bad[bit / 8] ^= 1 << (bit % 8);
        assert!(Block::parse(&bad, Edc::Crc).is_err(), "bit {bit}");
    }
}

#[test]
fn a_wrong_crc_reports_both_values_and_swapped_bytes_are_wrong() {
    // constructed: body 00 00 00 (the script's value is asserted below)
    let body = [0x00, 0x00, 0x00];
    let [lo, hi] = crc16(&body).to_le_bytes();
    assert_eq!([lo, hi], [0xCC, 0xC6]);
    let good = [0x00, 0x00, 0x00, lo, hi];
    assert!(Block::parse(&good, Edc::Crc).is_ok());
    let swapped = [0x00, 0x00, 0x00, hi, lo];
    assert_eq!(
        Block::parse(&swapped, Edc::Crc),
        Err(BlockError::BadEdc {
            expected: 0xC6CC,
            found: 0xCCC6
        })
    );
    // an LRC-sized epilogue is not a CRC
    assert!(Block::parse(&[0x00, 0x00, 0x00, 0x00], Edc::Crc).is_err());
}

#[test]
fn the_largest_crc_block_is_259_bytes() {
    let inf = [0xA5; MAX_INF_LEN];
    let block = Block {
        nad: 0,
        pcb: Pcb::I {
            ns: false,
            more: false,
        },
        inf: &inf,
    };
    let mut out = [0u8; MAX_BLOCK_LEN_CRC];
    assert_eq!(block.encode_into(Edc::Crc, &mut out), Ok(259));
    assert_eq!(MAX_BLOCK_LEN_CRC, 259);
    assert_eq!(
        block.encode_into(Edc::Crc, &mut [0u8; 258]),
        Err(BlockError::BufferTooSmall {
            needed: 259,
            available: 258
        })
    );
    assert_eq!(Block::parse(&out, Edc::Crc), Ok(block));
}

#[test]
fn epilogue_lengths_are_one_for_the_lrc_and_two_for_the_crc() {
    assert_eq!(Edc::Crc.len(), 2);
    assert_eq!(Edc::Lrc.len(), 1);
}

// --- parameters from TA3 TB3 TC3 (§11.4) --------------------------------------------------------

/// An Answer-to-Reset `3B 80 <TD1> ...` assembled from the interface bytes after `T0`, with `TCK`
/// appended. `constructed`: the standard prints no complete Answer-to-Reset.
fn atr_bytes(after_t0: &[u8]) -> ([u8; 16], usize) {
    let mut v = [0u8; 16];
    v[0] = 0x3B;
    v[1] = 0x80; // T0: TD1 present, no historical bytes
    v[2..2 + after_t0.len()].copy_from_slice(after_t0);
    let end = 2 + after_t0.len();
    v[end] = lrc(&v[1..end]);
    (v, end + 1)
}

#[test]
fn ta3_tb3_tc3_set_ifsc_bwi_cwi_and_the_crc_bit() {
    // TD1 = 80 (T=0, TD2 follows), TD2 = 71 (T=1, TA3 TB3 TC3 follow), TA3 = FE, TB3 = 95, TC3 = 01
    let (v, n) = atr_bytes(&[0x80, 0x71, 0xFE, 0x95, 0x01]);
    let atr = Atr::parse(&v[..n]).unwrap();
    let p = Params::from_atr(&atr).unwrap().unwrap();
    assert_eq!(
        p,
        Params {
            ifsc: 254,
            bwi: 9,
            cwi: 5,
            edc: Edc::Crc
        }
    );
    // the same bytes with TC3 = 00: LRC
    let (v, n) = atr_bytes(&[0x80, 0x71, 0x20, 0x44, 0x00]);
    let atr = Atr::parse(&v[..n]).unwrap();
    let p = Params::from_atr(&atr).unwrap().unwrap();
    assert_eq!(
        p,
        Params {
            ifsc: 0x20,
            bwi: 4,
            cwi: 4,
            edc: Edc::Lrc
        }
    );
}

#[test]
fn bwi_is_the_high_nibble_and_cwi_the_low_nibble_of_tb3() {
    // only TB3 offered: TD2 = 21 (T=1, TB3 only: bit 6 is TB)
    let (v, n) = atr_bytes(&[0x80, 0x21, 0x37]);
    let atr = Atr::parse(&v[..n]).unwrap();
    let p = Params::from_atr(&atr).unwrap().unwrap();
    assert_eq!((p.bwi, p.cwi), (3, 7));
    assert_eq!(p.ifsc, DEFAULT_IFS);
    assert_eq!(p.edc, Edc::Lrc);
}

#[test]
fn t1_offered_without_the_bytes_takes_the_defaults() {
    // TD1 = 01: T=1, nothing after it
    let (v, n) = atr_bytes(&[0x01]);
    let atr = Atr::parse(&v[..n]).unwrap();
    assert_eq!(Params::from_atr(&atr), Ok(Some(Params::DEFAULT)));
    assert_eq!(Params::DEFAULT.ifsc, 32);
    assert_eq!(Params::DEFAULT.bwi, DEFAULT_BWI);
    assert_eq!(Params::DEFAULT.cwi, DEFAULT_CWI);
    assert_eq!(DEFAULT_BWI, 4);
    assert_eq!(DEFAULT_CWI, 13);
}

#[test]
fn an_atr_that_does_not_offer_t1_gives_none() {
    let atr = Atr::parse(&[0x3B, 0x00]).unwrap();
    assert_eq!(Params::from_atr(&atr), Ok(None));
}

#[test]
fn reserved_parameter_values_are_refused() {
    assert_eq!(
        Params::from_bytes(Some(0x00), None, None),
        Err(ParamsError::ReservedIfsc(0x00))
    );
    assert_eq!(
        Params::from_bytes(Some(0xFF), None, None),
        Err(ParamsError::ReservedIfsc(0xFF))
    );
    assert_eq!(
        Params::from_bytes(None, Some(0xA0), None),
        Err(ParamsError::ReservedBwi(0xA))
    );
    assert_eq!(
        Params::from_bytes(None, Some(0xF3), None),
        Err(ParamsError::ReservedBwi(0xF))
    );
    assert_eq!(
        Params::from_bytes(None, Some(0x90), None).map(|p| p.bwi),
        Ok(9)
    );
    assert_eq!(
        Params::from_bytes(None, None, Some(0x02)),
        Err(ParamsError::ReservedTcBits(0x02))
    );
    assert_eq!(
        Params::from_bytes(Some(0x01), None, None).map(|p| p.ifsc),
        Ok(1)
    );
    assert_eq!(
        Params::from_bytes(Some(0xFE), None, None).map(|p| p.ifsc),
        Ok(254)
    );
}

#[test]
fn cwt_is_11_plus_two_to_the_cwi() {
    // §11.4.3: "the minimum value is CWT = 12 etu" (CWI 0); default CWI 13
    let mut p = Params::DEFAULT;
    p.cwi = 0;
    assert_eq!(p.cwt_etu(), 12);
    p.cwi = 1;
    assert_eq!(p.cwt_etu(), 13);
    assert_eq!(Params::DEFAULT.cwt_etu(), 11 + 8192);
}
