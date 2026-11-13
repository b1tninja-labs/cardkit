//! Chaining: the CLA bit and the fragmenter, checked by chunk size and by which command carries
//! the chaining bit and the Le. Vectors are `constructed`; the Table 24 vector is in
//! `sp800_73_vectors.rs`.

use apdu_core::{
    CHAINING_BIT, Command, DEFAULT_CHUNK_LEN, Error, Fragmenter, clear_chaining, is_chaining,
    set_chaining,
};

fn payload(n: usize) -> Vec<u8> {
    // The value at index i is i mod 251, so a dropped, repeated or reordered byte shows.
    (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

/// Fragments `n` bytes with Le 256 and returns `(chunk length, chaining bit, le)` per command,
/// after checking the chunks concatenate to the payload.
fn shape(n: usize, chunk: Option<usize>) -> Vec<(usize, bool, Option<u32>)> {
    let data = payload(n);
    let cmd = Command::new(0x00, 0x87, 0x07, 0x9A)
        .with_data(&data)
        .with_le(256);
    let frag = match chunk {
        None => Fragmenter::new(cmd),
        Some(c) => Fragmenter::with_chunk_len(cmd, c).unwrap(),
    };
    let expected_count = frag.len();
    let all: Vec<_> = frag.collect();
    assert_eq!(all.len(), expected_count, "size_hint is exact");
    let joined: Vec<u8> = all.iter().flat_map(|c| c.data.iter().copied()).collect();
    assert_eq!(joined, data, "chunks concatenate to the payload");
    for c in &all {
        assert_eq!((c.ins, c.p1, c.p2), (0x87, 0x07, 0x9A));
    }
    all.iter()
        .map(|c| (c.data.len(), is_chaining(c.cla), c.le))
        .collect()
}

#[test]
fn chaining_bit_is_0x10_and_the_helpers_use_it() {
    assert_eq!(CHAINING_BIT, 0x10);
    assert_eq!(set_chaining(0x00), 0x10);
    assert_eq!(set_chaining(0x0C), 0x1C);
    assert_eq!(set_chaining(0x10), 0x10);
    assert_eq!(clear_chaining(0x10), 0x00);
    assert_eq!(clear_chaining(0x1C), 0x0C);
    assert_eq!(clear_chaining(0x0C), 0x0C);
    assert!(is_chaining(0x10));
    assert!(is_chaining(0x1C));
    assert!(!is_chaining(0x00));
    assert!(!is_chaining(0x0C));
    // A neighbouring bit is not the chaining bit.
    assert!(!is_chaining(0x20));
    assert!(!is_chaining(0x08));
}

#[test]
fn zero_bytes_is_one_unchained_command() {
    assert_eq!(shape(0, None), [(0, false, Some(256))]);
}

#[test]
fn one_byte_is_one_unchained_command() {
    assert_eq!(shape(1, None), [(1, false, Some(256))]);
}

#[test]
fn exactly_255_bytes_is_one_unchained_command() {
    assert_eq!(shape(255, None), [(255, false, Some(256))]);
}

#[test]
fn payload_256_is_255_then_1() {
    assert_eq!(shape(256, None), [(255, true, None), (1, false, Some(256))]);
}

#[test]
fn payload_700_is_255_255_190() {
    assert_eq!(
        shape(700, None),
        [
            (255, true, None),
            (255, true, None),
            (190, false, Some(256))
        ]
    );
}

#[test]
fn exactly_510_bytes_has_no_empty_trailing_chunk() {
    assert_eq!(
        shape(510, None),
        [(255, true, None), (255, false, Some(256))]
    );
}

#[test]
fn chunk_length_is_configurable() {
    assert_eq!(
        shape(250, Some(100)),
        [(100, true, None), (100, true, None), (50, false, Some(256))]
    );
    assert_eq!(shape(5, Some(1)).len(), 5);
    assert_eq!(shape(5, Some(1))[4], (1, false, Some(256)));
    assert_eq!(DEFAULT_CHUNK_LEN, 255);
}

#[test]
fn chunk_length_must_be_1_to_255() {
    let cmd = Command::new(0, 0, 0, 0);
    assert_eq!(
        Fragmenter::with_chunk_len(cmd, 0).unwrap_err(),
        Error::InvalidChunkLen { len: 0 }
    );
    assert_eq!(
        Fragmenter::with_chunk_len(cmd, 256).unwrap_err(),
        Error::InvalidChunkLen { len: 256 }
    );
    assert!(Fragmenter::with_chunk_len(cmd, 255).is_ok());
    assert!(Fragmenter::with_chunk_len(cmd, 1).is_ok());
}

#[test]
fn secure_messaging_class_keeps_its_other_bits() {
    let data = payload(300);
    let cmd = Command::new(0x0C, 0x87, 0x07, 0x9A).with_data(&data);
    let clas: Vec<u8> = Fragmenter::new(cmd).map(|c| c.cla).collect();
    assert_eq!(clas, [0x1C, 0x0C]);
}

#[test]
fn a_cla_that_already_has_the_bit_is_cleared_on_the_last_command() {
    let cmd = Command::new(0x10, 0x87, 0x07, 0x9A).with_data(&[1, 2, 3]);
    let clas: Vec<u8> = Fragmenter::new(cmd).map(|c| c.cla).collect();
    assert_eq!(clas, [0x00]);
}

#[test]
fn a_command_without_le_keeps_none_on_the_last_chunk() {
    let data = payload(256);
    let cmd = Command::new(0x00, 0xDB, 0x3F, 0xFF).with_data(&data);
    let les: Vec<_> = Fragmenter::new(cmd).map(|c| c.le).collect();
    assert_eq!(les, [None, None]);
}

#[test]
fn the_iterator_ends_and_stays_ended() {
    let cmd = Command::new(0, 0, 0, 0).with_data(&[1]);
    let mut f = Fragmenter::new(cmd);
    assert!(f.next().is_some());
    assert!(f.next().is_none());
    assert!(f.next().is_none());
    assert_eq!(f.len(), 0);
}
