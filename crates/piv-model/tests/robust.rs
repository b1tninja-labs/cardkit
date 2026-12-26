//! Deterministic pseudo-random bytes into the few decoders of the model: tags, `CertInfo` and the PIN
//! padding. No new dependency. Checked: no panic, and what is accepted comes back as it went in.

use piv_model::{CertInfo, DataObject, ObjectTag, pad_pin};

#[test]
fn arbitrary_bytes_are_refused_or_come_back_as_they_went_in() {
    // xorshift64*
    let mut state = 0x0800_0073_0005_u64;
    let mut next = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_be_bytes()
    };
    let (mut tags, mut objects, mut infos, mut pins) = (0, 0, 0, 0);
    for _ in 0..200_000 {
        let r = next();
        let n = usize::from(r[0] % 11);
        let mut bytes: Vec<u8> = (0..n).map(|_| next()[0]).collect();
        // near the tags and digits that are accepted, some of the time
        if r[1] & 1 == 0 {
            if n == 3 {
                bytes[0] = 0x5F;
                bytes[1] = 0xC1;
                bytes[2] %= 0x30;
            } else {
                for b in &mut bytes {
                    *b = if r[2] & 1 == 0 {
                        b'0' + *b % 11
                    } else {
                        *b & 1
                    };
                }
            }
        }
        if let Some(tag) = ObjectTag::from_bytes(&bytes) {
            assert_eq!(tag.as_bytes(), bytes);
            tags += 1;
        }
        if let Some(object) = DataObject::from_tag(&bytes) {
            assert_eq!(object.tag().as_bytes(), bytes);
            objects += 1;
        }
        if let Ok(info) = CertInfo::from_value(&bytes) {
            assert_eq!([info.byte()], bytes[..]);
            infos += 1;
        }
        if let Ok(padded) = pad_pin(&bytes) {
            assert_eq!(padded[..n], bytes[..]);
            assert!(padded[n..].iter().all(|&b| b == 0xFF));
            pins += 1;
        }
    }
    assert!(
        tags > 1000 && objects > 1000 && infos > 1000 && pins > 1000,
        "{tags} {objects} {infos} {pins}"
    );
}
