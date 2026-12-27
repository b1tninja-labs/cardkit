//! Deterministic pseudo-random bytes into the decoders of the model: tags, `CertInfo`, the PIN padding
//! and the three templates. No new dependency. Checked: no panic, and what is accepted comes back as it
//! went in (a template: what is written from it reads as the same thing).

use piv_model::{
    Algorithms, ApplicationProperties, CertInfo, ControlReference, DataObject,
    DynamicAuthentication, MechanismId, ObjectTag, PublicKey, pad_pin,
};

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

/// Damages a valid encoding, or makes bytes out of nothing but the tags and small lengths of the templates.
fn damage(seed: &[u8], next: &mut impl FnMut() -> [u8; 8]) -> Vec<u8> {
    const LIKELY: [u8; 20] = [
        0x61, 0x4F, 0x79, 0x50, 0x5F, 0xAC, 0x80, 0x06, 0x7C, 0x81, 0x82, 0x85, 0x86, 0x7F, 0x49,
        0x00, 0x01, 0x02, 0x04, 0xFF,
    ];
    let mut bytes = seed.to_vec();
    for _ in 0..=next()[0] % 4 {
        let r = next();
        let value = if r[1] & 1 == 0 {
            LIKELY[usize::from(r[2]) % LIKELY.len()]
        } else {
            r[2]
        };
        let at = usize::from(u16::from_be_bytes([r[3], r[4]])) % (bytes.len() + 1);
        match r[0] % 5 {
            0 if at < bytes.len() => bytes[at] = value,
            1 => bytes.insert(at, value),
            2 if at < bytes.len() => {
                bytes.remove(at);
            }
            3 => bytes.truncate(at),
            // a whole stretch of likely bytes in place of the tail
            4 => {
                bytes.truncate(at);
                for _ in 0..r[5] % 12 {
                    bytes.push(LIKELY[usize::from(next()[0]) % LIKELY.len()]);
                }
            }
            _ => {}
        }
    }
    bytes
}

fn written(write: impl FnOnce(&mut [u8]) -> Result<usize, piv_model::BuildError>) -> Vec<u8> {
    let mut out = [0; 2048];
    let len = write(&mut out).unwrap();
    out[..len].to_vec()
}

#[test]
fn damaged_templates_are_refused_or_read_as_what_they_write() {
    let apt = written(|o| {
        ApplicationProperties {
            aid: &[1; 11],
            authority_aid: &[2; 5],
            label: Some(b"a"),
            url: Some(b"b"),
            algorithms: Algorithms::from_ids(&[0x27, 0x11]),
        }
        .write(o)
    });
    let auth = written(|o| {
        DynamicAuthentication {
            witness: Some(&[1; 8]),
            challenge: Some(&[2; 130]),
            response: Some(&[]),
            exponentiation: Some(&[4; 5]),
        }
        .write(o)
    });
    let mut point = [3; 65];
    point[0] = 4;
    let ecc = written(|o| PublicKey::Ecc { point: &point }.write(o));
    let rsa = written(|o| {
        PublicKey::Rsa {
            modulus: &[9; 256],
            exponent: &[1, 0, 1],
        }
        .write(o)
    });
    let request = written(|o| {
        ControlReference {
            mechanism: MechanismId::Rsa2048,
            parameter: Some(&[1, 0, 1]),
        }
        .write(o)
    });

    // every proper prefix is refused
    for n in 0..apt.len() {
        assert!(ApplicationProperties::parse(&apt[..n]).is_err(), "{n}");
    }
    for n in 0..auth.len() {
        assert!(DynamicAuthentication::parse(&auth[..n]).is_err(), "{n}");
    }
    for n in 0..request.len() {
        assert!(ControlReference::parse(&request[..n]).is_err(), "{n}");
    }
    for (mechanism, key) in [(MechanismId::EccP256, &ecc), (MechanismId::Rsa2048, &rsa)] {
        for n in 0..key.len() {
            assert!(PublicKey::parse(mechanism, &key[..n]).is_err(), "{n}");
        }
    }

    let mut state = 0x0800_0073_0007_u64;
    let mut next = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_be_bytes()
    };
    let (mut apts, mut auths, mut eccs, mut rsas, mut requests) = (0, 0, 0, 0, 0);
    for _ in 0..50_000 {
        let bytes = damage(&apt, &mut next);
        if let Ok(read) = ApplicationProperties::parse(&bytes) {
            let again = written(|o| read.write(o));
            assert_eq!(ApplicationProperties::parse(&again), Ok(read));
            apts += 1;
        }
        let bytes = damage(&auth, &mut next);
        if let Ok(read) = DynamicAuthentication::parse(&bytes) {
            let again = written(|o| read.write(o));
            assert_eq!(DynamicAuthentication::parse(&again), Ok(read));
            auths += 1;
        }
        let bytes = damage(&request, &mut next);
        if let Ok(read) = ControlReference::parse(&bytes) {
            let again = written(|o| read.write(o));
            assert_eq!(ControlReference::parse(&again), Ok(read));
            requests += 1;
        }
        for (mechanism, seed, count) in [
            (MechanismId::EccP256, &ecc, &mut eccs),
            (MechanismId::Rsa2048, &rsa, &mut rsas),
        ] {
            let bytes = damage(seed, &mut next);
            if let Ok(read) = PublicKey::parse(mechanism, &bytes) {
                let again = written(|o| read.write(o));
                assert_eq!(PublicKey::parse(mechanism, &again), Ok(read));
                *count += 1;
            }
        }
    }
    assert!(
        apts > 1000 && auths > 1000 && eccs > 1000 && rsas > 1000 && requests > 1000,
        "{apts} {auths} {eccs} {rsas} {requests}"
    );
}
