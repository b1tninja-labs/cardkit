//! A backend and a store for the administrator tests. The "cipher" adds a key byte that depends on the position
//! and on the algorithm: CONSTRUCTED, invertible and not its own inverse, so that an applet which encrypts where
//! it should decrypt is caught. It is not cryptography. The "random" bytes are a counter, so that no two
//! challenges are alike.

use std::collections::HashMap;
use std::ops::Range;

use apdu_core::{Command, StatusWord};
use piv_applet::{KeyBackend, KeyError, ObjectStore, PivApplet, StoreError};
use piv_model::{AlgorithmId, DataObject, KeyRef, MechanismId, PIV_AID};

use super::{Card, select, send};

#[derive(Default)]
pub struct Admin {
    pub draws: u8,
    pub encrypted: usize,
    pub decrypted: usize,
    pub generated: usize,
    /// What the reference `9B` holds; `None` takes any symmetric algorithm.
    pub holds: Option<AlgorithmId>,
    pub fail_random: Option<KeyError>,
    pub fail_cipher: Option<KeyError>,
    /// Claim one byte less than a block.
    pub short: bool,
    /// Claim a whole block and write nothing: a faulty backend.
    pub silent: bool,
    /// Give the same "random" bytes at every draw.
    pub stuck: bool,
}

/// The low byte of `i`.
pub fn low(i: usize) -> u8 {
    i.to_le_bytes()[0]
}

fn key_byte(algorithm: AlgorithmId, i: usize) -> u8 {
    algorithm
        .byte()
        .wrapping_add(0x31)
        .wrapping_add(low(i).wrapping_mul(7))
}

/// What the card's cipher does, for the test to do the administrator's side.
pub fn encrypt(algorithm: AlgorithmId, block: &[u8]) -> Vec<u8> {
    let pairs = block.iter().enumerate();
    pairs
        .map(|(i, b)| b.wrapping_add(key_byte(algorithm, i)))
        .collect()
}

pub fn decrypt(algorithm: AlgorithmId, block: &[u8]) -> Vec<u8> {
    let pairs = block.iter().enumerate();
    pairs
        .map(|(i, b)| b.wrapping_sub(key_byte(algorithm, i)))
        .collect()
}

impl Admin {
    fn cipher(
        &self,
        algorithm: AlgorithmId,
        result: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError> {
        if let Some(e) = self.fail_cipher {
            return Err(e);
        }
        if self.holds.is_some_and(|held| held != algorithm) {
            return Err(KeyError::Algorithm);
        }
        if !self.silent {
            out.copy_from_slice(result);
        }
        Ok(result.len() - usize::from(self.short))
    }
}

impl KeyBackend for Admin {
    fn generate(
        &mut self,
        _: KeyRef,
        _: MechanismId,
        public: &mut [u8],
    ) -> Result<usize, KeyError> {
        self.generated += 1;
        public.fill(0x04);
        Ok(public.len())
    }

    fn sign(
        &mut self,
        _: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, KeyError> {
        Err(KeyError::Failed)
    }

    fn agree(
        &mut self,
        _: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, KeyError> {
        Err(KeyError::Failed)
    }

    fn random(&mut self, out: &mut [u8]) -> Result<(), KeyError> {
        if let Some(e) = self.fail_random {
            return Err(e);
        }
        if !self.stuck || self.draws == 0 {
            self.draws += 1;
        }
        for (i, b) in out.iter_mut().enumerate() {
            *b = self.draws.wrapping_mul(17).wrapping_add(low(i));
        }
        Ok(())
    }

    fn encrypt_block(
        &mut self,
        key: KeyRef,
        algorithm: AlgorithmId,
        block: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError> {
        assert_eq!(key, KeyRef::ADMIN);
        self.encrypted += 1;
        self.cipher(algorithm, &encrypt(algorithm, block), out)
    }

    fn decrypt_block(
        &mut self,
        key: KeyRef,
        algorithm: AlgorithmId,
        block: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError> {
        assert_eq!(key, KeyRef::ADMIN);
        self.decrypted += 1;
        self.cipher(algorithm, &decrypt(algorithm, block), out)
    }
}

pub struct Store {
    pub objects: HashMap<DataObject, Vec<u8>>,
    pub staging: Vec<u8>,
    pub commits: usize,
    pub fail: Option<StoreError>,
}

impl Store {
    pub fn new(room: usize) -> Self {
        Self {
            objects: HashMap::new(),
            staging: vec![0; room],
            commits: 0,
            fail: None,
        }
    }

    /// Whether nothing of a command is left in the buffer.
    pub fn is_wiped(&self) -> bool {
        self.staging.iter().all(|b| *b == 0)
    }
}

impl ObjectStore for Store {
    fn get(&self, object: DataObject) -> Option<&[u8]> {
        self.objects.get(&object).map(Vec::as_slice)
    }

    fn staging(&mut self) -> &mut [u8] {
        &mut self.staging
    }

    fn commit(&mut self, object: DataObject, value: Range<usize>) -> Result<(), StoreError> {
        if let Some(e) = self.fail {
            return Err(e);
        }
        self.commits += 1;
        self.objects.insert(object, self.staging[value].to_vec());
        Ok(())
    }
}

pub type AdminCard = Card<'static, Admin, Store>;

pub const PIN_DATA: [u8; 8] = [0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0xFF, 0xFF];

pub const AES128: AlgorithmId = AlgorithmId::Aes128Ecb;

/// A selected card with a PIN and a store of 4096 bytes of room.
pub fn card() -> AdminCard {
    let mut c = Card {
        applet: PivApplet::new()
            .with_pin(b"000000", 3)
            .unwrap()
            .with_backend(Admin::default())
            .with_store(Store::new(4096)),
        sent: Vec::new(),
    };
    assert_eq!(send(&mut c, &select(&PIV_AID)).1, StatusWord::SUCCESS);
    c
}

/// As [`card`], with a backend whose "random" bytes never change.
pub fn stuck_card() -> AdminCard {
    let mut c = Card {
        applet: PivApplet::new()
            .with_backend(Admin {
                stuck: true,
                ..Admin::default()
            })
            .with_store(Store::new(0)),
        sent: Vec::new(),
    };
    assert_eq!(send(&mut c, &select(&PIV_AID)).1, StatusWord::SUCCESS);
    c
}

/// A BER-TLV object with a one-byte tag.
pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let [.., high, low] = value.len().to_be_bytes();
    let mut out = vec![tag];
    match value.len() {
        0..=0x7F => out.push(low),
        0x80..=0xFF => out.extend([0x81, low]),
        _ => out.extend([0x82, high, low]),
    }
    out.extend_from_slice(value);
    out
}

/// GENERAL AUTHENTICATE `00 87 alg 9B` with `objects` inside `7C`.
pub fn ga(c: &mut AdminCard, algorithm: u8, objects: &[u8]) -> (Vec<u8>, StatusWord) {
    let data = tlv(0x7C, objects);
    let cmd = Command::new(0x00, 0x87, algorithm, 0x9B)
        .with_data(&data)
        .with_le(256);
    send(c, &cmd)
}

/// The value of the single object `tag` in a `7C` answer.
pub fn only(answer: &[u8], tag: u8) -> Vec<u8> {
    assert_eq!(answer[0], 0x7C, "{answer:02X?}");
    assert_eq!(answer[2], tag, "{answer:02X?}");
    let value = answer[4..].to_vec();
    assert_eq!(usize::from(answer[3]), value.len());
    value
}

/// The first command of Appendix A.1.
pub fn challenge(c: &mut AdminCard, algorithm: AlgorithmId) -> Vec<u8> {
    let (answer, sw) = ga(c, algorithm.byte(), &[0x81, 0x00]);
    assert_eq!(sw, StatusWord::SUCCESS);
    only(&answer, 0x81)
}

/// The first command of Appendix A.2: the encrypted witness.
pub fn witness(c: &mut AdminCard, algorithm: AlgorithmId) -> Vec<u8> {
    let (answer, sw) = ga(c, algorithm.byte(), &[0x80, 0x00]);
    assert_eq!(sw, StatusWord::SUCCESS);
    only(&answer, 0x80)
}

/// The second command of Appendix A.1.
pub fn respond(c: &mut AdminCard, algorithm: AlgorithmId, value: &[u8]) -> StatusWord {
    let (data, sw) = ga(c, algorithm.byte(), &tlv(0x82, value));
    assert_eq!(data, []);
    sw
}

/// The objects of the second command of Appendix A.2.
pub fn mutual(clear_witness: &[u8], own_challenge: &[u8]) -> Vec<u8> {
    let mut objects = tlv(0x80, clear_witness);
    objects.extend(tlv(0x81, own_challenge));
    objects.extend([0x82, 0x00]);
    objects
}

/// Authenticates the administrator by Appendix A.1.
pub fn authenticate(c: &mut AdminCard) {
    let drawn = challenge(c, AES128);
    assert_eq!(
        respond(c, AES128, &encrypt(AES128, &drawn)),
        StatusWord::SUCCESS
    );
    assert!(c.applet.is_admin_authenticated());
}

pub fn verify(c: &mut AdminCard) {
    let cmd = Command::new(0x00, 0x20, 0x00, 0x80).with_data(&PIN_DATA);
    assert_eq!(send(c, &cmd).1, StatusWord::SUCCESS);
}
