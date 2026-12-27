//! The seam between the applet and the data objects it may replace, and PUT DATA.

use core::ops::Range;

use apdu_core::{Error, StatusWord};
use piv_model::{DataObject, ResponseWrapper, StatusWord as PivStatus};

use crate::applet::{MAX_OBJECT_VALUE_LEN, PivApplet, ber_length, refuse, word};
use crate::backend::KeyBackend;

/// Why an [`ObjectStore`] did not replace an object.
///
/// SP 800-73-5 Part 2 §3.3.1 (the response table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// There is no room for the value: `6A 84`.
    Full,
    /// This object cannot be written: `6A 81`.
    Unsupported,
    /// The write failed: `6F 00`.
    Failed,
}

/// The data objects the administrator may replace, held by the caller. The applet decides who may write; the
/// store keeps the bytes. It also lends the room in which the applet collects the data of one PUT DATA command
/// (all links of a chain), so that nothing changes until the whole command has arrived.
///
/// SP 800-73-5 Part 2 §3.3.1 (PUT DATA "completely replaces the data content of a single data object").
pub trait ObjectStore {
    /// The value of `object`, without the `53` around it, or `None` if the store holds none: then the applet
    /// serves what it was configured with. A stored value comes before a configured one.
    fn get(&self, object: DataObject) -> Option<&[u8]>;

    /// The room for the data of one PUT DATA command: the tag list, the header of `53` and the value. The same
    /// buffer at every call. Empty means this store takes no writes. The applet overwrites it with zeros when
    /// the command is done or its chain is dropped.
    fn staging(&mut self) -> &mut [u8];

    /// Replaces the value of `object` with the bytes `staging()[value]`, completely or not at all.
    ///
    /// # Errors
    ///
    /// [`StoreError`]; the object is then as it was.
    fn commit(&mut self, object: DataObject, value: Range<usize>) -> Result<(), StoreError>;
}

/// The store of an applet that was given none: it holds nothing and PUT DATA is `6A 81`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoStore;

impl ObjectStore for NoStore {
    fn get(&self, _: DataObject) -> Option<&[u8]> {
        None
    }

    fn staging(&mut self) -> &mut [u8] {
        &mut []
    }

    fn commit(&mut self, _: DataObject, _: Range<usize>) -> Result<(), StoreError> {
        Err(StoreError::Unsupported)
    }
}

/// The object and the place of its new value in a data field that is exactly `5C L tag 53 L value`; else the
/// status word.
///
/// SP 800-73-5 Part 2 §3.3.1, Table 10. The `7E` and `7F61` forms (Tables 8 and 9) are not built.
fn put_data_request(data: &[u8]) -> Result<(DataObject, Range<usize>), StatusWord> {
    let incorrect = StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0);
    let rest = match data {
        [0x5C, rest @ ..] => rest,
        [0x7E, ..] | [0x7F, 0x61, ..] => {
            return Err(StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0));
        }
        _ => return Err(incorrect),
    };
    let (len, rest) = ber_length(rest).ok_or(incorrect)?;
    let (tag, rest) = rest.split_at_checked(len).ok_or(incorrect)?;
    let object = DataObject::from_tag(tag)
        .filter(|o| o.response_wrapper() == ResponseWrapper::Tag53)
        .ok_or(incorrect)?;
    let [0x53, rest @ ..] = rest else {
        return Err(incorrect);
    };
    let (len, value) = ber_length(rest).ok_or(incorrect)?;
    if len != value.len() {
        return Err(incorrect);
    }
    Ok((object, data.len() - len..data.len()))
}

impl<B: KeyBackend, S: ObjectStore> PivApplet<'_, B, S> {
    /// PUT DATA, SP 800-73-5 Part 2 §3.3.1, once all of its data, `len` bytes, is in the store's buffer. The
    /// administrator's status and P1 P2 have been checked.
    pub(crate) fn put_data(&mut self, len: usize, out: &mut [u8]) -> Result<usize, Error> {
        // A commit cannot be undone, so the response is known to fit before it.
        if out.len() < 2 {
            return Err(Error::BufferTooSmall {
                needed: 2,
                available: out.len(),
            });
        }
        let data = self.store.staging().get(..len).unwrap_or(&[]);
        let status = match put_data_request(data) {
            Err(status) => status,
            Ok((_, value)) if value.len() > MAX_OBJECT_VALUE_LEN => {
                StatusWord(PivStatus::NOT_ENOUGH_MEMORY.0)
            }
            Ok((object, value)) => match self.store.commit(object, value) {
                Ok(()) => StatusWord::SUCCESS,
                Err(StoreError::Full) => StatusWord(PivStatus::NOT_ENOUGH_MEMORY.0),
                Err(StoreError::Unsupported) => StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0),
                Err(StoreError::Failed) => word::NO_PRECISE_DIAGNOSIS,
            },
        };
        // `process` overwrites the buffer with zeros: no chain is left.
        refuse(status, out)
    }
}
