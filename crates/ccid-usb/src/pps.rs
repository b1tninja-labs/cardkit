//! The PPS exchange a TPDU level reader leaves to the host: `apdu_exchange::pps` over
//! `PC_to_RDR_XfrBlock`, then `PC_to_RDR_SetParameters`.

use apdu_core::{Atr, FiDi, Pps, PpsError};
use apdu_exchange::pps::{PpsEvent, PpsExchange, PpsFailure, PpsStep};
use ccid_proto::{ErrorKind, IccStatus, ProtocolParameters};

use crate::{
    ApduLevel, AtrParametersError, Error, FiDiChoice, Reader, UsbBulk, parameters_from_atr,
};

/// `bmFindexDindex` of `Fd` and `Dd`. ISO/IEC 7816-3:2006 §8.3.
const DEFAULT_FINDEX_DINDEX: u8 = 0x11;

/// What [`Reader::negotiate_pps`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpsOutcome {
    /// The reader performs the PPS itself (`dwFeatures` 00000040h or 00000080h), or it is not a
    /// TPDU level reader. Nothing was sent. CCID 1.1 §5.1.
    LeftToReader,
    /// No PPS is due: the card is in specific mode, or the request would name the first offered
    /// protocol and `Fd`, `Dd`. Nothing was sent; [`Reader::set_parameters_from_atr`] gives the
    /// reader its parameters. ISO/IEC 7816-3:2006 §6.3.1.
    NotNeeded,
    /// The card accepted the PPS and the reader the parameters.
    Negotiated {
        /// The protocol type `T`.
        protocol: u8,
        /// The `SetParameters` structure that went out, with the negotiated `bmFindexDindex`.
        sent: ProtocolParameters,
        /// The structure the reader reported back, `None` for `dwLength` 0. CCID 1.1 §6.2.3.
        reported: Option<ProtocolParameters>,
    },
}

impl<U: UsbBulk> Reader<'_, U> {
    /// Performs the PPS exchange for `atr` when a TPDU level reader declares neither 00000040h
    /// nor 00000080h: "the PPS exchange must be made using a TPDU for PPS exchange" (CCID 1.1
    /// §5.1, footnote 4). The request `FF PPS0 PPS1 PCK` is the `abData` of one `XfrBlock` and
    /// the card's response that of the `DataBlock` (CCID 1.1 §3.2.1, §7.4); on success the reader
    /// is told the protocol and `Fi`/`Di` with `SetParameters` (CCID 1.1 §6.1.7).
    ///
    /// Call it right after [`power_on`](Self::power_on), before any other exchange with the card.
    /// `protocol` is the type `T` to ask for, 0 or 1; `None` is the first one the card offers.
    /// `fi_di` [`FiDiChoice::Indicated`] proposes `TA1` in `PPS1`, [`FiDiChoice::Default`] sends
    /// no `PPS1`.
    ///
    /// A failed exchange is [`Error::Pps`]; ISO/IEC 7816-3:2006 §9.1 then has the card
    /// deactivated, which is the caller's ([`power_off`](Self::power_off)).
    ///
    /// # Errors
    ///
    /// [`Error::AtrParameters`] (nothing sent) for a protocol the card or the reader lacks or an
    /// ATR that gives no structure; [`Error::Pps`]; [`Error::ParametersRefused`]; otherwise see
    /// [`Error`].
    pub fn negotiate_pps(
        &mut self,
        atr: &Atr<'_>,
        protocol: Option<u8>,
        fi_di: FiDiChoice,
    ) -> Result<PpsOutcome, Error<U::Error>> {
        let features = self.info().features;
        if self.info().level != ApduLevel::Tpdu
            || features.auto_param_negotiation()
            || features.auto_pps()
        {
            return Ok(PpsOutcome::LeftToReader);
        }
        if atr.specific_mode().is_some() {
            return Ok(PpsOutcome::NotNeeded);
        }
        let t = protocol.unwrap_or_else(|| atr.first_protocol());
        let refused = |e| Err(Error::AtrParameters(e));
        if t > 1 {
            return refused(AtrParametersError::UnsupportedProtocol { t });
        }
        if !atr.protocols().contains(t) {
            return refused(AtrParametersError::ProtocolNotOfferedByCard { t });
        }
        let protocols = self.info().protocols;
        if !(if t == 0 {
            protocols.t0()
        } else {
            protocols.t1()
        }) {
            return refused(AtrParametersError::ProtocolNotSupportedByReader { t });
        }
        let pps1 = match fi_di {
            FiDiChoice::Default => None,
            FiDiChoice::Indicated => {
                atr.fi_di()
                    .map_err(|e| Error::AtrParameters(AtrParametersError::ReservedFiDi(e)))?;
                atr.ta1().filter(|&ta1| ta1 != DEFAULT_FINDEX_DINDEX)
            }
        };
        if pps1.is_none() && t == atr.first_protocol() {
            return Ok(PpsOutcome::NotNeeded);
        }
        // derived before anything is sent, so an ATR that gives no structure sends nothing
        let mut sent = parameters_from_atr(atr, t, FiDiChoice::Default, features.clock_stop())
            .map_err(Error::AtrParameters)?;
        // t is 0 or 1
        let request =
            Pps::new(t, pps1, None, None).map_err(|e| Error::Pps(PpsFailure::Erroneous(e)))?;
        let negotiated = self.pps_exchange(request)?;
        // PPS1 of an accepted response is the request's or absent, which is Fd and Dd (§9.3)
        let findex_dindex = match pps1 {
            Some(pps1) if negotiated != FiDi::DEFAULT => pps1,
            _ => DEFAULT_FINDEX_DINDEX,
        };
        match &mut sent {
            ProtocolParameters::T0(p) => p.findex_dindex = findex_dindex,
            ProtocolParameters::T1(p) => p.findex_dindex = findex_dindex,
        }
        let reported = self.set_parameters(sent)?;
        Ok(PpsOutcome::Negotiated {
            protocol: t,
            sent,
            reported,
        })
    }

    /// One PPS request and response; the `Fi`/`Di` in force after it.
    fn pps_exchange(&mut self, request: Pps) -> Result<FiDi, Error<U::Error>> {
        let mut exchange = PpsExchange::new(request);
        let mut tx = [0u8; apdu_core::MAX_PPS_LEN];
        // a new exchange takes Start and tx holds the longest request, so this cannot fail
        let Ok(PpsStep::Send { len }) = exchange.step(PpsEvent::Start, &mut tx) else {
            return Err(Error::Pps(PpsFailure::NoResponse));
        };
        let mut step = PpsStep::Receive;
        match self.xfr_tpdu(0, &tx[..len]) {
            Ok(got) => {
                for &character in self.data(got) {
                    if step != PpsStep::Receive {
                        // bytes after PCK
                        step = PpsStep::Deactivate(PpsFailure::Erroneous(PpsError::TrailingBytes));
                        break;
                    }
                    step = exchange
                        .step(PpsEvent::Character(character), &mut tx)
                        .unwrap_or(PpsStep::Deactivate(PpsFailure::Erroneous(
                            PpsError::TrailingBytes,
                        )));
                }
            }
            // the reading of the two CCID codes is the one of `T1Reader`
            Err(Error::CommandFailed {
                kind: ErrorKind::IccMute,
                status,
                ..
            }) if status.icc_status() != IccStatus::NoIcc => {}
            Err(Error::CommandFailed {
                kind: ErrorKind::XfrParityError,
                ..
            }) => step = PpsStep::Deactivate(PpsFailure::Corrupt),
            Err(e) => return Err(e),
        }
        match step {
            PpsStep::Proceed(negotiated) => Ok(negotiated.fi_di),
            PpsStep::Deactivate(why) => Err(Error::Pps(why)),
            // nothing, or not all of it: the characters stopped coming
            PpsStep::Receive | PpsStep::Send { .. } => Err(Error::Pps(PpsFailure::NoResponse)),
        }
    }
}
