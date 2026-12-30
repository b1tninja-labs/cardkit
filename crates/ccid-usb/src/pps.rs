//! The PPS exchange a TPDU level reader leaves to the host: `apdu_exchange::pps` over
//! `PC_to_RDR_XfrBlock`, then `PC_to_RDR_SetParameters`. On such a reader
//! [`Reader::set_parameters_from_atr`] is for when no PPS was agreed; after one it must not be
//! called.

use crate::proto::{ErrorKind, IccStatus, ProtocolParameters};
use apdu_core::{Atr, FiDi, Pps, PpsError};
use apdu_exchange::pps::{PpsEvent, PpsExchange, PpsFailure, PpsStep};

use crate::speed::{default_findex_dindex, non_default_ta1, usable_findex_dindex};
use crate::{
    ApduLevel, AtrParametersError, Error, FiDiChoice, Reader, UsbBulk, parameters_from_atr,
};

/// What [`Reader::negotiate_pps`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpsOutcome {
    /// The reader performs the PPS itself (`dwFeatures` 00000040h or 00000080h), or it is not a
    /// TPDU level reader. Nothing was sent. CCID 1.1 §5.1.
    LeftToReader,
    /// No PPS is due: the card is in specific mode, or the request would name the first offered
    /// protocol and `Fd`, `Dd`. Nothing was sent; [`Reader::set_parameters_from_atr`] gives the
    /// reader its parameters, `Fd`, `Dd` in negotiable mode whatever its [`FiDiChoice`].
    /// ISO/IEC 7816-3:2006 §6.3.1.
    NotNeeded,
    /// The reader cannot run the `Fi`, `Di` that `TA1` indicates, nor any faster than `Fd`, `Dd`
    /// that a PPS may propose below them (see [`Reader::negotiate_pps_within`]), and no PPS is
    /// due otherwise, so nothing was sent: the card stays at `Fd`, `Dd`. Give the reader its
    /// parameters with [`Reader::set_parameters_from_atr`], which sends `Fd`, `Dd` here whatever
    /// its [`FiDiChoice`]. ISO/IEC 7816-3:2006 §6.3.1, §9.2.
    BeyondReader,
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
    /// no `PPS1`. This is [`negotiate_pps_within`](Self::negotiate_pps_within) with the clocks
    /// and data rate of the class descriptor.
    ///
    /// # Errors
    ///
    /// As [`negotiate_pps_within`](Self::negotiate_pps_within).
    pub fn negotiate_pps(
        &mut self,
        atr: &Atr<'_>,
        protocol: Option<u8>,
        fi_di: FiDiChoice,
    ) -> Result<PpsOutcome, Error<U::Error>> {
        self.negotiate_pps_within(atr, protocol, fi_di, &[], &[])
    }

    /// [`negotiate_pps`](Self::negotiate_pps) judged against the clock frequencies (kHz) and data
    /// rates (bps) the reader lists, as [`clock_frequencies_khz`](Self::clock_frequencies_khz)
    /// and [`data_rates_bps`](Self::data_rates_bps) return them (CCID 1.1 §5.3.2, §5.3.3).
    ///
    /// `TA1` is proposed when some clock lies between 1 MHz and the card's `f (max.)`
    /// (ISO/IEC 7816-3:2006 §5.2.3, §8.3) and gives a data rate `f * D / F` no higher than the
    /// reader's highest. Otherwise `PPS1` carries the fastest pair from `Fd` to `Fi` and `Dd` to
    /// `Di` (§9.2) that does, if one is faster than `Fd`, `Dd`. If none is, the request carries
    /// no `PPS1`, which proposes `Fd`, `Dd`, or, when no PPS is then due, the result is
    /// [`PpsOutcome::BeyondReader`].
    ///
    /// A reader without 00000010h is judged at `dwDefaultClock` alone, whatever the lists say,
    /// and one without 00000020h is offered only pairs with the etu it already uses (372 clock
    /// cycles): CCID 1.1 §5.1 footnote 3 leaves both changes to `PC_to_RDR_Escape`.
    ///
    /// An empty `clocks_khz` stands for `dwDefaultClock` and `dwMaximumClock`, an empty
    /// `data_rates_bps` for `dwMaxDataRate` (CCID 1.1 §5.1). Only the highest rate of the list
    /// is compared: CCID 1.1 gives no tolerance for matching a listed rate, and its kHz and bps
    /// are whole numbers, so membership is not asked. The comparison is exact too, so a clock
    /// rounded up to whole kHz can put a rate just above the reader's highest.
    ///
    /// A failed exchange (ISO/IEC 7816-3:2006 §9.1: no response, an erroneous or an unsuccessful
    /// one) deactivates the card with `PC_to_RDR_IccPowerOff`, as §9.1 requires, and is
    /// [`Error::Pps`]. Power the card on again to use it.
    ///
    /// A reader that refuses `SetParameters` after an accepted PPS changes nothing (CCID 1.1
    /// §6.1.7), while the card has moved to what was agreed (ISO/IEC 7816-3:2006 §6.3.1). The
    /// card is deactivated in the same way and the refusal returned. §9.1 does not ask for this;
    /// it is this crate's choice. Any other failure of `SetParameters` (a transport or framing
    /// error) is returned as it is: power the card off before using it again.
    ///
    /// # Errors
    ///
    /// [`Error::AtrParameters`] (nothing sent) for a protocol the card or the reader lacks or an
    /// ATR that gives no structure; [`Error::Pps`], or the error of the `IccPowerOff` when that
    /// fails too; [`Error::ParametersRefused`] or [`Error::CommandFailed`] from `SetParameters`
    /// (the card is then deactivated); otherwise see [`Error`].
    pub fn negotiate_pps_within(
        &mut self,
        atr: &Atr<'_>,
        protocol: Option<u8>,
        fi_di: FiDiChoice,
        clocks_khz: &[u32],
        data_rates_bps: &[u32],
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
        let mut beyond = false;
        let pps1 = match fi_di {
            FiDiChoice::Default => None,
            FiDiChoice::Indicated => {
                let indicated = atr
                    .fi_di()
                    .map_err(|e| Error::AtrParameters(AtrParametersError::ReservedFiDi(e)))?;
                non_default_ta1(atr).and_then(|ta1| {
                    let found = usable_findex_dindex(
                        self.info(),
                        ta1,
                        indicated,
                        clocks_khz,
                        data_rates_bps,
                    );
                    beyond = found.is_none();
                    found
                })
            }
        };
        if pps1.is_none() && t == atr.first_protocol() {
            return Ok(if beyond {
                PpsOutcome::BeyondReader
            } else {
                PpsOutcome::NotNeeded
            });
        }
        // derived before anything is sent, so an ATR that gives no structure sends nothing
        let mut sent = parameters_from_atr(atr, t, FiDiChoice::Default, features.clock_stop())
            .map_err(Error::AtrParameters)?;
        // t is 0 or 1
        let request =
            Pps::new(t, pps1, None, None).map_err(|e| Error::Pps(PpsFailure::Erroneous(e)))?;
        let negotiated = match self.pps_exchange(request) {
            // §9.1: "the interface device shall perform a deactivation"
            Err(Error::Pps(why)) => {
                self.power_off()?;
                return Err(Error::Pps(why));
            }
            other => other?,
        };
        // PPS1 of an accepted response is the request's or absent, which is Fd and Dd (§9.3)
        let findex_dindex = match pps1 {
            Some(pps1) if negotiated != FiDi::DEFAULT => pps1,
            _ => default_findex_dindex(atr),
        };
        match &mut sent {
            ProtocolParameters::T0(p) => p.findex_dindex = findex_dindex,
            ProtocolParameters::T1(p) => p.findex_dindex = findex_dindex,
        }
        let reported = match self.set_parameters(sent) {
            // the card is at what was agreed and the reader is not
            Err(refused @ (Error::ParametersRefused { .. } | Error::CommandFailed { .. })) => {
                self.power_off()?;
                return Err(refused);
            }
            other => other?,
        };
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
