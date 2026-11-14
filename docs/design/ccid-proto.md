# `ccid` crate specification (USB CCID Rev 1.1 message codec)

Source: USB-IF "Smart Card CCID Specification" Rev 1.1, 22 Apr 2005 (doc_id `usb-ccid-1-1`).
Text: a local `pdftotext -layout` extraction of that PDF (`usb-ccid-1-1.txt`; not committed). Line numbers below are lines of that extraction, not PDF pages.
Cross-check text: PDF `DWG_Smart-Card_CCID_Rev110.pdf` re-extracted with `pdftotext -raw` (row-order text, NOT layout) into a scratch file `raw.txt` (not committed).
No page image was rendered (no pdftoppm was available): "checked against the PDF" means checked against the -raw text of the PDF, see section 9.

Citation form: `usb-ccid-1-1 §6.1.4 (lines 1565-1660)`.

Scope: pure codec. No USB I/O, no `unsafe`. The control-pipe ABORT/GET_CLOCK_FREQUENCIES/GET_DATA_RATES requests are not bulk messages; only the ABORT `wValue` encoding is included because PC_to_RDR_Abort depends on it.

---------------------------------------------------------------------------------------------------

## 1. Conventions that apply to every message

- Multi-byte fields are little endian. usb-ccid-1-1 §1.3 (lines 410-440), line 412.
- Bulk header is 10 bytes: usb-ccid-1-1 §6 (lines 1306-1346), lines 1308-1313.
  - Bulk-OUT: `[0] bMessageType, [1..=4] dwLength (u32 LE), [5] bSlot, [6] bSeq, [7..=9] three message-specific bytes`.
  - Bulk-IN: `[0] bMessageType, [1..=4] dwLength, [5] bSlot, [6] bSeq, [7] bStatus, [8] bError, [9] one message-specific byte`.
  - `dwLength` = length of the message NOT including the 10-byte header (lines 1321-1322). Data (`abData`, `abProtocolDataStructure`, ...) starts at offset 10.
- Responses carry exactly the bSlot and bSeq of the command (lines 1315-1318; table values "Same as Bulk-OUT message").
- bSlot is 00h-FFh, bSeq is a free-running u8 counter that wraps FFh to 00h (lines 1324-1335; §6.1.6 line 1710-1712). Initial value unimportant.
- "abRFU"/"RFU": reserved for future use, "must be set to zero unless stated" (§1.2 abbreviation, line 379).
- More than one Bulk-IN message may answer one Bulk-OUT (e.g. a Time Extension status then the final answer), all with the same bSeq. §3.1.3 (lines 530-583), lines 570-578.
- Interrupt-IN messages have NO 10-byte header and no dwLength (§6.3, lines 3159-3258).

### Message type bytes (complete set)

Bulk-OUT, Table 6.1-1, usb-ccid-1-1 §6.1 (lines 1347-1382):

| Name | bMessageType | Section | Response | Abortable |
|---|---|---|---|---|
| PC_to_RDR_IccPowerOn | 62h | 6.1.1 | RDR_to_PC_DataBlock | Yes |
| PC_to_RDR_IccPowerOff | 63h | 6.1.2 | RDR_to_PC_SlotStatus | No |
| PC_to_RDR_GetSlotStatus | 65h | 6.1.3 | RDR_to_PC_SlotStatus | No |
| PC_to_RDR_XfrBlock | 6Fh | 6.1.4 | RDR_to_PC_DataBlock | Yes |
| PC_to_RDR_GetParameters | 6Ch | 6.1.5 | RDR_to_PC_Parameters | No |
| PC_to_RDR_ResetParameters | 6Dh | 6.1.6 | RDR_to_PC_Parameters | No |
| PC_to_RDR_SetParameters | 61h | 6.1.7 | RDR_to_PC_Parameters | No |
| PC_to_RDR_Escape | 6Bh | 6.1.8 | RDR_to_PC_Escape | Yes |
| PC_to_RDR_IccClock | 6Eh | 6.1.9 | RDR_to_PC_SlotStatus | No |
| PC_to_RDR_T0APDU | 6Ah | 6.1.10 | RDR_to_PC_SlotStatus | No |
| PC_to_RDR_Secure | 69h | 6.1.11 | RDR_to_PC_DataBlock | Yes |
| PC_to_RDR_Mechanical | 71h | 6.1.12 | RDR_to_PC_SlotStatus | Yes |
| PC_to_RDR_Abort | 72h | 6.1.13 | RDR_to_PC_SlotStatus | Yes |
| PC_to_RDR_SetDataRateAndClockFrequency | 73h | 6.1.14 | RDR_to_PC_DataRateAndClockFrequency | No |

Bulk-IN, Table 6.2-1, usb-ccid-1-1 §6.2 (lines 2712-2749):

| Name | bMessageType | Section | Answers |
|---|---|---|---|
| RDR_to_PC_DataBlock | 80h | 6.2.1 | IccPowerOn, XfrBlock, Secure |
| RDR_to_PC_SlotStatus | 81h | 6.2.2 | IccPowerOff, GetSlotStatus, IccClock, T0APDU, Mechanical, Abort (+ class ABORT request) |
| RDR_to_PC_Parameters | 82h | 6.2.3 | GetParameters, ResetParameters, SetParameters |
| RDR_to_PC_Escape | 83h | 6.2.4 | Escape |
| RDR_to_PC_DataRateAndClockFrequency | 84h | 6.2.5 | SetDataRateAndClockFrequency |

Interrupt-IN, Table 6.3-1, usb-ccid-1-1 §6.3 (lines 3159-3174): RDR_to_PC_NotifySlotChange 50h (§6.3.1), RDR_to_PC_HardwareError 51h (§6.3.2).

Observation (not in the spec): Bulk-OUT types are 61h-6Fh and 71h-73h, Bulk-IN 80h-84h, Interrupt 50h-51h; the sets are disjoint, so a single byte also tells the direction. A parser per direction is still the right API (a stray 80h on Bulk-OUT is an error, not a message).

---------------------------------------------------------------------------------------------------

## 2. Shared response fields (bStatus, bError)

### 2.1 bStatus (Slot Status register), Table 6.2-3, usb-ccid-1-1 §6.2.6 (lines 3065-3131), table at lines 3101-3120

Offsets in the table are BIT offsets (0, 2, 6), widths 2/4/2 bits (the layout text prints the offset column scrambled; the -raw text shows `0 bmICCStatus 2 bit`, `2 bmRFU 4 bits`, `6 bmCommandStatus 2 bits`).

| Bits | Field | Values |
|---|---|---|
| 1..0 | bmICCStatus | 0 = ICC present and active (power on and stable, RST inactive); 1 = ICC present and inactive (not activated or shut down by hardware error); 2 = no ICC present; 3 = RFU |
| 5..2 | bmRFU | 0 |
| 7..6 | bmCommandStatus | 0 = processed without error; 1 = failed (error code in bError); 2 = time extension requested; 3 = RFU |

Formulas: `icc = b & 0x03`; `rfu = (b >> 2) & 0x0F`; `cmd = (b >> 6) & 0x03`.
Rules (lines 3122-3130):
- bmCommandStatus 0 (or the RFU value 3): bError is RFU.
- bmCommandStatus 1: bError is a signed 8-bit value (table 2.2 below).
- bmCommandStatus 2: bError is the multiplier of BWT when the protocol is T=1, of WWT when T=0.

Worked byte values (derived from the formulas; used in the test vectors): active+ok = 00h; inactive+ok = 01h; no-ICC+ok = 02h; active+failed = 40h; inactive+failed = 41h; no-ICC+failed = 42h; active+time-extension = 80h.

### 2.2 bError (Slot Error register), Table 6.2-2, usb-ccid-1-1 §6.2.6 (lines 3068-3099)

Valid when bmCommandStatus = 1. THE LAYOUT TEXT FOR THIS TABLE IS GARBLED (name column offset by one row, "ICC_PROTOCOL_NOT_SUPPORT/ED" split over two lines). The values below were read from the `-raw` extraction, which keeps row order, and agree with the names used in the per-command error tables (e.g. 5 = bSlot, ICC_MUTE). See ambiguity A1.

| decimal | binary (u8) | Name | Cause (spec wording) |
|---|---|---|---|
| -1 | FFh | CMD_ABORTED | Host aborted the current activity |
| -2 | FEh | ICC_MUTE | CCID timed out while talking to the ICC |
| -3 | FDh | XFR_PARITY_ERROR | Parity error while talking to the ICC |
| -4 | FCh | XFR_OVERRUN | Overrun error while talking to the ICC |
| -5 | FBh | HW_ERROR | An all inclusive hardware error occurred |
| -8 | F8h | BAD_ATR_TS | |
| -9 | F7h | BAD_ATR_TCK | |
| -10 | F6h | ICC_PROTOCOL_NOT_SUPPORTED | |
| -11 | F5h | ICC_CLASS_NOT_SUPPORTED | |
| -12 | F4h | PROCEDURE_BYTE_CONFLICT | |
| -13 | F3h | DEACTIVATED_PROTOCOL | |
| -14 | F2h | BUSY_WITH_AUTO_SEQUENCE | Automatic sequence ongoing |
| -16 | F0h | PIN_TIMEOUT | |
| -17 | EFh | PIN_CANCELLED | |
| -32 | E0h | CMD_SLOT_BUSY | A second command was sent to a slot which was already processing a command |
| -64 to -127 | C0h to 81h | (User Defined) | |
| (gaps) and 80h | | Reserved for future use | "80h and those filling the gaps": FAh, F9h, F1h, EEh-E1h, DFh-C1h by arithmetic, not listed by the spec |
| | 7Fh to 01h | Index of not supported / incorrect message parameter | positive number = byte offset of the first bad field in the command |
| 0 | 00h | Command not supported | offset 0 = bMessageType |

§6.2.7 (lines 3132-3158): failure rules.
- Unsupported command: bError = 0 (index of bMessageType). Unparseable/unsupported parameter: bError = index (1-127) of the FIRST bad parameter; "if the CCID receives an ICC command to an unimplemented slot, then the Slot Error register shall be set to '5' (index of bSlot field)" (lines 3139-3142).
- Abort before posting the Bulk-IN header: bError = CMD_ABORTED and dwLength = 00000000h (lines 3143-3145).
- A CCID may abort after posting the header by a short or zero-length packet ("interrupted" partial response). "The host driver shall interpret receiving a short packet or a zero-length packet ending an incomplete message as a failed command with CMD_ABORTED report. Then it shall stop sending Bulk-IN requests" (lines 3149-3154). Codec consequence: a buffer shorter than 10+dwLength is a `Truncated` error, and the caller (not the codec) maps it to CMD_ABORTED.

Per-command error tables (each `bmICCStatus / bmCommandStatus / bError`), collected for reference. They are informative and are not needed for parsing:

- IccPowerOn (Table 6.1-2, lines 1466-1497): 2/1/5 bSlot does not exist; 2/1/ICC_MUTE no ICC; 1/1/HW_ERROR; 1/1/7 bPowerSelect not supported; 1/1/XFR_PARITY_ERROR; 1/1/ICC_MUTE; 1/1/BAD_ATR_TS; 1/1/BAD_ATR_TCK; 1/1/ICC_PROTOCOL_NOT_SUPPORTED; 1/1/ICC_CLASS_NOT_SUPPORTED; 1/1/CMD_ABORTED; 0/1/0 command not supported; 0,1,2/1/CMD_SLOT_BUSY.
- IccPowerOff (lines 1515-1527): 2/1/5; 1/1/BUSY_WITH_AUTO_SEQUENCE; 0/1/0; 0,1,2/1/CMD_SLOT_BUSY.
- GetSlotStatus (lines 1548-1560): 2/1/5; 2/1/ICC_MUTE no ICC; 1/1/HW_ERROR; 0/1/0; 0,1,2/1/CMD_SLOT_BUSY.
- XfrBlock (lines 1628-1659): 2/1/5; 2/1/ICC_MUTE; 1/1/BUSY_WITH_AUTO_SEQUENCE; 1/1/HW_ERROR; 0/1/0; 0,1,2/1/CMD_SLOT_BUSY; 0/1/7 "bPowerselect error" (sic, see A14); 0/1/XFR_PARITY_ERROR; 0/1/XFR_OVERRUN; 0/1/ICC_MUTE; 0/1/8 bad wLevelParameter; 0/1/1 bad dwLength; 0/1/CMD_ABORTED.
- GetParameters (lines 1677-1693), ResetParameters (lines 1718-1732): 2/1/5; 2/1/ICC_MUTE; 1/1/BUSY_WITH_AUTO_SEQUENCE; 1/1/HW_ERROR; 0/1/0; 0,1,2/1/CMD_SLOT_BUSY.
- SetParameters (lines 1898-1931, resolved with -raw): the above plus 0/1/7 protocol invalid or not supported; 0/1/10 FI-DI pair invalid or not supported; 0/1/11 invalid TCCKTS parameter; 0/1/12 guard time not supported; 0/1/13 WI (T=0) / BWI or CWI (T=1) invalid or not supported; 0/1/14 clock stop support invalid or not supported; 0/1/15 IFSC invalid or not supported; 0/1/16 NAD invalid or not supported. These numbers are the OFFSETS of the offending field in the command (7 = bProtocolNum, 10 = bmFindexDindex, 11 = bmTCCKST, 12 = guard time, 13 = waiting integer, 14 = bClockStop, 15 = bIFSC, 16 = bNadValue). Offsets 8/9 are RFU bytes.
- Escape (lines 1960-1970): 2/1/5; 0/1/0; 0,1,2/1/CMD_SLOT_BUSY; 1/1/CMD_ABORTED; 0/1/manufacturer specific.
- IccClock (lines 2000-2014): 2/1/5; 2/1/ICC_MUTE; 1/1/BUSY_WITH_AUTO_SEQUENCE; 1/1/HW_ERROR; 0/1/0; 0,1,2/1/CMD_SLOT_BUSY.
- T0APDU (lines 2079-2091): 2/1/5; 2/1/ICC_MUTE; 1/1/ICC_PROTOCOL_NOT_SUPPORTED; 1/1/CMD_ABORTED; 0/1/0.
- Secure (lines 2558-2579): 2/1/5; 2/1/ICC_MUTE; 1/1/BUSY_WITH_AUTO_SEQUENCE; 1/1/HW_ERROR; 0/1/0; 0,1,2/1/CMD_SLOT_BUSY; 1/1/XFR_PARITY_ERROR; 1/1/ICC_MUTE; 1/1/CMD_ABORTED; 0/1/0 (repeated). PIN_TIMEOUT / PIN_CANCELLED are in Table 6.2-2 but the Secure table does not list them (A15).
- Mechanical (lines 2625-2637): 2/1/5; 2/1/ICC_MUTE; 1/1/BUSY_WITH_AUTO_SEQUENCE; 1/1/HW_ERROR; 0/1/0; 0,1,2/1/CMD_SLOT_BUSY.
- Abort (lines 2664-2670): 2/1/5; 0/1/0; 0,1,2/1/CMD_NOT_ABORTED (name not in Table 6.2-2, A12).
- SetDataRateAndClockFrequency (lines 2703-2707): 2/1/5; 0/1/0.

---------------------------------------------------------------------------------------------------

## 3. Bulk-OUT messages (PC_to_RDR_*)

All offsets are from the start of the message. All tables checked row by row against `-raw` unless noted.

### 3.1 PC_to_RDR_IccPowerOn, 62h, usb-ccid-1-1 §6.1.1 (lines 1383-1498; table 1436-1456)

| Off | Field | Size | Value |
|---|---|---|---|
| 0 | bMessageType | 1 | 62h |
| 1 | dwLength | 4 | 00000000h |
| 5 | bSlot | 1 | 00-FFh |
| 6 | bSeq | 1 | 00-FFh |
| 7 | bPowerSelect | 1 | 00h automatic voltage selection; 01h 5.0 V; 02h 3.0 V; 03h 1.8 V |
| 8 | abRFU | 2 | reserved |

Statements:
- Response is RDR_to_PC_DataBlock carrying the ATR (lines 1461-1462).
- "For a CCID which features 'automatic activation of ICC on inserting', the bPowerSelect field must be 00h (Automatic Voltage Selection) in the first PC_to_RDR_IccPowerOn message received for a slot which was previously inactive." (lines 1403-1408)
- "To change the voltage on a slot that is active, the slot must first be powered off before issuing a PC_to_RDR_IccPowerOn message with a new bPowerSelect value." (1419-1420). Power must be off at least 10 ms (ISO/IEC 7816-3 ref, 1421-1422).
- On reception the CCID "automatically resets the parameters to their default values" with one exception (first IccPowerOn after insertion/resume on an automatic-activation CCID) (1424-1434).
- Device-state statements (ATR is cold or warm; each warm reset ATR is sequentially significant) are not codec matters.
- Codec constraint: dwLength = 0; bPowerSelect values above 03h are unspecified (error table gives bError 7 "bPowerselect error (not supported)").

### 3.2 PC_to_RDR_IccPowerOff, 63h, §6.1.2 (lines 1499-1531)

Layout: 63h; dwLength 0; bSlot; bSeq; abRFU[3] at 7..=9. The layout text of this table is garbled (columns interleaved); -raw shows the clean table. Response RDR_to_PC_SlotStatus.

### 3.3 PC_to_RDR_GetSlotStatus, 65h, §6.1.3 (lines 1532-1564)

Layout: 65h; dwLength 0; bSlot; bSeq; abRFU[3]. Response RDR_to_PC_SlotStatus.

### 3.4 PC_to_RDR_XfrBlock, 6Fh, §6.1.4 (lines 1565-1660; table garbled in layout, read from -raw lines 1098-1130 of raw.txt)

| Off | Field | Size | Value |
|---|---|---|---|
| 0 | bMessageType | 1 | 6Fh |
| 1 | dwLength | 4 | size of abData |
| 5 | bSlot | 1 | |
| 6 | bSeq | 1 | |
| 7 | bBWI | 1 | 00-FFh: extends the block waiting timeout; the CCID times the block out after "this number multiplied by the Block Waiting Time" |
| 8 | wLevelParameter | 2 | meaning depends on exchange level (dwFeatures), below |
| 10 | abData | dwLength | 0 to 65544 bytes |

wLevelParameter by level (lines 1586-1612):
- Character level: size of expected data to be returned by the Bulk-IN endpoint.
- TPDU level: RFU = 0000h. Short APDU level: RFU = 0000h (text prints "00000h", typo, A9).
- Extended APDU level: 0000h APDU begins and ends in this command; 0001h begins here and continues in the next XfrBlock; 0002h continues and ends the command APDU; 0003h continues and another block follows; 0010h empty abData, continuation of the RESPONSE APDU is expected in the next RDR_to_PC_DataBlock.

Statements:
- "The block should never exceed the dwMaxCCIDMessageLength-10 in the Class Descriptor." (1567-1568)
- bBWI "is only used by CCIDs which use the character level and TPDU level of exchange ... and only for protocol T=1 transfers." (1569-1571) (conflicts with Secure, A5)
- Reference maxima (1619-1621): TPDU T=0 block 260 bytes (5 command + 255 data); TPDU T=1 block 259; short APDU T=1 block 261; extended APDU T=1 block 65544.
- Response RDR_to_PC_DataBlock.
Codec: the level is a property of the device (dwFeatures), unknown to a pure codec, so `w_level_parameter: u16` is kept raw with helper constants; the codec only checks dwLength == abData length.

### 3.5 PC_to_RDR_GetParameters, 6Ch, §6.1.5 (lines 1661-1697)

Layout: 6Ch; dwLength 0; bSlot; bSeq; abRFU[3]. Response RDR_to_PC_Parameters.

### 3.6 PC_to_RDR_ResetParameters, 6Dh, §6.1.6 (lines 1698-1733)

Same layout as GetParameters with type 6Dh. "This command resets the slot parameters to their default values." bSeq note: "not related to the slot number and rolls over to 00h after FFh". Response RDR_to_PC_Parameters.

### 3.7 PC_to_RDR_SetParameters, 61h, §6.1.7 (lines 1734-1932)

| Off | Field | Size | Value |
|---|---|---|---|
| 0 | bMessageType | 1 | 61h |
| 1 | dwLength | 4 | size of abProtocolDataStructure: 5 for T=0, 7 for T=1 |
| 5 | bSlot | 1 | |
| 6 | bSeq | 1 | |
| 7 | bProtocolNum | 1 | 00h = T=0 structure; 01h = T=1 structure; reserved: 80h 2-wire, 81h 3-wire, 82h I2C (structures not defined) |
| 8 | abRFU | 2 | |
| 10 | abProtocolDataStructure | dwLength | see below |

T=0 structure (dwLength 00000005h), lines 1784-1833, same structure in RDR_to_PC_Parameters (§6.2.3 lines 2933-2964):

| Off | Field | Size | Meaning |
|---|---|---|---|
| 10 | bmFindexDindex | 1 | b7-4 FI = index into Table 7 of ISO/IEC 7816-3:1997 (clock rate conversion factor); b3-0 DI = index into Table 8 (baud rate adjustment) |
| 11 | bmTCCKST0 | 1 | 00h or 02h. For T=0: b0 = 0, b7-2 = 000000b; b1 = convention (0 direct, 1 inverse). "The CCID ignores this bit"; its value is determined by the first byte of the ATR; kept as a placeholder so the structure is shared by Set/GetParameters |
| 12 | bGuardTimeT0 | 1 | 00-FFh extra guardtime between two characters; adds 0 to 254 etu to the normal 12 etu; FFh is the same as 00h |
| 13 | bWaitingIntegerT0 | 1 | 00-FFh, WI used to define WWT |
| 14 | bClockStop | 1 | 00-03h: 00 stopping the clock not allowed; 01 stop with clock low; 02 stop with clock high; 03 stop with clock either high or low |

T=1 structure (dwLength 00000007h), lines 1835-1892 (Set) and 2966-3004 (Get):

| Off | Field | Size | Meaning |
|---|---|---|---|
| 10 | bmFindexDindex | 1 | as T=0 |
| 11 | bmTCCKST1 | 1 | 10h, 11h, 12h, 13h. b7-2 = 000100b; b0 = checksum type (0 LRC, 1 CRC); b1 = convention (0 direct, 1 inverse), "The CCID ignores this bit" |
| 12 | bGuardTimeT1 | 1 | 00-FFh extra guardtime (0 to 254 etu between two characters); FFh means guardtime reduced by 1 etu |
| 13 | bmWaitingIntegersT1 | 1 | 00-9Fh: b7-4 = BWI (values 0-9 valid), b3-0 = CWI (0-Fh valid) |
| 14 | bClockStop | 1 | 00-03h as above |
| 15 | bIFSC | 1 | 00-FEh negotiated IFSC |
| 16 | bNadValue | 1 | 00h if the CCID does not support a value other than the default; else per ISO/IEC 7816-3, 9.4.2.1 (response table says 00-FFh "Nad value used by CCID") |

Statements:
- "If this command tries to change a parameter which is not changeable, then the CCID will not change any parameters ... and the bError field will contain the offset of the 'offending' parameter." (1746-1749) The text says "RDR_to_PC_GetParameters response" here, a slip for RDR_to_PC_Parameters (A11).
- A CCID with no automatic features (dwFeatures = 0, 100h, 200h, 300h) depends on the driver sending this command (1737-1739).
- 2-wire/3-wire/I2C structures "have not been defined yet" (1894-1896).
- Response RDR_to_PC_Parameters.

### 3.8 PC_to_RDR_Escape, 6Bh, §6.1.8 (lines 1933-1971)

Layout: 6Bh; dwLength = size of abData; bSlot; bSeq; abRFU[3]; abData[dwLength] at 10 ("data block sent to the CCID", opaque manufacturer-defined). "Information sent via this command is processed by the CCID control logic." Response RDR_to_PC_Escape. Abortable.

### 3.9 PC_to_RDR_IccClock, 6Eh, §6.1.9 (lines 1972-2015)

| Off | Field | Size | Value |
|---|---|---|---|
| 0 | bMessageType | 1 | 6Eh |
| 1 | dwLength | 4 | 00000000h |
| 5 | bSlot | 1 | |
| 6 | bSeq | 1 | |
| 7 | bClockCommand | 1 | 00h restarts the clock; 01h stops the clock in the state given by bClockStop of SetParameters / RDR_to_PC_Parameters |
| 8 | abRFU | 2 | |

Response RDR_to_PC_SlotStatus (its bClockStatus reports the result).

### 3.10 PC_to_RDR_T0APDU, 6Ah, §6.1.10 (lines 2016-2095)

| Off | Field | Size | Value |
|---|---|---|---|
| 0 | bMessageType | 1 | 6Ah |
| 1 | dwLength | 4 | 00000000h |
| 5 | bSlot | 1 | |
| 6 | bSeq | 1 | |
| 7 | bmChanges | 1 | 00h-03h, bitwise OR: bit 0 = bClassGetResponse is significant; bit 1 = bClassEnvelope is significant; other bits RFU. A cleared bit selects the default from the class descriptor |
| 8 | bClassGetResponse | 1 | class byte to force on the Get Response header; FFh = echo the APDU's class byte |
| 9 | bClassEnvelope | 1 | class byte to force on the Envelope command; FFh = echo |

Statements: slot specific; unpowered slots revert to the descriptor default; "Only CCIDs reporting a short or extended APDU level in the dwFeatures field ... may take this command into account." (2030-2031). Response RDR_to_PC_SlotStatus.

### 3.11 PC_to_RDR_Secure, 69h, §6.1.11 (lines 2096-2583)

Header (layout text garbled; resolved with -raw, raw.txt lines 1449-1480):

| Off | Field | Size | Value |
|---|---|---|---|
| 0 | bMessageType | 1 | 69h |
| 1 | dwLength | 4 | size of abData |
| 5 | bSlot | 1 | |
| 6 | bSeq | 1 | |
| 7 | bBWI | 1 | 00-FFh; "only used for character level exchanges" |
| 8 | wLevelParameter | 2 | character level: size of expected data on Bulk-IN; TPDU/short APDU: RFU 0000h; extended APDU: 0000h begins and ends here, 0001h begins and continues in the next Secure, 0002h continues and ends, 0003h continues and more follows, 0010h empty abData, continuation of the APDU response expected in the next RDR_to_PC_DataBlock |
| 10 | abData | dwLength | "When wLevelParameters is 0000h or 0001h abData = abPINOperationDataStructure"; for other values "the continuation of the previously sent PC_to_RDR_Secure" |

abPINOperationDataStructure, §6.1.11.1 (lines 2154-2192):
- Off 10 `bPINOperation` (1 byte, 00-06h): 00h PIN Verification; 01h PIN Modification; 02h Transfer PIN from secure CCID buffer (character level: the host sends it after the ICC answers the command header with the standard INS); 03h Wait ICC response (character level T=0: after a 60h procedure byte; afterwards use 02h); 04h Cancel PIN function; 05h Re-send last I-Block (T=1 only); 06h Send next part of APDU (T=1 only).
- Off 11 `abPINDataStructure`: PIN Verification Data Structure or PIN Modification Data Structure. "If bPINOperation = 2, 3, or 4, the abOperationDataStructure is empty" (2190). The text does not state what 05h carries (A21). For 06h the structure is §6.1.11.8: 3 bytes `bTeoPrologue` at offset 11 (lines 2533-2538).
- So dwLength = 1 + size of the structure for ops 00h/01h/06h (06h: 1 + 3 = 4), and 1 for ops 02h/03h/04h.

PIN Verification Data Structure, §6.1.11.2 (lines 2194-2272), offsets from message start:

| Off | Field | Size | Meaning |
|---|---|---|---|
| 11 | bTimeOut | 1 | seconds; 00h = CCID default |
| 12 | bmFormatString | 1 | see §6.1.11.4 below |
| 13 | bmPINBlockString | 1 | see §6.1.11.5 |
| 14 | bmPINLengthFormat | 1 | see §6.1.11.6 |
| 15 | wPINMaxExtraDigit | 2 | "XXYYh XX: Minimum PIN size in digit, YY: Maximum PIN size in digit" (byte order, A7) |
| 17 | bEntryValidationCondition | 1 | bitwise OR: 01h max size reached; 02h validation key pressed; 04h timeout occurred |
| 18 | bNumberMessage | 1 | 00h no string; 01h message whose index is in bMsgIndex; FFh default CCID message |
| 19 | wLangId | 2 | USB language ID (same as USB string descriptors) |
| 21 | bMsgIndex | 1 | message index in the reader message table (should be 00h) |
| 22 | bTeoPrologue | 3 | T=1 I-block prologue field; significant only when protocol T=1 |
| 25 | abPINApdu | rest | APDU to send to the ICC (the PIN is merged into it) |

PIN Modification Data Structure, §6.1.11.7 (lines 2399-2531; resolved with -raw lines 1582-1650):

| Off | Field | Size | Meaning |
|---|---|---|---|
| 11 | bTimeOut | 1 | seconds; 00h default |
| 12 | bmFormatString | 1 | as verification (footnote 4: shift-bit ICCs use positions not redundant with the insertion offsets) |
| 13 | bmPINBlockString | 1 | as verification |
| 14 | bmPINLengthFormat | 1 | as verification |
| 15 | bInsertionOffsetOld | 1 | insertion position offset in BYTES for the current PIN |
| 16 | bInsertionOffsetNew | 1 | insertion position offset in bytes for the new PIN |
| 17 | wPINMaxExtraDigit | 2 | XXYYh min/max digits |
| 19 | bConfirmPIN | 1 | 00h-03h. b0: 1 = confirmation requested (user enters the new PIN twice); b1: 1 = current PIN entry requested, 0 = none and bInsertionOffsetOld "mustn't be taken into account"; b2-b7 RFU |
| 20 | bEntryValidationCondition | 1 | as verification |
| 21 | bNumberMessage | 1 | 00h none; 01h one (bMsgIndex1, "case where bConfirmPIN = 00h"); 02h two (bMsgIndex1,2; "bConfirmPIN = 01h or 02h"); 03h three (bMsgIndex1,2,3; "bConfirmPIN = 03h"); FFh default CCID messages |
| 22 | wLangId | 2 | |
| 24 | bMsgIndex1 | 1 | prompt for the new PIN if bConfirmPIN=00h, or the current PIN (should be 00h or 01h) |
| 25 | bMsgIndex2 | 1 | only present if bNumberMessage not null (should be 01h or 02h) |
| 26 | bMsgIndex3 | 1 | only present if bNumberMessage = 3 (should be 02h) |
| 25 or 26 or 27 | bTeoPrologue | 3 | T=1 I-block prologue |
| 28 or 29 or 30 | abPINApdu | rest | APDU to send |

So the structure is variable: bTeoPrologue starts at 24 + (number of bMsgIndex bytes present), which is 25/26/27 for bNumberMessage 1/2/3. What it is for bNumberMessage = 00h or FFh is not stated (A6). Messages table §6.1.11.3 (lines 2274-2330): index 00 PIN insertion prompt, 01 PIN Modification prompt, 02 NEW PIN confirmation prompt; a compliant reader "should reserve the first three message" slots for these.

bmFormatString, §6.1.11.4 (lines 2332-2371):
- b7: system-unit type for the position: 0 = bits, 1 = bytes.
- b6-3: PIN position after format in the APDU, relative to the first data after Lc, in system units (max 1111 = 15 units).
- b2: justification: 0 left, 1 right.
- b1-0: PIN format type: 00 binary, 01 BCD, 10 ASCII (11 not defined). "Binary means that one digit is coded on one byte, while for BCD 2 digits would be coded on 1 byte." Example PIN 12345: binary `01 02 03 04 05`; BCD `12 34 5X` (X = padding).

bmPINBlockString, §6.1.11.5 (lines 2373-2379): b7-4 = size in bits of the PIN length inserted in the APDU (0 = not inserted); b3-0 = PIN block size in bytes after justification and formatting.

bmPINLengthFormat, §6.1.11.6 (lines 2381-2394): b7-5 RFU; b4 = system-unit type (0 bits, 1 bytes); b3-0 = position of the PIN length in the APDU in those units (max 15).

T=1 behaviour, §6.1.11.2 (2258-2272) and §6.1.11.7 (2499-2515), §6.1.11.9 (2540-2550): for character/TPDU level with T=1, APDU length <= IFSC becomes the INF of one I-block; larger: the first IFSC bytes become the INF and the rest follows in further Secure commands with bPINOperation = 06h. A CCID may either accept ops 05h/06h or fail them by returning the offset of the offending field (bTeoPrologue, or bPINOperation for 06h).

Key statements:
- "only the INS ICC command for PIN verification or PIN modification is valid for the PC_to_RDR_Secure message. The CCID should reject any INS ICC command which is not 20h (Verify), or 24h (PIN change/unblock)." (2517-2520). Device-side, but a codec may offer an optional `check_ins` helper; the default parse must not reject.
- wLangId: LANGID defined by USB-IF; supported languages come from Get Descriptor String Index 0 (2522-2531).
- Response RDR_to_PC_DataBlock (error table in §2.2).
Worked examples: §8.1.1 (lines 4330-4364), §8.1.2 (4400-4427), §8.2.1 (4692-4756), §8.2.2 (4761-4827); used for vectors V11a/V11b.

### 3.12 PC_to_RDR_Mechanical, 71h, §6.1.12 (lines 2584-2641)

| Off | Field | Size | Value |
|---|---|---|---|
| 0 | bMessageType | 1 | 71h |
| 1 | dwLength | 4 | 00000000h |
| 5 | bSlot | 1 | |
| 6 | bSeq | 1 | |
| 7 | bFunction | 1 | value column "04h-05h" but the description lists: 01h Accept Card; 02h Eject Card; 03h Capture Card; 04h Lock Card; 05h Unlock Card. "Values 01-03h are included for completeness but these functions are not covered by this release" (A4) |
| 8 | abRFU | 2 | 00h |

Response RDR_to_PC_SlotStatus. Abortable.

### 3.13 PC_to_RDR_Abort, 72h, §6.1.13 (lines 2642-2671; table cross-checked with -raw)

Layout: 72h; dwLength 00000000h; bSlot; bSeq; abRFU[3] = 00h. Response RDR_to_PC_SlotStatus. Works with the control-pipe ABORT request (usb-ccid-1-1 §5.3.1, lines 1219-1269):
- ABORT is class request bRequest 01h, bmRequestType 00100001B (21h), wValue = `bSeq << 8 | bSlot` (slot in the LOW byte, sequence in the HIGH byte; table prints "bSeq,bSlot"), wIndex = interface, wLength 0000h, no data (lines 1222-1226, 1266-1268).
- The bSeq of the control request matches the bSeq of PC_to_RDR_Abort; it is "not related to the slot number or the Bulk-OUT message being aborted".
- Host sends the control request first and then the Bulk-OUT Abort, both with the same bSlot/bSeq (1228-1233). The RDR_to_PC_SlotStatus with good status is sent only after both arrived (1250-1253). Until the matching Abort command arrives the CCID fails all Bulk-OUT commands to that slot with CMD_ABORTED (1241-1245, 1255-1258). The host discards responses from the slot until the matching SlotStatus (1260-1264).
- The spec says "see discussion in section 4.1 Abort" (line 2646): the correct reference is §5.3.1 (A11).

### 3.14 PC_to_RDR_SetDataRateAndClockFrequency, 73h, §6.1.14 (lines 2672-2711)

| Off | Field | Size | Value |
|---|---|---|---|
| 0 | bMessageType | 1 | 73h |
| 1 | dwLength | 4 | 00000008h |
| 5 | bSlot | 1 | |
| 6 | bSeq | 1 | |
| 7 | abRFU | 3 | 00h |
| 10 | dwClockFrequency | 4 | ICC clock frequency in kHz, integer |
| 14 | dwDataRate | 4 | ICC data rate in bps (the text prints "bpd", typo), integer |

Notes: used to set the rate manually; with automatic features and multiple clocks "this command is used to retrieve the active DataRate and ClockFrequency. The forced values being discarded." (2677-2679). The reader must implement it if more than one clock is supported (§5.1 line 856-858). Response RDR_to_PC_DataRateAndClockFrequency.

---------------------------------------------------------------------------------------------------

## 4. Bulk-IN messages (RDR_to_PC_*)

### 4.1 RDR_to_PC_DataBlock, 80h, §6.2.1 (lines 2750-2817)

| Off | Field | Size | Value |
|---|---|---|---|
| 0 | bMessageType | 1 | 80h |
| 1 | dwLength | 4 | size of abData |
| 5 | bSlot | 1 | same as the command |
| 6 | bSeq | 1 | same as the command |
| 7 | bStatus | 1 | §2.1 |
| 8 | bError | 1 | §2.2 |
| 9 | bChainParameter | 1 | character/TPDU/short APDU level: RFU = 00h. Extended APDU level: 00h response APDU begins and ends here; 01h begins and continues; 02h continues and ends; 03h continues and another block follows; 10h empty abData, continuation of the COMMAND APDU is expected in the next PC_to_RDR_XfrBlock |
| 10 | abData | dwLength | 0 to 65,538 bytes |

Content: for IccPowerOn it is the ATR; otherwise the optional ICC data "followed by the 2 byte-size status words SW1-SW2" (2759-2761); depending on level the data may be "as is" or filtered by the CCID.

### 4.2 RDR_to_PC_SlotStatus, 81h, §6.2.2 (lines 2818-2862)

Layout: 81h; dwLength 00000000h; bSlot; bSeq; bStatus; bError; bClockStatus at 9: 00h clock running; 01h stopped in state L; 02h stopped in state H; 03h stopped in an unknown state; all other values RFU. Also the answer to Abort once both ABORT halves arrived (2825-2827).

### 4.3 RDR_to_PC_Parameters, 82h, §6.2.3 (lines 2863-3008)

Header: 82h; dwLength = size of abProtocolDataStructure (5 or 7, or 0); bSlot; bSeq; bStatus; bError; `bProtocolNum` at offset 9 (00h T=0, 01h T=1; 80h/81h/82h reserved). abProtocolDataStructure at 10, identical to the §3.7 T=0 / T=1 structures (the layout text for the T=0 table is garbled; the field list and offsets were confirmed with -raw). In the response table bNadValue is "00-FFh Nad value used by CCID".
Statements (lines 2873-2883):
- If the CCID does not support ResetParameters or SetParameters, "the 'Command Not Supported' status shall be returned in the bStatus and bError fields (bStatus=01xx0000, bError=00h) and no bProtocolDataStructure field will be returned (dwLength=00000000h)". The bit pattern is suspect, see A3.
- If SetParameters asks to change an unchangeable parameter or to an invalid value, "the CCID will change no parameters and will return the RDR_to_PC_Parameters message with the message offset of the first parameter in error in the bError field. The RDR_to_PC_Parameters message will report the current settings." So a failed response (bmCommandStatus 1) still carries a full structure. The parser must therefore NOT insist that bmCommandStatus = 0 before reading the structure, only that dwLength is 0, 5 or 7 and consistent with bProtocolNum.

### 4.4 RDR_to_PC_Escape, 83h, §6.2.4 (lines 3009-3026)

Layout: 83h; dwLength = size of abData; bSlot; bSeq; bStatus; bError; bRFU (00h) at 9; abData at 10 "data sent from CCID".

### 4.5 RDR_to_PC_DataRateAndClockFrequency, 84h, §6.2.5 (lines 3027-3064)

Layout: 84h; dwLength 00000008h; bSlot; bSeq; bStatus; bError; bRFU 00h at 9; dwClockFrequency (u32, kHz) at 10; dwDataRate (u32, bps) at 14: "current setting".

---------------------------------------------------------------------------------------------------

## 5. Interrupt-IN messages

### 5.1 RDR_to_PC_NotifySlotChange, 50h, §6.3.1 (lines 3175-3223)

| Off | Field | Size | Value |
|---|---|---|---|
| 0 | bMessageType | 1 | 50h |
| 1 | bmSlotICCState | ceil(2*slots/8) | 2 bits per slot |

Per slot: the LEAST significant bit of its pair = current state (0 no ICC, 1 ICC present); the MOST significant bit = changed since the last NotifySlotChange (0 no change, 1 change). Slot n occupies bits 2n (state) and 2n+1 (changed) of the little-endian byte string: slot 0 in byte 0 bits 1..0, slot 1 bits 3..2, slot 2 bits 5..4, slot 3 bits 7..6, slot 4 in byte 1 bits 1..0. "If no slot exists for a given location, the field returns 00b in those 2 bits." The size is "rounded up to the nearest byte". Spec example is a 3-slot CCID, one byte, bits 6-7 = 0 (lines 3209-3219).
Statements: "If an ICC is either inserted or removed from a slot, this message must be sent" (3178); after a configuration other than 0 is selected, or after resume from suspend, "both CCID and host driver shall presume that all slots are empty. Therefore ... the CCID shall report all occupied ICC slots using this message" (3183-3189). There is no length field: the message length is the USB transfer length, so the number of slots is not recoverable from the bytes alone (A16). Also §5.2.3 (line 1143): with an Interrupt-IN endpoint this message "is required and all other messages are optional".

### 5.2 RDR_to_PC_HardwareError, 51h, §6.3.2 (lines 3224-3258)

| Off | Field | Size | Value |
|---|---|---|---|
| 0 | bMessageType | 1 | 51h |
| 1 | bSlot | 1 | 00h-FFh |
| 2 | bSeq | 1 | sequence number of the Bulk-OUT command when the error occurred; "undefined" if there is no outstanding command |
| 3 | bHardwareErrorCode | 1 | bitwise OR of: 01h overcurrent; "further error conditions and values to be defined" |

Statements: "This message is sent when any bit in the bHardwareErrorCode field is set." (3225). On overcurrent the CCID deactivates the slot, sends this message if supported, and any active Bulk-OUT command on that slot is stopped and returns the inactive state and "an over current error" in bStatus/bError (3229-3234). Which bError that is is not specified (A17). If the message is unsupported the condition is reported on the next Bulk-OUT command (3235-3236). 4 bytes total.

---------------------------------------------------------------------------------------------------

## 6. Descriptor facts the codec depends on (informative; parsing the descriptor itself is out of scope)

usb-ccid-1-1 §5.1 (lines 785-1037):
- `dwFeatures` (offset 40, lines 920-987) selects the exchange level, "Only one ... may be present": 00010000h TPDU, 00020000h short APDU, 00040000h short and extended APDU; none of them = character level. This governs how wLevelParameter and bChainParameter are read (§3.4, §3.11, §4.1). 00000010h/20h clock/baud change, 40h/80h automatic PPS, 100h clock stop, 200h NAD, 400h auto IFSD, 100000h wake-up.
- `dwMaxCCIDMessageLength` (offset 44): for extended APDU "between 261 + 10 (header) and 65544 + 10, otherwise the minimum value is the wMaxPacketSize of the Bulk-OUT endpoint" (994-998). A parser therefore needs a configurable maximum; a decoder must not hard-code one.
- Worked values in the descriptor text that the vectors reuse: 3.58 MHz = 3580 = 00000DFCh (833-834); 14.32 MHz = 14320 = 000037F0h (842-843); 9600 bps = 00002580h (862-863); 115.2 kbps = 0001C200h (867-868).
- `bMaxCCIDBusySlots`, `bPINSupport` (01h verification, 02h modification), `wLcdLayout` (XXYY lines/characters): not message fields.

---------------------------------------------------------------------------------------------------

## 7. SHALL / MUST / shall / must statements that bear on the codec

(From a grep of the whole text, then filtered to §3-§6. Line numbers are in the layout file.)

| # | Line | Statement (shortened, wording kept where it matters) | Codec relevance |
|---|---|---|---|
| S1 | 412 | multi-byte fields are little endian | all integer fields |
| S2 | 379 | RFU "Must be set to zero unless stated" | encoders write 0; decoders decide strict or lenient (see API options) |
| S3 | 555-557 | with bMaxCCIDBusySlots active slots, "the CCID shall only accept general requests or the class-specific request to ABORT" | state, not codec |
| S4 | 559-560 | a command to a busy slot "must" be failed with CMD_SLOT_BUSY | response code E0h exists |
| S5 | 562-565 | host sets a unique bSeq per command; the response carries the same bSeq; no new command to a slot until the ending response | `Response::matches(cmd)` helper by (slot, seq) |
| S6 | 580-582 | CCID "required to send a Zero Length Packet following any Bulk-In message that is a multiple of MaxPacketSize" | USB layer, mention in docs |
| S7 | 1040-1042 | CCID shall support bulk-out and bulk-in; interrupt endpoint required if it reports insertion/removal | none |
| S8 | 1143-1144 | with an Interrupt-IN endpoint NotifySlotChange "is required" | none |
| S9 | 1224-1226 | ABORT bSeq matches PC_to_RDR_Abort bSeq | abort helper |
| S10 | 1256-1258 | partial response: CCID "shall accept the request, finish ... or send an 'interrupted' partial response" | `Truncated` |
| S11 | 1406-1408 | automatic-activation CCID: first IccPowerOn bPowerSelect "must be 00h" | optional validation, not in the decoder |
| S12 | 1419-1420 | change voltage only after power off | state |
| S13 | 1567 | block "should never exceed dwMaxCCIDMessageLength-10" | `Limits.max_message_len` |
| S14 | 2517-2520 | only INS 20h and 24h valid for Secure; CCID "should reject" others | optional helper |
| S15 | 2874-2876 | unsupported Reset/SetParameters: "Command Not Supported status shall be returned ... dwLength=00000000h" | parser accepts dwLength 0 |
| S16 | 3141-3142 | unimplemented slot: bError "shall be set to '5'" | constant `SLOT_DOES_NOT_EXIST_INDEX = 5` |
| S17 | 3151-3153 | host driver "shall interpret" a short/zero-length packet ending an incomplete message as CMD_ABORTED | `Error::Truncated` |
| S18 | 3178 | NotifySlotChange "must be sent" on insertion/removal | none |
| S19 | 3185-3188 | after config change/resume CCID and host "shall presume that all slots are empty"; CCID "shall report all occupied ICC slots" | none |
| S20 | 2546-2550 (6.1.11.9) | at character/TPDU level T=1 either behaviour is valid: accept ops 05h/06h or fail with offset of bTeoPrologue/bPINOperation | none |

---------------------------------------------------------------------------------------------------

## 8. Rust API sketch (types and signatures only)

Crate `ccid`, `#![no_std]` with an `alloc` feature (for `Vec<u8>` payloads); `#![forbid(unsafe_code)]`. All multi-byte values LE. Names follow the spec.

```rust
// ---- errors (one enum) ----
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// fewer than 10 header bytes, or fewer than 10 + dwLength bytes (spec 6.2.7 "interrupted" response)
    Truncated { needed: usize, have: usize },
    /// more bytes than 10 + dwLength (strict framing)
    TrailingBytes { extra: usize },
    UnknownMessageType(u8),
    /// type byte valid, but for the other direction
    WrongDirection(u8),
    /// dwLength violates the fixed length of this message
    BadLength { message_type: u8, expected: LengthRule, got: u32 },
    /// dwLength exceeds Limits.max_message_len - 10
    TooLong { dw_length: u32, limit: usize },
    /// enumerated field outside the spec'd set (bPowerSelect, bClockCommand, bFunction, bProtocolNum, bPINOperation, ...)
    BadFieldValue { field: &'static str, offset: usize, value: u32 },
    /// RFU byte non-zero and Limits.strict_rfu set
    ReservedNonZero { offset: usize },
    /// bProtocolNum and dwLength disagree (T=0 needs 5, T=1 needs 7)
    ProtocolStructureMismatch { protocol_num: u8, dw_length: u32 },
    /// PIN structure shorter than its own bNumberMessage/field layout implies
    PinStructureTruncated { needed: usize, have: usize },
    /// payload too large for the u32 dwLength, or output buffer too small
    PayloadTooLarge,
    BufferTooSmall { needed: usize },
}
pub enum LengthRule { Exactly(u32), AtLeast(u32), OneOf(&'static [u32]) }

// ---- configuration ----
#[derive(Debug, Clone, Copy)]
pub struct Limits { pub max_message_len: usize /* dwMaxCCIDMessageLength; default 65544+10 */, pub strict_rfu: bool }
impl Default for Limits { fn default() -> Self; }

// ---- common scalars ----
pub type Slot = u8; pub type Seq = u8;
pub const HEADER_LEN: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header { pub message_type: u8, pub dw_length: u32, pub slot: Slot, pub seq: Seq, pub specific: [u8; 3] }
impl Header { pub fn parse(buf: &[u8]) -> Result<Header, Error>; pub fn encode(&self) -> [u8; 10]; }
/// bytes a complete bulk message occupies, from its first 10 bytes (for reassembling transfers)
pub fn bulk_frame_len(header: &[u8]) -> Result<usize, Error>;

// ---- bStatus / bError ----
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct SlotStatus(pub u8);
impl SlotStatus {
    pub fn icc_status(self) -> IccStatus;          // bits 1..0
    pub fn rfu_bits(self) -> u8;                   // bits 5..2
    pub fn command_status(self) -> CommandStatus;  // bits 7..6
    pub fn new(icc: IccStatus, cmd: CommandStatus) -> SlotStatus;
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum IccStatus { PresentActive, PresentInactive, NoIcc, Rfu }
#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum CommandStatus { Ok, Failed, TimeExtension, Rfu }

#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct SlotError(pub u8);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    CmdAborted, IccMute, XfrParityError, XfrOverrun, HwError, BadAtrTs, BadAtrTck,
    IccProtocolNotSupported, IccClassNotSupported, ProcedureByteConflict, DeactivatedProtocol,
    BusyWithAutoSequence, PinTimeout, PinCancelled, CmdSlotBusy,
    UserDefined(u8),        // C0h..=81h
    Reserved(u8),
    /// 01h..=7Fh: byte offset of the first bad field
    BadParameterIndex(u8),
    /// 00h
    CommandNotSupported,
}
impl SlotError { pub fn kind(self) -> ErrorKind; pub fn from_kind(k: ErrorKind) -> SlotError; }
/// bStatus+bError interpreted together
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome { Ok, Failed(ErrorKind), TimeExtension { multiplier: u8 }, RfuStatus }
pub fn outcome(status: SlotStatus, error: SlotError) -> Outcome;

// ---- Bulk-OUT ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command { pub slot: Slot, pub seq: Seq, pub body: CommandBody }
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandBody {
    IccPowerOn { power_select: PowerSelect },
    IccPowerOff, GetSlotStatus, GetParameters, ResetParameters, Abort,
    XfrBlock { bwi: u8, level_parameter: u16, data: Vec<u8> },
    SetParameters(ProtocolParameters),
    Escape { data: Vec<u8> },
    IccClock { command: ClockCommand },
    T0Apdu { changes: T0ApduChanges, class_get_response: u8, class_envelope: u8 },
    Secure { bwi: u8, level_parameter: u16, payload: SecurePayload },
    Mechanical { function: MechanicalFunction },
    SetDataRateAndClockFrequency { clock_khz: u32, data_rate_bps: u32 },
}
#[repr(u8)] pub enum PowerSelect { Automatic = 0, V5_0 = 1, V3_0 = 2, V1_8 = 3 }
#[repr(u8)] pub enum ClockCommand { Restart = 0, Stop = 1 }
pub struct T0ApduChanges(pub u8);  // bit0 GetResponse significant, bit1 Envelope significant
#[repr(u8)] pub enum MechanicalFunction { AcceptCard = 1, EjectCard = 2, CaptureCard = 3, LockCard = 4, UnlockCard = 5 }

pub enum ProtocolParameters { T0(T0Parameters), T1(T1Parameters) }
pub struct T0Parameters { pub findex_dindex: u8, pub tcck_st0: u8, pub guard_time: u8, pub waiting_integer: u8, pub clock_stop: ClockStop }
pub struct T1Parameters { pub findex_dindex: u8, pub tcck_st1: u8, pub guard_time: u8, pub waiting_integers: u8 /* b7-4 BWI, b3-0 CWI */, pub clock_stop: ClockStop, pub ifsc: u8, pub nad: u8 }
#[repr(u8)] pub enum ClockStop { NotAllowed = 0, Low = 1, High = 2, LowOrHigh = 3 }

/// Secure: abData depends on wLevelParameter 0000h/0001h (operation struct) vs continuation
pub enum SecurePayload { Operation(PinOperation), Continuation(Vec<u8>) }
pub enum PinOperation {
    Verify(PinVerify), Modify(PinModify),
    TransferPin, WaitIccResponse, Cancel, ResendLastIBlock,   // empty structures (op 05h: see A21)
    SendNextPart { teo_prologue: [u8; 3] },
}
pub struct PinVerify { pub timeout_s: u8, pub format: PinFormat, pub block: PinBlock, pub length_format: PinLengthFormat,
    pub min_digits: u8, pub max_digits: u8, pub validation: EntryValidation, pub number_message: u8, pub lang_id: u16,
    pub msg_index: u8, pub teo_prologue: [u8; 3], pub apdu: Vec<u8> }
pub struct PinModify { pub timeout_s: u8, pub format: PinFormat, pub block: PinBlock, pub length_format: PinLengthFormat,
    pub insertion_offset_old: u8, pub insertion_offset_new: u8, pub min_digits: u8, pub max_digits: u8, pub confirm: ConfirmPin,
    pub validation: EntryValidation, pub number_message: u8, pub lang_id: u16, pub msg_index: [Option<u8>; 3],
    pub teo_prologue: [u8; 3], pub apdu: Vec<u8> }
pub struct PinFormat(pub u8);        // b7 unit, b6-3 position, b2 justify, b1-0 type
pub struct PinBlock(pub u8);         // b7-4 length bits, b3-0 block bytes
pub struct PinLengthFormat(pub u8);  // b4 unit, b3-0 position
pub struct EntryValidation(pub u8);  // 01 max size, 02 key, 04 timeout
pub struct ConfirmPin(pub u8);       // b0 confirm, b1 current PIN

// ---- Bulk-IN ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response { pub slot: Slot, pub seq: Seq, pub status: SlotStatus, pub error: SlotError, pub body: ResponseBody }
pub enum ResponseBody {
    DataBlock { chain_parameter: u8, data: Vec<u8> },
    SlotStatus { clock_status: ClockStatus },
    Parameters { protocol: Option<ProtocolParameters> },     // None when dwLength == 0; bProtocolNum carried in the variant
    Escape { rfu: u8, data: Vec<u8> },
    DataRateAndClockFrequency { clock_khz: u32, data_rate_bps: u32 },
}
#[repr(u8)] pub enum ClockStatus { Running = 0, StoppedLow = 1, StoppedHigh = 2, StoppedUnknown = 3 } // other values -> Err(BadFieldValue) or Rfu(u8)

// ---- Interrupt-IN ----
pub enum Interrupt { NotifySlotChange(SlotChanges), HardwareError { slot: Slot, seq: Seq, code: HardwareErrorCode } }
pub struct SlotChanges { /* raw bmSlotICCState bytes */ }
impl SlotChanges {
    pub fn from_bytes(b: &[u8]) -> SlotChanges;
    pub fn as_bytes(&self) -> &[u8];
    pub fn present(&self, slot: usize) -> bool;     // bit 2n
    pub fn changed(&self, slot: usize) -> bool;     // bit 2n+1
    pub fn byte_len_for_slots(slots: usize) -> usize; // (2*slots + 7) / 8
}
pub struct HardwareErrorCode(pub u8);  // 01h overcurrent; others undefined

// ---- parse / encode, one pair per direction ----
impl Command   { pub fn parse(buf: &[u8], limits: &Limits) -> Result<Command, Error>;
                 pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error>;
                 pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error>;
                 pub fn encoded_len(&self) -> usize; }
impl Response  { pub fn parse(buf: &[u8], limits: &Limits) -> Result<Response, Error>;
                 pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error>;
                 pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error>;
                 pub fn encoded_len(&self) -> usize;
                 pub fn answers(&self, cmd: &Command) -> bool; }   // same slot and seq, and the right response type (Table 6.1-1)
impl Interrupt { pub fn parse(buf: &[u8]) -> Result<Interrupt, Error>;
                 pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error>; }

/// control-pipe ABORT only (not a bulk message)
pub fn abort_request_wvalue(slot: Slot, seq: Seq) -> u16;   // seq << 8 | slot
pub fn abort_request_setup(slot: Slot, seq: Seq, interface: u16) -> [u8; 8]; // 21 01 wValue wIndex 00 00
```

Design notes:
- `parse` takes exactly one message (frame) and errors on short or trailing bytes, because the Bulk-IN framing is by USB short packet and dwLength; `bulk_frame_len` lets a transport crate reassemble.
- Level-dependent fields (`level_parameter`, `chain_parameter`) stay raw `u16`/`u8`, with named constants. The codec does not know dwFeatures.
- `SlotStatus`/`SlotError` are newtypes over the raw byte so that round trips are lossless (RFU bits, unknown error codes); typed views are methods.
- Decoders lenient for RFU bytes by default (`strict_rfu = false`) because real devices differ; encoders always write zero.

---------------------------------------------------------------------------------------------------

## 9. Ambiguities and garbled tables (each checked against `pdftotext -raw` of the PDF unless said otherwise)

| # | Where | Problem | Resolution / status |
|---|---|---|---|
| A1 | §6.2.6 Table 6.2-2 (lines 3068-3099) | Layout text interleaves columns: names are shifted one row against the codes, "ICC_PROTOCOL_NOT_SUPPORT / ED" is split, "Automatic Sequence Ongoing" and the CMD_SLOT_BUSY cause appear on the wrong rows. | `-raw` output has clean rows and was used (raw.txt "Table 6.2-2"). Consistent with names used by command tables. Not checked against a rendered page image. |
| A2 | same | Reserved set is described only as "80h and those filling the gaps"; user-defined range C0h-81h (-64 to -127). | The gap list in §2.2 is derived arithmetically, not stated. |
| A3 | §6.2.3 line 2875 | Command-not-supported bStatus given as `01xx0000`: bmCommandStatus=01 in bits 7-6 is right, but the `xx` is in bits 5-4 while bmICCStatus is bits 1-0 and bits 5-2 are RFU. Looks like a bit-order slip. | Unresolved. Codec treats a failed status with dwLength 0 as Command Not Supported based on bError 00h, not on the bStatus pattern. |
| A4 | §6.1.12 line 2601 | Value column "04h-05h" but five functions listed (01h-05h), with 01h-03h "not covered by this release". | Encoder accepts 01h-05h; decoder accepts 01h-05h, error otherwise. Unresolved which the spec "wants". |
| A5 | §6.1.4 vs §6.1.11 | XfrBlock says bBWI is used by character and TPDU level and T=1 only; Secure says it is "only used for character level exchanges". | Codec just carries the byte. |
| A6 | §6.1.11.7 | PIN Modify layout: bMsgIndex2/3 are "only present if..."; prologue offset "25 or 26 or 27" and APDU "28 or 29 or 30". Nothing for bNumberMessage = 00h or FFh. Table 6.1.11.3 lists bNumberMessage 02h as "bConfirmPIN=01h, 02h" and 03h as "bConfirmPIN=01h", while §6.1.11.7 says 03h is "bConfirmPIN = 03h" and bConfirmPIN bits are only b0/b1. Example §8.2.1 shows bNumberMessage 01h as "Two messages". | Unresolved. API sketch stores `msg_index: [Option<u8>; 3]`. Decoder rule proposed: number of index bytes = bNumberMessage if 1..=3, else 0 (no index bytes), and prologue at 24 + that count. This is a guess for 00h/FFh and for any layout where all three bytes are always sent; must be validated against a real device or the PC/SC spec (not read). |
| A7 | §6.1.11.2/§6.1.11.7 | `wPINMaxExtraDigit` "XXYYh XX: minimum, YY: maximum". A w-field is little endian (§1.3) so on the wire YY precedes XX, i.e. max first. The spec never says so explicitly. | Interpretation, not stated. Vector V11b uses 0407h (min 4, max 7) -> bytes `07 04`; the spec's own example is symmetric (0808h) in V11a. |
| A8 | §6.1.11.2 table values | Value descriptions for bmPINBlockString ("Defines the length in bytes of the PIN block") differ from §6.1.11.5 (b7-4 length-size in bits, b3-0 block size in bytes). | §6.1.11.5 is the detailed definition and agrees with the §8 examples (0000 1000b = 8 bytes; 0100 0111b = 4-bit length field, 7 bytes). |
| A9 | §6.1.4 line 1594 | "00000h" (5 digits) for short APDU RFU. Command abData maximum 65544 vs response 65,538 (lines 1616 vs 2813). | Typo / asymmetry; limits are runtime config. |
| A10 | §8.2 examples | Tables garbled in layout (value column shifted by one row; §8.2.1 modify example says bNumberMessage 01h "Two messages", bTimeOut/bmFormatString rows misaligned); §8.1 examples omit bTeoPrologue though the structure has it; `-raw` was not diffed against them. | Only §8.1.1 and §8.2.2 field values were used and each field was re-derived from the example's binary strings. §8.2.1 not used. |
| A11 | various | wrong cross references: §6.1.13 "section 4.1 Abort" (is §5.3.1); §6.2.7 "section 4.1 CCID Command Pipe Bulk-OUT Messages" (is §6.1); §6.1.7 "RDR_to_PC_GetParameters response" (is RDR_to_PC_Parameters). | Cosmetic. |
| A12 | §6.1.13 error table | bError name CMD_NOT_ABORTED (with bmICCStatus 0,1,2) is not in Table 6.2-2; no value assigned. | Unresolved. `ErrorKind` has no variant; it would decode as Reserved(..) or whatever value the device sends. |
| A13 | §6.2.3 | Parameters response layout table (T=0) is garbled in layout text. | Checked row by row with `-raw`; offsets 10-14 confirmed. |
| A14 | §6.1.4 error table | Lists "bPowerselect error" (bError 7) for XfrBlock, which has no bPowerSelect (offset 7 is bBWI); likely copy/paste. | Informative only. |
| A15 | §6.1.11.10 | Secure error table has no PIN_TIMEOUT/PIN_CANCELLED, yet those codes exist in Table 6.2-2 for that purpose; table repeats "0/1/0 Command Not Supported". | Informative only. |
| A16 | §6.3.1 | Number of slots not carried; message length = bytes in the transfer. | `SlotChanges` keeps the raw bytes; the caller supplies slot count (`bMaxSlotIndex + 1`) when asking `present`/`changed`. |
| A17 | §6.3.2 | Overcurrent: "an over current error is returned in bStatus and bError" without a code. | Unresolved (no overcurrent value in Table 6.2-2; maybe HW_ERROR). |
| A18 | Text artefacts | Stray backtick before "Bit 7" in §6.1.11.4 (line 2339); `Iindicates` (1597). | Cosmetic. |
| A19 | §6.1.7 | T=1 `bNadValue` request table says "Value = 00h if CCID doesn't support a value other than the default. Else value respects ISO/IEC 7816-3, 9.4.2.1" vs response "00-FFh Nad value used by CCID". | No range check either way. The ISO text was not consulted. |
| A21 | §6.1.11.1 line 2190 | "If bPINOperation = 2, 3, or 4 ... empty"; says nothing for 05h (Re-send last I-Block). | Treated as: structure not specified. Sketch has `ResendLastIBlock` empty. Needs a device or follow-up spec to confirm. |


---------------------------------------------------------------------------------------------------

## 10. Test vectors

Legend: `[S]` = field values taken from a spec example (cited); `[C]` = constructed by me byte by byte from the layout. NONE of these vectors are quoted as a complete hex dump from the spec: the spec contains no hex dump of a CCID message anywhere (§7 examples are symbolic sequence diagrams; I grepped them for field values). Every message below is therefore at best "spec field values, my byte assembly". Header bytes are shown as `type | dwLength LE | slot | seq | b7 b8 b9`.

Verification note: these were hand-derived and NOT executed against any code or device.

### Bulk-OUT

V1 IccPowerOn [C] slot 1, seq 5, 3.0 V:
`62 | 00 00 00 00 | 01 | 05 | 02 00 00`
Catches: swapped slot/seq (the bytes are different values); bPowerSelect read at offset 8 or 9; a 9-byte header; dwLength not zero.

V2 IccPowerOff [C] slot 2 seq 7: `63 | 00 00 00 00 | 02 | 07 | 00 00 00`. Catches: type byte confusion with 65h; wrong abRFU width (a 2-byte RFU would make 9 bytes).

V3 GetSlotStatus [C] slot 3 seq 9: `65 | 00 00 00 00 | 03 | 09 | 00 00 00`. Catches: 63h/65h mix-up.

V4a XfrBlock TPDU level [C] slot 0 seq 0x2A, bBWI 0, wLevel 0, abData `00 A4 04 00 00`:
`6F | 05 00 00 00 | 00 | 2A | 00 | 00 00 | 00 A4 04 00 00`
Catches: dwLength counted including the header; data starting at 9 or 11.
V4b XfrBlock character level [C] slot 0 seq 1, bBWI 4, wLevel = 0x0102 (expected-size 258), abData empty:
`6F | 00 00 00 00 | 00 | 01 | 04 | 02 01 | (no data)`
Catches: wLevelParameter byte order (a BE reader returns 0x0201) and bBWI/wLevel offset swap.
V4c XfrBlock extended APDU [C] slot 0 seq 2, wLevel = 0x0010 (empty abData, continue response): `6F | 00 00 00 00 | 00 | 02 | 00 | 10 00`. Catches: reading wLevel as 1 byte or as a high-byte-first value (0x1000).
V4d dwLength endianness [S value 261 = max short APDU T=1 block, lines 1620-1621; header [C]]: `6F | 05 01 00 00 | 00 | 03 | 00 | 00 00 | <261 bytes>`. Catches: dwLength read BE (0x05010000), or truncated to 1 byte/u16.

V5 GetParameters [C] slot 0 seq 0x11: `6C | 00 00 00 00 | 00 | 11 | 00 00 00`.
V6 ResetParameters [C] slot 0 seq 0x12: `6D | 00 00 00 00 | 00 | 12 | 00 00 00`. Catches: 6C/6D swap.

V7a SetParameters T=0 [C]: bmFindexDindex 11h, bmTCCKST0 00h, guard 00h, WI 0Ah, clock stop 00h:
`61 | 05 00 00 00 | 00 | 03 | 00 00 00 | 11 00 00 0A 00`
Catches: bProtocolNum read at offset 8; dwLength not 5; swapped guard time / WI (WI=0A is unique); structure off by one (starting at 9).
V7b SetParameters T=1 [C]: bmFindexDindex 11h, bmTCCKST1 10h (LRC, direct), guard 00h, bmWaitingIntegersT1 45h (BWI 4, CWI 5), clock stop 00h, IFSC 20h, NAD 00h:
`61 | 07 00 00 00 | 00 | 04 | 01 00 00 | 11 10 00 45 00 20 00`
Catches: BWI/CWI nibble swap (45h vs 54h), IFSC and NAD swapped (20 vs 00), T=1 treated as 5 bytes.
V7c bmTCCKST1 bit decoding [S bit definitions lines 1847-1853]: 10h = LRC direct; 11h = CRC direct; 12h = LRC inverse; 13h = CRC inverse. Catches b0/b1 swapped.

V8 Escape [C] slot 0 seq 0x20, abData `AA BB CC`: `6B | 03 00 00 00 | 00 | 20 | 00 00 00 | AA BB CC`. Catches: abData placed at 9; dwLength 0.

V9 IccClock stop [C] slot 0 seq 0x21: `6E | 00 00 00 00 | 00 | 21 | 01 00 00`. Catches: bClockCommand at offset 8; 6E vs 6D.

V10 T0APDU [C] slot 0 seq 0x22, bmChanges 03h, bClassGetResponse 80h, bClassEnvelope FFh:
`6A | 00 00 00 00 | 00 | 22 | 03 80 FF`
Catches: GetResponse/Envelope swapped (80 and FF differ); bmChanges bit meaning inverted.

V11a Secure, PIN verification [S: spec §8.1.1 values lines 4332-4364; message assembly C]. Spec values: bTimeOut 00h; bmFormatString 0 0000 0 00b = 00h; bmPINBlockString 0000 1000b = 08h; bmPINLengthFormat 00h; wPINMaxExtraDigit 0808h; bEntryValidationCondition 01h; bNumberMessage 00h; wLangId 0409h; abPINApdu = `CLA INS P1 P2 08 00 00 00 00 00 00 00 00`. I chose CLA/INS/P1/P2 = 00 20 00 01 (INS 20h per line 2519) and added bMsgIndex 00 and bTeoPrologue `00 00 00`, which the example omits (A10). dwLength = 1 + 14 + 13 = 28 = 1Ch. Slot 0, seq 7, bBWI 0, wLevel 0000h:
`69 | 1C 00 00 00 | 00 | 07 | 00 00 00 |`
`00 |`                                                    (bPINOperation = verification)
`00 00 08 00 08 08 01 00 09 04 00 00 00 00 |`            (bTimeOut, fmt, block, lenfmt, wPIN 0808, valid, nmsg, wLangId 0409 LE, bMsgIndex, bTeoPrologue x3)
`00 20 00 01 08 00 00 00 00 00 00 00 00`                 (abPINApdu)
Total 38 bytes. abPINApdu begins at message offset 25 (matches the spec's offset column). Catches: bPINOperation missing (everything shifted by one), wLangId BE (04 09), dwLength excluding the operation byte, APDU offset not 25.

V11b Secure, PIN modification [S: spec §8.2.2 values lines 4777-4827; assembly C]. Spec values: bTimeOut 00h; bmFormatString 1 0001 0 10b = 8Ah; bmPINBlockString 0100 0111b = 47h; bmPINLengthFormat 000 0 0100b = 04h; bInsertionOffsetOld 00h; bInsertionOffsetNew 08h; wPINMaxExtraDigit 0407h; bConfirmPIN 01h; bEntryValidationCondition 03h; bNumberMessage 03h; wLangId 0411h; bMsgIndex1/2/3 = 00h/01h/02h; APDU `CLA INS P1 P2 10` plus 16 data bytes shown as `20 FF FF FF FF FF FF FF 20 FF FF FF FF FF FF FF` (spec lines 4821-4827; I chose CLA INS P1 P2 = 00 24 00 01, INS 24h per line 2520; bTeoPrologue `00 00 00` added, not in the example). Structure bytes 11-29 = 19, so abPINApdu is at offset 30 (the "28 or 29 or 30" column, 3-message case); APDU = 5 + 16 = 21; dwLength = 1 + 19 + 21 = 41 = 29h. Slot 1, seq 8:
`69 | 29 00 00 00 | 01 | 08 | 00 00 00 |`
`01 |`
`00 8A 47 04 00 08 07 04 01 03 03 11 04 00 01 02 00 00 00 |`   (19 bytes)
`00 24 00 01 10 20 FF FF FF FF FF FF FF 20 FF FF FF FF FF FF FF`  (21 bytes)
Catches: wPINMaxExtraDigit order (07 04 vs 04 07; A7), bConfirmPIN vs bEntryValidationCondition order, bInsertionOffsetOld/New swapped (00/08), three message indexes consumed, prologue at 27, APDU at 30. A decoder following my A6 guess for 00h/FFh message counts is exercised by V11d.
V11c Secure ops without structure [C]: transfer PIN (02h) slot 0 seq 9: `69 | 01 00 00 00 | 00 | 09 | 00 00 00 | 02`; cancel (04h): `... | 04`. Send-next-part (06h) [S layout §6.1.11.8, line 2537]: `69 | 04 00 00 00 | 00 | 0A | 00 00 00 | 06 AA BB CC` (bTeoPrologue = `AA BB CC` is my value). Catches: dwLength for empty structure not 1; 06h structure not 3 bytes.
V11d bNumberMessage = 01h modify [C, tests A6 guess]: same as V11b but bNumberMessage 01h, one bMsgIndex1 = 00h, bTeoPrologue at offset 25, APDU at 28: structure bytes 11-27 = 17; if the decoder were fixed at "always 3 index bytes" it would misplace the APDU by 2. Flagged as depending on an unresolved reading.
V11e Secure continuation [C]: wLevelParameter 0002h, abData = `DE AD`: `69 | 02 00 00 00 | 00 | 0B | 00 | 02 00 | DE AD`. Catches: parsing abData as an operation structure when wLevel is not 0000h/0001h.

V12 Mechanical [C] slot 0 seq 0x30, bFunction 04h (lock): `71 | 00 00 00 00 | 00 | 30 | 04 00 00`. Catches: 71 vs 72, function at offset 8.

V13 Abort [C] slot 2 seq 0x0A: `72 | 00 00 00 00 | 02 | 0A | 00 00 00`. Control-pipe companion [C from §5.3.1 lines 1222-1226, 1266-1268]: setup `21 01 02 0A 00 00 00 00` for interface 0 (bmRequestType 21h, bRequest 01h, wValue 0x0A02 LE = `02 0A` slot low, seq high, wIndex 0000h, wLength 0000h). Catches: wValue byte order (slot/seq swapped gives 0x020A).

V14 SetDataRateAndClockFrequency [S values 3580 kHz = 00000DFCh (line 834) and 9600 bps = 00002580h (line 863); assembly C], slot 0 seq 0x31:
`73 | 08 00 00 00 | 00 | 31 | 00 00 00 | FC 0D 00 00 | 80 25 00 00`
Catches: clock/rate order swapped, u32 as BE, dwLength not 8.

### Bulk-IN

V15a DataBlock OK [C] slot 0 seq 0x2A, bStatus 00h, bError 00h, bChain 00h, abData `90 00`:
`80 | 02 00 00 00 | 00 | 2A | 00 | 00 | 00 | 90 00`
V15b DataBlock failed, ICC mute [C; status/error values from Table 6.2-2 and bit layout]: bmICCStatus 1 (inactive), bmCommandStatus 1 (failed): bStatus = 0x40 | 0x01 = 41h; bError ICC_MUTE = FEh; dwLength 0:
`80 | 00 00 00 00 | 00 | 2A | 41 | FE | 00`
Catches: bmCommandStatus read from bits 5-4 (would give 0), signed/unsigned handling of FEh (-2), names mapped to the wrong code.
V15c DataBlock no-ICC slot-does-not-exist [S: Table 6.1-2 first row, bmICCStatus 2, bmCommandStatus 1, bError 5]: bStatus = 0x40 | 0x02 = 42h:
`80 | 00 00 00 00 | 05 | 2B | 42 | 05 | 00`. Catches: bmICCStatus bits 1-0 mask; 5 = index of bSlot (the response echoes whatever slot byte the host sent).
V15d DataBlock time extension [C]: bmCommandStatus 2 = bits 7-6 = 10b -> bStatus 80h; bError = multiplier 03h: `80 | 00 00 00 00 | 00 | 2A | 80 | 03 | 00`. Catches: error treated as signed error code; cmd status 2 misread as failure.
V15e DataBlock extended APDU chain [C]: bChainParameter 10h, empty: `80 | 00 00 00 00 | 00 | 2C | 00 | 00 | 10`.

V16a SlotStatus clock running [C]: `81 | 00 00 00 00 | 00 | 03 | 01 | 00 | 00` (bStatus 01h = ICC present inactive, bClockStatus 00h).
V16b SlotStatus clock stopped low [C]: `81 | 00 00 00 00 | 00 | 04 | 00 | 00 | 01`. Catches: bClockStatus at 9; 81 vs 80.

V17a Parameters T=0 [C]: `82 | 05 00 00 00 | 00 | 03 | 00 | 00 | 00 | 11 00 00 0A 00` (bStatus 00, bError 00, bProtocolNum 00 at offset 9). Catches: bProtocolNum taken from offset 7 (that is bStatus in responses) - use a nonzero bStatus variant: bStatus 01h, bProtocolNum 00h.
V17b Parameters T=1 [C]: `82 | 07 00 00 00 | 00 | 04 | 00 | 00 | 01 | 11 10 00 45 00 20 00`.
V17c Parameters, SetParameters rejected [C from spec text lines 2878-2883 and error table: bError = offset 10 for a bad FI/DI pair]: bStatus 40h (active, failed), bError 0Ah, bProtocolNum 00h, dwLength 5 with the CURRENT settings: `82 | 05 00 00 00 | 00 | 03 | 40 | 0A | 00 | 11 00 00 0A 00`. Catches: a parser that drops the structure when the command failed.
V17d Parameters, command not supported [S: lines 2874-2876: bError 00h, dwLength 0]: `82 | 00 00 00 00 | 00 | 03 | 40 | 00 | 00`. (bStatus 40h is my reading, A3.) Catches: a parser that insists on a structure.

V18 Escape [C]: `83 | 03 00 00 00 | 00 | 20 | 00 | 00 | 00 | DE AD BE`. Catches: abData position, bRFU at 9.

V19 DataRateAndClockFrequency [S values 3580 / 9600; assembly C]: `84 | 08 00 00 00 | 00 | 31 | 00 | 00 | 00 | FC 0D 00 00 | 80 25 00 00`. Catches: swapped fields, endianness.

### Interrupt-IN

V20a NotifySlotChange 3 slots [S example layout lines 3209-3219; value C]: slot 0 present+changed (bits 0,1), slot 1 changed only i.e. removed (bit 3), slot 2 present, no change (bit 4): byte = 0b0001_1011 = 1Bh: `50 1B`. Catches: swapped state/changed bit order (would give 0x0B... slot 0 correct but slot 1 present, slot 2 changed), bits 6-7 non-zero.
V20b 5 slots [C]: slot 4 present+changed: `50 1B 03` (byte 1 bits 1..0 = 11b). Catches: byte count rounding ((2*5+7)/8 = 2), bit numbering across bytes.
V20c 4 slots, `50 B4`? compute: slot 0 changed only (bit1) =0x02, slot 3 present (bit 6) = 0x40 -> `50 42`. [C] Catches slot 3 in bits 7-6, not 8-9.

V21 HardwareError [C]: slot 1, seq 0x2A, overcurrent: `51 01 2A 01`. Catches: 4-byte layout vs a Bulk-style header; field order (slot, seq).

### Round-trip / property checks (no byte values)
- For every V above: `encode(parse(bytes)) == bytes` and `parse(encode(msg)) == msg`.
- Header: for each valid message, `bulk_frame_len(first 10 bytes) == total length`.
- Every proper prefix of a valid message returns `Truncated`; message + 1 trailing byte returns `TrailingBytes`.
- bStatus: for all 256 byte values `SlotStatus::new(icc, cmd)` round-trips when rfu bits are zero; icc and cmd field extraction matches the formulas of §2.1.
- bError: all 256 values map through `ErrorKind` and back losslessly.

---------------------------------------------------------------------------------------------------

## 11. What was and was not verified

Verified (by reading):
- Every table of §6.1.1-§6.3.2 against the layout text AND the PDF `-raw` text, row by row, for the tables that the layout garbled (6.1.2, 6.1.4, 6.1.5-6.1.8 error tables, 6.1.11 header, 6.1.11.7, 6.1.13, 6.2.1-6.2.5, Table 6.2-2).
- §5.2, §5.3, §3.1.3 and the dwFeatures/dwMaxCCIDMessageLength part of §5.1.
- Section 8 PIN examples (8.1.1, 8.1.2, 8.2.2 only; 8.2.1 judged unreliable).

NOT verified:
- No rendered page image was inspected (no pdftoppm / PDF library); "PDF" here means `pdftotext -raw`. A table whose row order is wrong in both extractions would not be caught.
- The vectors were never run; arithmetic of dwLength and bit values was done by hand.
- No real device, libccid source or PC/SC spec was consulted; the spec contains no byte-level dump, so every full message is my assembly.
- §3.2, §4, §7 (examples), §9 (dwFeatures diagrams) and the descriptor tables beyond the fields cited were not read in detail. §7 was only grepped for byte values (none found).
- The PIN Modify variable layout (A6), wPINMaxExtraDigit byte order (A7), op 05h (A21), and the overcurrent bError (A17) are open questions that the primary source does not close.
