# usb-descriptors: specification (design only)

Status: design notes, read-only research. Nothing here was compiled or run against a device.
Line numbers refer to local `pdftotext -layout` extractions (`.txt`) of the PDFs named below, not to PDF pages.

Short names used below:

- `USB2` = `usb-20-specification` (Revision 2.0, 2000-04-27 text; corpus url `usb_20_20250603.zip`)
- `USB32` = `usb-32-revision-11-june-2022` (used ONLY for the Interface Association Descriptor and the
  descriptor-type table; USB2 does not contain the IAD, see 2.5)
- `IADDOC` = `usb-interface-association-descriptor-device-class-code-and-use-model` (Intel, Rev 1.0, 2003-07)
- `CCID` = `usb-ccid-1-1` (CCID Rev 1.1, 2005-04)
- `ICCD` = `smart-card-iccd-version-10` (USB-ICC ICCD Rev 1.0, 2005-04)
- `HID` = `device-class-definition-hid-111` (used once, for the 0x21 collision, section 5.3)

Scratch files used for the PDF cross-checks are in the same directory as this file
(`ccid_raw.txt`, `iccd_raw.txt`, `cfg_raw.txt`, `ep_raw.txt`, `dev_raw.txt`, `str_raw.txt`, `os_raw.txt`,
`iad_raw.txt`, `gen_vectors.py`).

---------------------------------------------------------------------------------------------------

## 0. Scope and the three rules every parser needs

1. Multi-byte fields are little-endian. USB2 §8.1 (lines 10866-10867): "Multiple byte fields in standard
   descriptors, requests, and responses are interpreted as and moved over the bus in little-endian order".
   CCID §1.3 (lines 412-415) says the same for the CCID descriptor.
2. Every descriptor begins with `bLength` (offset 0, 1 byte) then `bDescriptorType` (offset 1, 1 byte).
   USB2 §9.5 (lines 14146-14148).
3. bLength is authoritative for locating the next descriptor. USB2 §9.5 (lines 14159-14166):
   - bLength smaller than the size this specification defines: "the descriptor is invalid and should be rejected
     by the host";
   - bLength larger than defined: "the extra bytes are ignored by the host, but the next descriptor is located
     using the length returned rather than the length expected".

   Consequence for the crate: the raw iterator always advances by `bLength`; each typed view demands
   `bLength >= defined size` and ignores the surplus. `bLength < 2` can never advance past the header and MUST
   be an error (a zero would loop forever). That last point is a crate rule, not a quoted spec rule.

Out of scope for v1 (named so nobody assumes them): USB 3.x descriptors (BOS, SuperSpeed endpoint
companion, type codes 15/16/48/49, listed in USB32 Table 9-6), HID/CDC/audio class descriptors, the
Interface Power descriptor, OTG, and all USB I/O.

---------------------------------------------------------------------------------------------------

## 1. Descriptor type codes and retrieval

### 1.1 Type codes

USB2 Table 9-5 "Descriptor Types", `usb-20-specification §9.4 (lines 13645-13666)`:

| Value | Name                       | Note |
|-------|----------------------------|------|
| 1     | DEVICE                     | |
| 2     | CONFIGURATION              | |
| 3     | STRING                     | |
| 4     | INTERFACE                  | |
| 5     | ENDPOINT                   | |
| 6     | DEVICE_QUALIFIER           | |
| 7     | OTHER_SPEED_CONFIGURATION  | |
| 8     | INTERFACE_POWER            | defined in a different spec (footnote, lines 13665-13666) |

Added by later specs: `usb-32-revision-11-june-2022 §9.4 Table 9-6 (lines 19404-19421)`: 9 OTG, 10 DEBUG,
**11 INTERFACE_ASSOCIATION**, 15 BOS, 16 DEVICE CAPABILITY, 48 and 49 SuperSpeed(Plus) endpoint companions;
6 and 7 are shown as "Reserved" there. USB32 lines 19401-19402 reserve bit 7 of the type code "for base USB
specifications"; the crate should not treat 0x80-0xFF specially beyond that.

The CCID class descriptor has type **0x21** (`usb-ccid-1-1 §5.1 Table 5.1-1 (lines 790-798)`, "Functional
Descriptor type"). See 5.3 for the collision with HID.

### 1.2 GET_DESCRIPTOR

`usb-20-specification §9.4.3 (lines 13746-13797)`; request code 6 (Table 9-4, lines 13615-13643).

- bmRequestType 10000000B; wValue = type in the high byte, index in the low byte; wIndex = Language ID for
  strings, otherwise zero; wLength = bytes to return; if the descriptor is longer, only the initial bytes are
  returned (lines 13758-13770).
- Index is only meaningful for configuration and string descriptors; "For other standard descriptors ... a
  descriptor index of zero must be used" (lines 13759-13763).
- A request for a configuration descriptor "returns the configuration descriptor, all interface descriptors, and
  endpoint descriptors for all of the interfaces in a single request" (lines 13777-13787).
- Ordering (lines 13783-13787): first interface descriptor follows the configuration descriptor; its endpoint
  descriptors follow it; further interfaces follow likewise; "Class-specific and/or vendor-specific descriptors
  follow the standard descriptors they extend or modify."
- Interface and endpoint descriptors cannot be fetched directly (§9.6.5 lines 14509-14510; §9.6.6 lines
  14626-14628).

Practical consequence (design, not from the text): a caller reads 9 bytes first, takes `wTotalLength`, then reads
that many bytes. The crate takes the whole blob; it does no I/O.

### 1.3 How a configuration blob is laid out

Pieces, all from the lines cited above and `usb-20-specification §9.5 (lines 14168-14173)`:

```
CONFIGURATION                      (9 bytes, wTotalLength = size of everything below + these 9)
  [class/vendor descriptors that extend the configuration, if any]
  [INTERFACE_ASSOCIATION]          (optional, USB32 §9.6.4: must be located before the interfaces it associates)
  INTERFACE (alt 0)
    [class-specific descriptors, e.g. CCID class descriptor]
    ENDPOINT ...                   (bNumEndpoints of them, endpoint 0 never listed)
  INTERFACE (alt 1) ...            (same bInterfaceNumber, bAlternateSetting = 1; own endpoints)
  INTERFACE (next number) ...
```

`wTotalLength` (Table 9-10, lines 14397-14401): "Total length of data returned for this configuration.
Includes the combined length of all descriptors (configuration, interface, endpoint, and class- or
vendor-specific) returned for this configuration." So, for a well-formed blob, the sum of every descriptor's
bLength, starting with the configuration descriptor's own, equals wTotalLength.

Class-specific descriptors that use the standard header must be interleaved after "a related standard descriptor
they modify or extend" (§9.5 lines 14170-14173). The CCID spec does NOT state where its class descriptor sits
relative to the endpoint descriptors (checked §4.3, §5.1, §5.2; see ambiguity A2).

---------------------------------------------------------------------------------------------------

## 2. Standard descriptors

Conventions: "Off" = byte offset, "Sz" = size in bytes. Every field table below was reconstructed from the
`.txt` and then compared with `pdftotext -raw` output of the PDF (section 8 lists what matched). Fixed `bLength`
is the size obtained by summing the field sizes, because USB2's tables give "Number" rather than a literal;
where a spec states a literal it is cited.

### 2.1 Device descriptor, bLength 18 (0x12)

`usb-20-specification §9.6.1 (lines 14190-14319)`, Table 9-8 (lines 14227-14317). Literal 12h: ICCD §4.1 line 351
("the 12h bytes standard device descriptor").

| Off | Sz | Field              | Type  | Meaning / rule |
|-----|----|--------------------|-------|----------------|
| 0   | 1  | bLength            | u8    | 18 |
| 1   | 1  | bDescriptorType    | u8    | 1 |
| 2   | 2  | bcdUSB             | BCD   | 0xJJMN. 2.0 = 0x0200, 2.1.3 = 0x0213 (lines 14202-14204). High-speed capable devices report 0x0200 (lines 14198-14200) |
| 4   | 1  | bDeviceClass       | u8    | 0 = each interface has its own class; 1..FEh = aggregate class; FFh = vendor (lines 14241-14257) |
| 5   | 1  | bDeviceSubClass    | u8    | must be 0 if bDeviceClass is 0 (lines 14264-14265) |
| 6   | 1  | bDeviceProtocol    | u8    | 0 = no device-level protocol; FFh vendor (lines 14288-14294) |
| 7   | 1  | bMaxPacketSize0    | u8    | "only 8, 16, 32, or 64 are valid" (line 14297); must be 64 at high speed (lines 14211-14213) |
| 8   | 2  | idVendor           | u16   | assigned by USB-IF |
| 10  | 2  | idProduct          | u16   | |
| 12  | 2  | bcdDevice          | BCD   | |
| 14  | 1  | iManufacturer      | u8    | string index, 0 = none |
| 15  | 1  | iProduct           | u8    | |
| 16  | 1  | iSerialNumber      | u8    | |
| 17  | 1  | bNumConfigurations | u8    | configurations at the current speed only (lines 14206-14209) |

String index rule: if string descriptors are unsupported, index fields "must be reset to zero" (lines 14154-14157).

Validity checks the crate should offer: bLength >= 18, type == 1, bMaxPacketSize0 in {8,16,32,64}
(soft: report, do not reject on parse), bDeviceSubClass == 0 when bDeviceClass == 0.

Smart-card relevance: CCID §4.1 (lines 725-730) says the device descriptor is the ordinary one and carries no class
information; ICCD §4.1 / Table 4.1-1 (lines 349-366) fixes bDeviceClass = bDeviceSubClass = bDeviceProtocol = 0
("class ... specified in the interface descriptor"). So a reader is recognised from the interface, never from the
device descriptor.

### 2.2 Device_Qualifier descriptor, bLength 10

`usb-20-specification §9.6.2 (lines 14320-14361)`, Table 9-9 (lines 14327-14348).

| Off | Sz | Field              | Meaning / rule |
|-----|----|--------------------|----------------|
| 0   | 1  | bLength            | 10 |
| 1   | 1  | bDescriptorType    | 6 |
| 2   | 2  | bcdUSB             | "must be at least 2.0 (0200H)" (line 14352) |
| 4   | 1  | bDeviceClass       | |
| 5   | 1  | bDeviceSubClass    | |
| 6   | 1  | bDeviceProtocol    | |
| 7   | 1  | bMaxPacketSize0    | for the other speed |
| 8   | 1  | bNumConfigurations | number of other-speed configurations |
| 9   | 1  | bReserved          | "must be zero" (line 14348) |

A full-speed-only device must answer GET_DESCRIPTOR(device_qualifier) with a request error (lines 14357-14358);
the host must not ask for other_speed_configuration unless it first got the qualifier (lines 14358-14360). Also
§9.2.6.6 (lines 13400-13424).

### 2.3 Configuration descriptor, bLength 9

`usb-20-specification §9.6.3 (lines 14362-14468)`, Table 9-10 (lines 14389-14467).

| Off | Sz | Field               | Meaning / rule |
|-----|----|---------------------|----------------|
| 0   | 1  | bLength             | 9 |
| 1   | 1  | bDescriptorType     | 2 |
| 2   | 2  | wTotalLength        | see 1.3 |
| 4   | 1  | bNumInterfaces      | number of interfaces in this configuration |
| 5   | 1  | bConfigurationValue | argument to SetConfiguration() |
| 6   | 1  | iConfiguration      | string index |
| 7   | 1  | bmAttributes        | D7 reserved, set to one ("must be set to one for historical reasons", lines 14422, 14427-14428); D6 self-powered; D5 remote wakeup; D4..0 reserved, reset to zero (lines 14422-14425) |
| 8   | 1  | bMaxPower           | bus current in **2 mA units**, "50 = 100 mA" (lines 14444-14445) |

Rules: a bus-powered-and-local-source configuration reports non-zero bMaxPower and sets D6 (lines 14430-14437).
A device may have several configuration descriptors; each has one or more interfaces; an endpoint is not shared
between interfaces of one configuration unless used by alternate settings of the same interface (lines
14380-14383).

CCID link: dwFeatures bit 0x00100000 (USB wake-up on card insertion/removal) requires "bit D5 in bmAttributes of
the Standard Configuration Descriptor must be set to 1" (`usb-ccid-1-1 §5.1 (lines 977-978)`). The crate's
CCID validation therefore takes the configuration's remote-wakeup bit as an input.

### 2.4 Other_Speed_Configuration descriptor, bLength 9

`usb-20-specification §9.6.4 (lines 14469-14502)`, Table 9-11 (lines 14478-14498). "The structure of the
other_speed_configuration is identical to a configuration descriptor" (lines 14472-14473); only the type differs
(7). bmAttributes and bMaxPower are "Same as Configuration descriptor". Its wTotalLength covers the other-speed
interface/endpoint descriptors that follow it. Same parser, different type code; one Rust struct with a `kind`
discriminator is enough.

### 2.5 Interface Association descriptor (IAD), bLength 8, type 11 (0x0B)

NOT in USB2 (searched: no match for "Interface Association" or "bFirstInterface" in the USB2 text). Source:
`usb-32-revision-11-june-2022 §9.6.4 (lines 21179-21242)`, Table 9-24 (lines 21202-21231); type code 11 from
USB32 Table 9-6 (line 19417). The IAD's origin is a 2.0 ECN (IADDOC lines 44-46); IADDOC itself (lines 33-204)
has the use model and the device class codes but not the field table.

| Off | Sz | Field             | Meaning / rule |
|-----|----|-------------------|----------------|
| 0   | 1  | bLength           | 8 (derived from offsets; no literal in Table 9-24) |
| 1   | 1  | bDescriptorType   | 11 |
| 2   | 1  | bFirstInterface   | interface number of the first associated interface |
| 3   | 1  | bInterfaceCount   | number of contiguous associated interfaces |
| 4   | 1  | bFunctionClass    | "A value of zero is not allowed in this descriptor"; FFh vendor (lines 21216-21219 as laid out in the `.txt`; see garble note 8.1) |
| 5   | 1  | bFunctionSubClass | |
| 6   | 1  | bFunctionProtocol | |
| 7   | 1  | iFunction         | string index |

Rules (USB32 lines 21183-21200, IADDOC lines 189-201): required for each function that uses more than one
interface; must precede the interface descriptors (all alternate settings) it associates; the interface numbers
must be contiguous; bInterfaceCount counts interfaces, not alternate settings, `(M-N)+1`. The class fields "can be
the same as" those of any associated interface, preferably the first (lines 21196-21200).
Devices using an IAD should set bDeviceClass/SubClass/Protocol = EFh / 02h / 01h (IADDOC Table 1-1, lines
62-79; USB32 lines 21235-21242 "strongly recommended").

A single-interface CCID reader does not need an IAD; a composite device (reader plus another function) may carry
one. The crate must walk past it and associate it with the interfaces that follow.

### 2.6 Interface descriptor, bLength 9

`usb-20-specification §9.6.5 (lines 14503-14621)`, Table 9-12 (lines 14536-14620).

| Off | Sz | Field              | Meaning / rule |
|-----|----|--------------------|----------------|
| 0   | 1  | bLength            | 9 |
| 1   | 1  | bDescriptorType    | 4 |
| 2   | 1  | bInterfaceNumber   | zero-based index among concurrent interfaces |
| 3   | 1  | bAlternateSetting  | the default setting "is always alternate setting zero" (line 14513) |
| 4   | 1  | bNumEndpoints      | endpoints used, "excluding endpoint zero"; zero means only the default control pipe (lines 14556-14562, 14527-14530) |
| 5   | 1  | bInterfaceClass    | 0 reserved; FFh vendor; others assigned (lines 14564-14573) |
| 6   | 1  | bInterfaceSubClass | must be 0 when class is 0 (lines 14581-14582) |
| 7   | 1  | bInterfaceProtocol | 0 = no class protocol; FFh vendor (lines 14611-14617) |
| 8   | 1  | iInterface         | string index |

Alternate settings: a separate interface descriptor plus its endpoints for each setting, same bInterfaceNumber,
increasing bAlternateSetting (lines 14517-14525). An interface descriptor "is always returned as part of a
configuration descriptor" (line 14509).

### 2.7 Endpoint descriptor, bLength 7

`usb-20-specification §9.6.6 (lines 14622-14836)`, Table 9-13 (lines 14631-14751), Table 9-14 (lines 14820-14832).
"There is never an endpoint descriptor for endpoint zero" (line 14628).

| Off | Sz | Field            | Meaning / rule |
|-----|----|------------------|----------------|
| 0   | 1  | bLength          | 7 (CCID Table literal 07h, lines 1066, 1106, 1147) |
| 1   | 1  | bDescriptorType  | 5 |
| 2   | 1  | bEndpointAddress | bits 3..0 endpoint number; bits 6..4 reserved, reset to zero; bit 7 direction, 0 = OUT, 1 = IN, "ignored for control endpoints" (lines 14639-14649) |
| 3   | 1  | bmAttributes     | bits 1..0 transfer type: 00 control, 01 isochronous, 10 bulk, 11 interrupt. Bits 5..2 reserved, "must be set to zero" unless isochronous (sync type bits 3..2, usage type bits 5..4). Bits 7..6 reserved, reset to zero. "Reserved bits must be ignored by the host" (lines 14658-14688) |
| 4   | 2  | wMaxPacketSize   | bits 10..0 = max packet size in bytes; bits 12..11 = additional transaction opportunities per microframe (00 none, 01 one more, 10 two more, 11 reserved) for high-speed isochronous and interrupt; bits 15..13 reserved, must be zero (lines 14709-14722). Table 9-14 (lines 14820-14832): with bits 12..11 = 01, bits 10..0 limited to 513-1024; = 10, 683-1024; = 11, N/A |
| 6   | 1  | bInterval        | per type and speed, below |

bInterval (lines 14726-14749), all quoted ranges from the table:

- full/high-speed isochronous: 1..16, period 2^(bInterval-1);
- full/low-speed interrupt: 1..255 (milliseconds);
- high-speed interrupt: 1..16, exponent form 2^(bInterval-1);
- high-speed bulk/control OUT: 0..255, maximum NAK rate, 0 = never NAKs (also lines 14834-14835: "only used for compliance").

The crate should expose raw bInterval plus a `fn interval(&self, speed: Speed) -> IntervalRule` helper only if
speed is supplied by the caller; the blob alone does not say which speed it was read at.

Typed helpers: `direction()`, `number()`, `transfer_type()`, `max_packet_size()` (bits 10..0),
`additional_transactions()` (bits 12..11), `reserved_bits_clean()`.

### 2.8 String descriptors

`usb-20-specification §9.6.7 (lines 14837-14884)`; Table 9-15 (lines 14855-14867), Table 9-16 (lines 14875-14883).

- String descriptor zero: bLength = N+2; type 3; then `wLANGID[0..x]`, 2 bytes each; "not NULL-terminated"; array
  size in bytes is bLength - 2 (lines 14852-14853, 14859-14867). A device that omits all strings "must not return
  an array of LANGID codes" (lines 14849-14850).
- Other strings: bLength = N+2; type 3; `bString` = N bytes of UNICODE (UTF-16LE, see the Unicode 3.0 reference in line
  14842; the spec says "UNICODE", the little-endian code unit order follows from rule 1); not NUL-terminated;
  length is bLength - 2 (lines 14872-14873).
- Crate policy (not quoted): a string descriptor whose bLength-2 is odd is `BadLength`; decoding is lossy into
  `char` iterator, never panicking on unpaired surrogates.

---------------------------------------------------------------------------------------------------

## 3. CCID

### 3.1 Interface descriptor profile for CCID

`usb-ccid-1-1 §4.3 (lines 737-778)`, Table 4.3-1 (lines 742-778); PDF p.16 matches.

| Off | Field              | CCID value |
|-----|--------------------|-----------|
| 0   | bLength            | 09h |
| 1   | bDescriptorType    | 04h |
| 4   | bNumEndpoints      | **02h** (bulk-IN + bulk-OUT) or **03h** (bulk-IN + bulk-OUT + interrupt-IN) |
| 5   | bInterfaceClass    | **0Bh** Smart Card Device Class |
| 6   | bInterfaceSubClass | 00h |
| 7   | bInterfaceProtocol | **00h** for CCID. "values 01h and 02h are reserved for Integrated Circuit(s) Cards Devices (USB-ICC) ... USB-ICCs are out of the scope of this specification" (lines 773-776) |
| 8   | iInterface         | index |

Device and configuration descriptors are the standard ones with no class information (§4.1, §4.2; lines 725-736).

### 3.2 Endpoints

`usb-ccid-1-1 §5.2 (lines 1038-1058)`, Table 5.2-1: "A CCID shall support a minimum of two endpoints in addition to
the default (control) endpoint: one bulk-out and one bulk-in. A CCID that reports ICC insertion or removal events
must also support an interrupt endpoint."

| Endpoint     | Dir | Option    | Role | Spec |
|--------------|-----|-----------|------|------|
| Bulk-OUT     | OUT | mandatory | command pipe  | §5.2.1 lines 1059-1098 |
| Bulk-IN      | IN  | mandatory | response pipe | §5.2.2 lines 1099-1136 |
| Interrupt-IN | IN  | optional (mandatory if cards are removable, lines 1141-1144) | event pipe | §5.2.3 lines 1137-1194 |

Per-endpoint constraints (all bLength 07h, type 05h; PDF pp.21-22 matches):

- Bulk-OUT: bEndpointAddress 01h..0Fh (bit 7 = 0); bmAttributes 02h; wMaxPacketSize "can be 8, 16, 32, 64, or 512
  bytes"; bInterval ignored at full speed; at high speed the maximum NAK rate, 0..255.
- Bulk-IN: bEndpointAddress 81h..8Fh; bmAttributes 02h; wMaxPacketSize 8/16/32/64/512; bInterval ignored at full
  speed.
- Interrupt-IN: bEndpointAddress 81h..8Fh and "must be different from the Bulk-IN endpoint address" (lines 1153-1155);
  bmAttributes 03h; full-speed wMaxPacketSize "at least 2h"; bInterval 1..255 ms at full speed, 255
  recommended; high speed 1..16 exponent form; bits 12..11 / 15..13 as in 2.7.
- Reserved bits 6..4 of every endpoint address "must be 0".
- The three endpoints are described individually; the CCID text does not state their order within the
  interface (ambiguity A2). The crate identifies them by (direction, transfer type), never by position.

### 3.3 Smart Card Device Class descriptor, bLength 54 (0x36), type 0x21

`usb-ccid-1-1 §5.1 (lines 785-1037)`, Table 5.1-1 (lines 790-1036). This table is garbled in the `.txt` (8.2); the
layout below was re-derived from `pdftotext -raw` of PDF pages 17-20 (`ccid_raw.txt`) and checked for
consistency: the sizes sum to 54 = 0x36 with no gaps and the offsets are strictly consecutive.

| Off | Sz | Field                  | Type  | Value / meaning |
|-----|----|------------------------|-------|-----------------|
| 0   | 1  | bLength                | u8    | 36h |
| 1   | 1  | bDescriptorType        | u8    | 21h "Functional Descriptor type" |
| 2   | 2  | bcdCCID                | BCD   | 0110h for Rev 1.1 (the text's example "2.10 is 0210h" is boilerplate) |
| 4   | 1  | bMaxSlotIndex          | u8    | index of highest slot; slots consecutive from 00h; "0Fh = 16 slots" |
| 5   | 1  | bVoltageSupport        | bitmap| bit0 (01h) 5.0V, bit1 (02h) 3.0V, bit2 (04h) 1.8V; other bits RFU |
| 6   | 4  | dwProtocols            | bitmap| upper word RFU = 0000h; 0001h = T=0, 0002h = T=1; other bits reserved, must be zero. "00000003h indicates support for T = 0 and T = 1." |
| 10  | 4  | dwDefaultClock         | u32   | kHz; 3580 = 00000DFCh. Clock used when reading the ATR |
| 14  | 4  | dwMaximumClock         | u32   | kHz; 14320 = 000037F0h |
| 18  | 1  | bNumClockSupported     | u8    | 0 means "default and maximum only"; if more than one frequency, PC_to_RDR_SetDataRateAndClockFrequency must be implemented |
| 19  | 4  | dwDataRate             | u32   | bps; 9600 = 00002580h |
| 23  | 4  | dwMaxDataRate          | u32   | bps; 115200 = 0001C200h |
| 27  | 1  | bNumDataRatesSupported | u8    | 0 means every rate between dwDataRate and dwMaxDataRate |
| 28  | 4  | dwMaxIFSD              | u32   | maximum IFSD for T=1 |
| 32  | 4  | dwSynchProtocols       | bitmap| upper word RFU = 0000h; 0001h 2-wire, 0002h 3-wire, 0004h I2C; "this release ... does not support" them so lower word = 0000h (footnote 1) |
| 36  | 4  | dwMechanical           | bitmap| 00000000h none; 01h card accept; 02h card ejection; 04h card capture; 08h card lock/unlock (footnote 2: motorised functions not standardised in this release) |
| 40  | 4  | dwFeatures             | bitmap| see 3.4 |
| 44  | 4  | dwMaxCCIDMessageLength | u32   | extended-APDU level: between 261+10 and 65544+10; otherwise minimum is wMaxPacketSize of the Bulk-OUT endpoint |
| 48  | 1  | bClassGetResponse      | u8    | meaningful only for APDU levels; class byte for Get Response over T=0; FFh = echo the APDU's class |
| 49  | 1  | bClassEnvelope         | u8    | meaningful only for extended-APDU level; class byte for Envelope; FFh = echo |
| 50  | 2  | wLcdLayout             | u16   | XXYYh: XX lines, YY characters per line; 0000h = no LCD |
| 52  | 1  | bPINSupport            | bitmap| 00h..03h: 01h PIN Verification, 02h PIN Modification |
| 53  | 1  | bMaxCCIDBusySlots      | u8    | 01h..FFh; 01h if no command queuing (footnote 5) |

Total = 54 bytes. The spelling in the CCID text for ICCD is `bClassEnveloppe` / `bPinSupport` (ICCD lines 541, 545);
treat as typos of the same fields.

Companion rule (§3.1.3, lines 550-557): the host may have up to bMaxCCIDBusySlots commands outstanding on different
slots.

### 3.4 dwFeatures bit meanings (offset 40)

`usb-ccid-1-1 §5.1 (lines 919-987)`; PDF p.19 matches.

| Mask        | Meaning |
|-------------|---------|
| 0x00000000  | no special characteristics |
| 0x00000001  | **not defined** in the table (reserved) |
| 0x00000002  | automatic parameter configuration based on ATR data |
| 0x00000004  | automatic activation of ICC on inserting |
| 0x00000008  | automatic ICC voltage selection |
| 0x00000010  | automatic ICC clock frequency change per active parameters (footnote 3: if absent, clock change goes through the proprietary PC_to_RDR_Escape) |
| 0x00000020  | automatic baud rate change per active parameters (footnote 3: likewise) |
| 0x00000040  | automatic parameters negotiation by the CCID (warm/cold resets or PPS, proprietary algorithm); with it present "the host shall not try to change the FI, DI, and protocol currently selected" |
| 0x00000080  | automatic PPS made by the CCID according to active parameters |
| 0x00000100  | CCID can set ICC in clock stop mode |
| 0x00000200  | NAD value other than 00 accepted (T=1) |
| 0x00000400  | automatic IFSD exchange as first exchange (T=1) |
| 0x00010000  | TPDU level exchanges |
| 0x00020000  | short APDU level exchange |
| 0x00040000  | short and extended APDU level exchange |
| 0x00100000  | USB wake-up signalling supported on card insertion and removal (selective suspend) |

Rules stated there:

- At most one of 0x00010000 / 0x00020000 / 0x00040000 may be present; none of them means **character** level.
- At most one of 0x00000040 / 0x00000080.
- "When an APDU level for exchanges is selected, one of the values 00000040h or 00000080h must be present, as well as
  the value 00000002h" (lines 968-970).
- With 0x00100000, bmAttributes D5 of the configuration descriptor must be 1 (lines 977-978).
- Footnote 4 (lines 985-987): a TPDU-level CCID declaring neither 0x40 nor 0x80 must do the PPS exchange with a TPDU.
- Bits not listed (0x800, 0x1000..0x8000, 0x00080000, 0x00200000 and up) are not defined in Rev 1.1; expose them via
  `unknown_bits()` and do not fail on them. In particular the ICCD uses 0x0800 (3.6).

### 3.5 Proposed validation rules for the CCID descriptor

Hard (return `Err`): bLength < 54; bDescriptorType != 0x21.

Soft (return `Violation`s from `validate(&self, ctx)`; never refuse to parse, real readers are sloppy):

| Rule | Source |
|------|--------|
| dwProtocols upper word and bits other than 0x1/0x2 are zero | §5.1 |
| bVoltageSupport has no bits above 0x04 | §5.1 |
| dwSynchProtocols == 0 | §5.1 footnote 1 |
| more than one exchange-level bit in dwFeatures | §5.1 |
| both 0x40 and 0x80 in dwFeatures | §5.1 |
| APDU level set without (0x40 or 0x80) and 0x02 | §5.1 |
| 0x00100000 set but configuration bmAttributes D5 clear (needs the configuration as context) | §5.1 |
| dwMaxCCIDMessageLength outside range at extended level; below Bulk-OUT wMaxPacketSize otherwise (needs the endpoints) | §5.1 |
| bPINSupport > 3 | §5.1 |
| bMaxCCIDBusySlots == 0 | §5.1 (range 01h-FFh) |
| bNumEndpoints not 2 or 3, no bulk-IN, no bulk-OUT, interrupt EP number equals bulk-IN number | §4.3, §5.2 |
| ICC removable (cannot know) but no interrupt endpoint: not checkable; do not report | §5.2.3 |

### 3.6 ICCD, and telling it apart from CCID

`smart-card-iccd-version-10` shares class code 0Bh, subclass 00h, descriptor type 0x21, bLength 36h and the same 54-byte
layout with CCID (ICCD §5.1 "mapped on the Smart Card Device Class descriptors", lines 433-441; Table 5.1-1 lines
443-551). It is therefore NOT enough to see class 0Bh and a 0x21 descriptor. Differences, all from ICCD:

| Aspect | CCID Rev 1.1 | ICCD Rev 1.0 |
|--------|--------------|--------------|
| bInterfaceProtocol | 00h (CCID §4.3) | 00h = bulk transfers (optional interrupt-IN); 01h = control transfers version A (no interrupt-IN); 02h = control transfers version B (optional interrupt-IN) (ICCD Table 4.3-1, lines 418-422) |
| bNumEndpoints | 02h or 03h | 00h, 01h, 02h or 03h (00h: control only; 01h: interrupt-IN only) (ICCD lines 398-411) |
| bAlternateSetting | any | 00h; "Alternate settings are not supported" (line 396) |
| Device descriptor class | not constrained | 0/0/0 (Table 4.1-1) |
| Bulk endpoint wMaxPacketSize | 8, 16, 32, 64 or 512 | 8, 16, 32 or 64 (ICCD lines 608-609, 638-639) |
| Bulk bInterval | ignored (FS) / NAK rate (HS) | 00h "Does not apply to Bulk endpoints" (lines 611, 641) |
| Control-endpoint class requests | ABORT 01h, GET_CLOCK_FREQUENCIES 02h, GET_DATA_RATES 03h (CCID §5.3 Table 5.3-1, lines 1199-1207) | Version A: ICC_POWER_ON 62h IN, ICC_POWER_OFF 63h OUT, XFR_BLOCK 65h OUT, DATA_BLOCK 6Fh IN, GET_ICC_STATUS A0h IN (Table 6.2-1, lines 1132-1145). Version B: ICC_POWER_ON 62h OUT, ICC_POWER_OFF 63h OUT, XFR_BLOCK 65h OUT, DATA_BLOCK 6Fh IN, SLOT_STATUS 81h IN (Table 6.2-8, lines 1567-1590) |
| Bulk messages | full CCID set | only PC_to_RDR_IccPowerOn / IccPowerOff / XfrBlock and their responses (ICCD Table 6.1-1, lines 718-728) |

Class-descriptor values fixed by ICCD (Table 5.1-1; `iccd_raw.txt` PDF p.12-13 matches):

| Field | ICCD value |
|-------|-----------|
| bcdCCID | 0110h |
| bMaxSlotIndex | 00h ("regarded as a single slot CCID") |
| bVoltageSupport | 01h ("fixed to 01h for legacy reason") |
| dwProtocols | 00000001h (T=0) or 00000002h (T=1) |
| dwDefaultClock, dwMaximumClock | 00000DFCh (3580) |
| bNumClockSupported | 00h |
| dwDataRate, dwMaxDataRate | 00002580h (9600) |
| bNumDataRatesSupported | 00h |
| dwMaxIFSD | 000000FEh for T=1; any for T=0 |
| dwSynchProtocols, dwMechanical | 0 |
| dwFeatures | lower word **0840h** ("host will only send requests that are valid for the USB-ICC"); upper word 0000h character level, 0002h short APDU, 0004h short and extended APDU, i.e. 00000840h / 00020840h / 00040840h |
| dwMaxCCIDMessageLength | bulk: 261+10 .. 65544+10; control: 261 .. 65544 |
| bClassGetResponse, bClassEnvelope | FFh |
| wLcdLayout, bPINSupport | 0000h, 00h |
| bMaxCCIDBusySlots | 01h |

Recommended classifier (crate-level design, the order matters):

1. Interface not (class 0Bh, subclass 00h): not a smart-card interface.
2. protocol 01h -> `IccdControlA`; protocol 02h -> `IccdControlB`; other non-zero -> `Unknown` (CCID line 775: reserved).
3. protocol 00h and bNumEndpoints in {0,1}: CCID requires 2 or 3 and ICCD's own Table 4.3-1 pairs 0/1 endpoints
   with control-transfer modes, so report `Unknown` with the reason (neither text defines this combination; A7).
4. protocol 00h with 2 or 3 endpoints: ambiguous by the interface alone. Look at the class descriptor: if
   bMaxSlotIndex == 0 AND bVoltageSupport == 01h AND (dwFeatures & 0xFFFF) == 0x0840 AND bMaxCCIDBusySlots == 1
   then `IccdBulk` (heuristic; 0x0800 is undefined in CCID 1.1, so a real CCID reader with exactly this low word
   would be odd but is not excluded by the text); otherwise `Ccid`.

Return both the verdict and the evidence (`Classification { kind, confidence: Certain | Heuristic, reasons }`).

---------------------------------------------------------------------------------------------------

## 4. Rust API sketch (types and signatures only)

Crate: `usb-descriptors`, `#![forbid(unsafe_code)]`, `#![no_std]` by default, feature `alloc` for builders that
return `Vec<u8>`, feature `std` for `std::error::Error`. Zero-copy: views borrow `&'a [u8]`.

```rust
// ---- codes -------------------------------------------------------------------------------------
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct DescriptorType(pub u8);
impl DescriptorType {
    pub const DEVICE: Self = Self(1);                    // USB2 Table 9-5
    pub const CONFIGURATION: Self = Self(2);
    pub const STRING: Self = Self(3);
    pub const INTERFACE: Self = Self(4);
    pub const ENDPOINT: Self = Self(5);
    pub const DEVICE_QUALIFIER: Self = Self(6);
    pub const OTHER_SPEED_CONFIGURATION: Self = Self(7);
    pub const INTERFACE_POWER: Self = Self(8);
    pub const INTERFACE_ASSOCIATION: Self = Self(11);    // USB32 Table 9-6
    pub const SMART_CARD: Self = Self(0x21);             // CCID Table 5.1-1; class-scoped, see 5.3
}
pub mod class { pub const SMART_CARD: u8 = 0x0B; pub const VENDOR: u8 = 0xFF; pub const MISC: u8 = 0xEF; }

// ---- errors ------------------------------------------------------------------------------------
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Fewer bytes remain than the header or bLength requires.
    Truncated { offset: usize, needed: usize, available: usize },
    /// bLength < 2 (cannot advance) or < the size this descriptor kind defines, or odd string payload.
    BadLength { offset: usize, kind: Kind, b_length: u8, min: u8 },
    /// bDescriptorType is not the one the typed parser was asked for.
    BadType { offset: usize, found: u8, expected: DescriptorType },
    /// Configuration wTotalLength < 9, or a descriptor straddles it.
    BadTotalLength { w_total_length: u16, reason: TotalLengthProblem },
    /// A build input does not fit the field (e.g. string > 126 UTF-16 units, buffer too small).
    Build(BuildError),
}
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TotalLengthProblem { BelowHeader, EndsInsideDescriptor { offset: usize }, ExceedsInput { available: usize } }
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind { Device, DeviceQualifier, Configuration, OtherSpeedConfiguration, Interface,
                InterfaceAssociation, Endpoint, String, Ccid, Unknown(u8) }

// ---- raw layer: iteration by bLength ------------------------------------------------------------
#[derive(Copy, Clone, Debug)]
pub struct RawDescriptor<'a> { pub offset: usize, pub descriptor_type: DescriptorType, pub bytes: &'a [u8] /* len == bLength */ }
impl<'a> RawDescriptor<'a> {
    pub fn b_length(&self) -> u8;
    pub fn payload(&self) -> &'a [u8];                    // bytes[2..]
}
pub struct RawDescriptors<'a> { /* remaining slice + running offset; stops after the first Err */ }
impl<'a> RawDescriptors<'a> { pub fn new(bytes: &'a [u8]) -> Self; }
impl<'a> Iterator for RawDescriptors<'a> { type Item = Result<RawDescriptor<'a>, Error>; }

// ---- typed views (each: fn parse(raw: RawDescriptor<'a>) -> Result<Self, Error>) ------------------
pub struct DeviceDescriptor<'a>(/* &'a [u8; >=18] */);
impl DeviceDescriptor<'_> {
    pub fn bcd_usb(&self) -> u16;        pub fn device_class(&self) -> u8;     pub fn device_sub_class(&self) -> u8;
    pub fn device_protocol(&self) -> u8; pub fn max_packet_size0(&self) -> u8;
    pub fn vendor_id(&self) -> u16;      pub fn product_id(&self) -> u16;      pub fn bcd_device(&self) -> u16;
    pub fn manufacturer_index(&self) -> u8; pub fn product_index(&self) -> u8; pub fn serial_index(&self) -> u8;
    pub fn num_configurations(&self) -> u8;
    pub fn issues(&self) -> impl Iterator<Item = Issue>;  // soft checks (2.1)
}
pub struct DeviceQualifier<'a>(..);          // 10 bytes; same style of accessors, reserved() -> u8
pub struct ConfigurationHeader<'a>(..);      // used for both CONFIGURATION and OTHER_SPEED_CONFIGURATION
impl ConfigurationHeader<'_> {
    pub fn is_other_speed(&self) -> bool;    pub fn total_length(&self) -> u16;
    pub fn num_interfaces(&self) -> u8;      pub fn configuration_value(&self) -> u8;
    pub fn configuration_index(&self) -> u8;
    pub fn attributes(&self) -> ConfigAttributes;     // .self_powered() .remote_wakeup() .reserved_bit7_set()
    pub fn max_power_ma(&self) -> u16;                // raw * 2
}
pub struct InterfaceAssociation<'a>(..);     // first_interface() interface_count() function_class() .. function_index()
pub struct InterfaceDescriptor<'a>(..);      // number() alternate_setting() num_endpoints() class() sub_class() protocol() index()
pub struct EndpointDescriptor<'a>(..);
impl EndpointDescriptor<'_> {
    pub fn address(&self) -> u8;             pub fn number(&self) -> u8;           pub fn direction(&self) -> Direction;
    pub fn transfer_type(&self) -> TransferType;       // Control, Isochronous, Bulk, Interrupt
    pub fn max_packet_size(&self) -> u16;    // bits 10..0
    pub fn additional_transactions(&self) -> u8;       // bits 12..11, value 3 is reserved
    pub fn interval(&self) -> u8;            pub fn reserved_bits_clean(&self) -> bool;
}
pub enum Direction { Out, In }
pub enum TransferType { Control, Isochronous, Bulk, Interrupt }
pub struct StringDescriptor<'a>(..);
impl<'a> StringDescriptor<'a> {
    pub fn lang_ids(&self) -> Option<impl Iterator<Item = u16> + 'a>;   // meaningful only for index 0, caller says so
    pub fn chars(&self) -> impl Iterator<Item = char> + 'a;             // lossy UTF-16LE
}

// ---- configuration walker (context-aware) --------------------------------------------------------
pub struct Configuration<'a> { /* validated header + exactly wTotalLength bytes */ }
impl<'a> Configuration<'a> {
    pub fn parse(blob: &'a [u8]) -> Result<Self, Error>;     // header + wTotalLength checks only
    pub fn header(&self) -> ConfigurationHeader<'a>;
    pub fn trailing(&self) -> &'a [u8];                      // bytes beyond wTotalLength (ignored, exposed)
    pub fn descriptors(&self) -> Descriptors<'a>;            // typed, in order
    pub fn interfaces(&self) -> Interfaces<'a>;              // grouped: one item per (interface, alt setting)
}
pub enum Descriptor<'a> {
    Interface(InterfaceDescriptor<'a>), InterfaceAssociation(InterfaceAssociation<'a>),
    Endpoint(EndpointDescriptor<'a>), SmartCard(CcidDescriptor<'a>),
    /// Standard-framed but not understood here (class- or vendor-specific, USB3, ...). Skipped by bLength.
    Other(RawDescriptor<'a>),
}
pub struct Descriptors<'a>; impl<'a> Iterator for Descriptors<'a> { type Item = Result<Descriptor<'a>, Error>; }

pub struct InterfaceView<'a> {
    pub interface: InterfaceDescriptor<'a>,
    pub association: Option<InterfaceAssociation<'a>>,
    pub class_specific: ClassSpecific<'a>,        // iterator of RawDescriptor not endpoints, in order
    pub endpoints: Endpoints<'a>,                 // iterator of EndpointDescriptor
}
impl<'a> InterfaceView<'a> {
    pub fn smart_card(&self) -> Option<Result<CcidDescriptor<'a>, Error>>;   // type 0x21 and class 0x0B only
    pub fn issues(&self) -> impl Iterator<Item = Issue>;                      // bNumEndpoints != found, etc.
}

// ---- CCID ----------------------------------------------------------------------------------------
pub const CCID_DESCRIPTOR_LEN: usize = 54;
pub struct CcidDescriptor<'a>(/* &'a [u8; 54] prefix of the descriptor */);
impl<'a> CcidDescriptor<'a> {
    pub fn parse(raw: RawDescriptor<'a>) -> Result<Self, Error>;       // BadLength if < 54, BadType if != 0x21
    pub fn bcd_ccid(&self) -> u16;               pub fn max_slot_index(&self) -> u8;
    pub fn slot_count(&self) -> u16;                                   // max_slot_index + 1
    pub fn voltage_support(&self) -> VoltageSupport;                   // v5_0() v3_0() v1_8() unknown_bits()
    pub fn protocols(&self) -> Protocols;                              // t0() t1() unknown_bits()
    pub fn default_clock_khz(&self) -> u32;      pub fn maximum_clock_khz(&self) -> u32;
    pub fn num_clocks_supported(&self) -> u8;
    pub fn data_rate_bps(&self) -> u32;          pub fn max_data_rate_bps(&self) -> u32;
    pub fn num_data_rates_supported(&self) -> u8;
    pub fn max_ifsd(&self) -> u32;
    pub fn synch_protocols(&self) -> SynchProtocols;                   // two_wire() three_wire() i2c()
    pub fn mechanical(&self) -> Mechanical;                            // accept() eject() capture() lock()
    pub fn features(&self) -> Features;
    pub fn max_message_length(&self) -> u32;
    pub fn class_get_response(&self) -> u8;      pub fn class_envelope(&self) -> u8;     // 0xFF = echo
    pub fn lcd_layout(&self) -> Option<LcdLayout>;                     // None when 0x0000
    pub fn pin_support(&self) -> PinSupport;                           // verification() modification()
    pub fn max_busy_slots(&self) -> u8;
    pub fn validate(&self, ctx: &CcidContext<'_>) -> impl Iterator<Item = CcidViolation>;  // 3.5
}
#[derive(Copy, Clone, Debug, PartialEq, Eq)] pub struct Features(pub u32);
impl Features {
    pub const AUTO_PARAMS_FROM_ATR: u32 = 0x0000_0002;   pub const AUTO_ACTIVATION: u32     = 0x0000_0004;
    pub const AUTO_VOLTAGE: u32        = 0x0000_0008;    pub const AUTO_CLOCK: u32          = 0x0000_0010;
    pub const AUTO_BAUD: u32           = 0x0000_0020;    pub const AUTO_PARAM_NEGOTIATION: u32 = 0x0000_0040;
    pub const AUTO_PPS: u32            = 0x0000_0080;    pub const CLOCK_STOP: u32          = 0x0000_0100;
    pub const NAD_NONZERO: u32         = 0x0000_0200;    pub const AUTO_IFSD: u32           = 0x0000_0400;
    pub const LEVEL_TPDU: u32          = 0x0001_0000;    pub const LEVEL_SHORT_APDU: u32    = 0x0002_0000;
    pub const LEVEL_EXT_APDU: u32      = 0x0004_0000;    pub const WAKEUP_ON_INSERT: u32    = 0x0010_0000;
    pub fn bits(self) -> u32;
    pub fn auto_params_from_atr(self) -> bool;  pub fn auto_activation(self) -> bool;  pub fn auto_voltage(self) -> bool;
    pub fn auto_clock(self) -> bool;  pub fn auto_baud(self) -> bool;  pub fn auto_param_negotiation(self) -> bool;
    pub fn auto_pps(self) -> bool;    pub fn clock_stop(self) -> bool; pub fn nad_nonzero(self) -> bool;
    pub fn auto_ifsd(self) -> bool;   pub fn wakeup_on_insert_remove(self) -> bool;
    pub fn exchange_level(self) -> ExchangeLevel;
    pub fn unknown_bits(self) -> u32;            // everything not in the table above
}
pub enum ExchangeLevel { Character, Tpdu, ShortApdu, ShortAndExtendedApdu, Invalid(u32 /* mask of the several set */) }
pub struct CcidContext<'a> { pub config_remote_wakeup: Option<bool>, pub endpoints: &'a [EndpointDescriptor<'a>] }
pub enum CcidViolation { /* one variant per row of 3.5, each carrying the offending value */ }

// ---- classification ------------------------------------------------------------------------------
pub enum SmartCardKind { Ccid, IccdBulk, IccdControlA, IccdControlB, Unknown }
pub struct Classification { pub kind: SmartCardKind, pub certain: bool, pub reasons: &'static [&'static str] }
pub fn classify(iface: &InterfaceView<'_>) -> Option<Classification>;   // None when not class 0x0B / sub 0x00

// ---- builders (write exactly what the field tables define) -----------------------------------------
pub trait Encode { const LEN: usize; fn encode_into(&self, out: &mut [u8]) -> Result<usize, Error>; }
// fixed-size owned structs for device/qualifier/config header/interface/endpoint/iad/ccid implement Encode;
// ConfigurationBuilder (feature "alloc") assembles header + children and fills wTotalLength itself:
pub struct ConfigurationBuilder { /* .interface(..).class_specific(raw).endpoint(..) ... */ }
impl ConfigurationBuilder { pub fn build(self) -> Result<alloc::vec::Vec<u8>, Error>; }  // Err if total > u16::MAX
```

Design rules behind the sketch:

- The raw iterator is total: it yields `Err` once then `None`; it never panics, never allocates, never reads
  past the slice.
- Typed parsing never rejects surplus bLength (rule 3); the raw iterator still advances by bLength.
- The configuration walker uses the *current interface's class* to decide whether type 0x21 is a CCID
  descriptor (5.3); otherwise it yields `Other`.
- `Configuration::parse` checks: len >= 9, type 2 or 7, bLength >= 9, wTotalLength >= bLength, wTotalLength <= input
  length. The walker checks that no descriptor crosses wTotalLength. Bytes after wTotalLength are exposed via
  `trailing()`, not parsed.
- Soft problems (bNumEndpoints disagrees with the endpoints found, reserved bits, bad bMaxPacketSize0) are `Issue`s,
  not parse errors.

---------------------------------------------------------------------------------------------------

## 5. Context rules for walking a configuration

### 5.1 Grouping

Interface N alt A owns every descriptor after it until the next INTERFACE, IAD, or the end of wTotalLength.
Endpoint descriptors in that run are its endpoints; any other type is class-specific. Spec basis: USB2 §9.4.3 lines
13783-13787 and §9.5 lines 14170-14173.

### 5.2 IAD association

An IAD applies to the `bInterfaceCount` interfaces starting at `bFirstInterface` (all alternate settings); it
precedes them (USB32 lines 21193-21195). Descriptors between the configuration descriptor and the first
interface or IAD are "global" and belong to every function (IADDOC lines 180-187).

### 5.3 Type 0x21 is not unique

CCID's class descriptor type is 0x21; HID's class descriptor type is also 0x21 (`device-class-definition-hid-111`
lines 2240, 3231). A walker must therefore interpret 0x21 by the class of the enclosing interface (0x0B -> CCID/ICCD).
This follows from the type table only listing 1-8 as standard (USB2) and class types being class-scoped.
(The statement that class-specific types are scoped by interface class is my reading of USB2 §9.5 and §9.7.1; the
specs do not state it in so many words, see A4.)

---------------------------------------------------------------------------------------------------

## 6. Test vectors

Every byte string below was **constructed by me from the field tables** (script `gen_vectors.py` in this
directory, which packs the fields with `struct` and prints the hex). None was captured from a device. Vendor ID
0x1234 and product ID 0xABCD are made-up placeholders. Bytes are hex, little-endian as on the wire; offsets as in
the tables.

### 6.1 Positive vectors, one per descriptor

| ID | Bytes | Catches |
|----|-------|---------|
| V-DEV (18) | `12 01 00 02 00 00 00 08 34 12 CD AB 00 01 01 02 03 01` | little-endian swaps for bcdUSB (0x0200), idVendor (0x1234), idProduct (0xABCD), bcdDevice (0x0100); off-by-one on iManufacturer/iProduct/iSerialNumber (1,2,3) and bNumConfigurations at offset 17 |
| V-QUAL (10) | `0A 06 00 02 00 00 00 40 01 00` | confusing offset 7 (bMaxPacketSize0 = 0x40) with offset 8 (bNumConfigurations = 1); bReserved = 0 at offset 9 |
| V-CFG (9) | `09 02 5D 00 01 01 00 A0 32` | wTotalLength 0x005D read big-endian (0x5D00); bmAttributes 0xA0 -> D7 set, D6 clear, D5 set (remote wakeup); bMaxPower 0x32 -> 100 mA, not 50 mA |
| V-OSC (9) | `09 07 19 00 01 01 00 80 32` | type 7 accepted by the same parser; D5 clear here (0x80). wTotalLength 25 = 9 + 9 + 7 (one interface, one endpoint), reader must not demand a CONFIGURATION type |
| V-IF-CCID (9) | `09 04 00 00 03 0B 00 00 04` | class 0x0B at offset 5, sub 0 at 6, protocol 0 at 7, bNumEndpoints 3 at offset 4, iInterface 4 at 8; class and endpoint count confusion |
| V-IF-ICCD-A (9) | `09 04 00 00 00 0B 00 01 00` | ICCD version A (bNumEndpoints 0, protocol 01h): classifier must not call it CCID |
| V-IAD (8) | `08 0B 00 01 0B 00 00 05` | type 11, bFirstInterface 0, bInterfaceCount 1, function class 0x0B, iFunction 5. Catches a parser that treats type 0x0B as a class code, and one that expects bLength 9 |
| V-EP-BO (7) | `07 05 01 02 40 00 00` | OUT (bit 7 clear), number 1, bulk, wMaxPacketSize 0x0040 LE, bInterval 0 |
| V-EP-BI (7) | `07 05 82 02 40 00 00` | IN number 2 (0x82), direction bit 7 |
| V-EP-INT (7) | `07 05 83 03 08 00 FF` | interrupt (bits 1..0 = 11), wMaxPacketSize 8 (>= 2), bInterval 255; interrupt number differs from bulk-IN number |
| V-STR0 (4) | `04 03 09 04` | LANGID array of one entry 0x0409; length N+2 with N=2 |
| V-STR (8) | `08 03 41 00 42 00 43 00` | UTF-16LE "ABC"; payload length bLength-2 = 6, no NUL terminator |

### 6.2 CCID class descriptors (54 bytes each), constructed

V-CCID-SHORTAPDU, an ordinary short-APDU reader, one slot, with wake-up:

```
36 21 10 01 00 07 03 00 00 00 FC 0D 00 00 F0 37 00 00 00 80 25 00 00 00 C2 01 00 00 FE 00 00 00
00 00 00 00 00 00 00 00 BE 00 12 00 0F 01 00 00 FF FF 00 00 00 01
```

Field readout: bcdCCID 0x0110; bMaxSlotIndex 0 (1 slot); bVoltageSupport 0x07 (5.0/3.0/1.8 V); dwProtocols 3
(T=0,T=1); dwDefaultClock 3580 kHz; dwMaximumClock 14320; bNumClockSupported 0; dwDataRate 9600; dwMaxDataRate
115200; bNumDataRatesSupported 0; dwMaxIFSD 254; dwSynchProtocols 0; dwMechanical 0; dwFeatures **0x001200BE**
(= 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x80 | 0x00020000 short-APDU | 0x00100000 wake-up); dwMaxCCIDMessageLength 271;
bClassGetResponse FFh; bClassEnvelope FFh; wLcdLayout 0; bPINSupport 0; bMaxCCIDBusySlots 1.
It satisfies every rule of 3.4 (APDU level with 0x80 and 0x02; one level bit; 0x40 and 0x80 not both).
Catches: field offsets (every multi-byte field at the offsets of 3.3; dwFeatures at 40, dwMaxCCIDMessageLength at 44,
wLcdLayout at 50), a descriptor read as 53 or 55 bytes, dwFeatures decoded as bytes in the wrong order, exchange
level taken from the wrong bits (it must come out ShortApdu, not TPDU).

V-CCID-PINPAD, PIN pad with LCD, two busy slots allowed:

```
36 21 10 01 01 03 03 00 00 00 FC 0D 00 00 F0 37 00 00 00 80 25 00 00 00 C2 01 00 00 FE 00 00 00
00 00 00 00 00 00 00 00 8E 00 01 00 0F 01 00 00 FF FF 10 02 03 02
```

bMaxSlotIndex 1 (2 slots); bVoltageSupport 3 (5.0 and 3.0 V only); dwFeatures 0x0001008E (= 0x02|0x04|0x08|0x80 plus
0x00010000 TPDU level); wLcdLayout bytes `10 02` = 0x0210 -> XX = 2 lines, YY = 16 characters (a byte-order slip
yields 16 lines of 2); bPINSupport 3 (verify and modify); bMaxCCIDBusySlots 2.
The text requires 0x02 only when an APDU level is selected (§5.1 lines 968-970), so this TPDU-level vector is valid;
it also catches a validator that wrongly demands 0x02 at TPDU level.

V-ICCD-BULK, the ICCD class descriptor values of 3.6 (short APDU, T=1):

```
36 21 10 01 00 01 02 00 00 00 FC 0D 00 00 FC 0D 00 00 00 80 25 00 00 80 25 00 00 00 FE 00 00 00
00 00 00 00 00 00 00 00 40 08 02 00 0F 01 00 00 FF FF 00 00 00 01
```

Constructed from ICCD Table 5.1-1; dwFeatures = 0x00020840. Catches: the classifier fingerprint
(bMaxSlotIndex 0, bVoltageSupport 1, low word 0x0840, bMaxCCIDBusySlots 1) and a validator that wrongly flags the
undefined-in-CCID bit 0x0800 as an error (it must only appear in `unknown_bits()`). Note the ICCD value
0x00020840 contains 0x40 (auto parameter negotiation) but not 0x02, which a strict CCID APDU-level rule would flag; this
shows the CCID rule must not be applied once the descriptor is classified as ICCD (ambiguity A5).

### 6.3 Full configuration blob for a plausible CCID reader (93 bytes), constructed

Layout: configuration (9) + interface (9) + CCID class descriptor (54, V-CCID-SHORTAPDU) + Bulk-OUT (7) + Bulk-IN (7)
+ Interrupt-IN (7) = 93 = 0x5D.

```
off 00: 09 02 5D 00 01 01 00 A0 32                                     CONFIGURATION  wTotalLength=93 bNumInterfaces=1 value=1 attr=A0 maxpower=50
off 09: 09 04 00 00 03 0B 00 00 04                                     INTERFACE 0 alt 0, 3 endpoints, class 0B/00/00, iInterface 4
off 18: 36 21 10 01 00 07 03 00 00 00 FC 0D 00 00 F0 37 00 00 00 80    CCID class descriptor (54 bytes, offsets 18..71)
off 38: 25 00 00 00 C2 01 00 00 FE 00 00 00 00 00 00 00 00 00 00 00
off 58: BE 00 12 00 0F 01 00 00 FF FF 00 00 00 01
off 72: 07 05 01 02 40 00 00                                           ENDPOINT 1 OUT bulk, 64
off 79: 07 05 82 02 40 00 00                                           ENDPOINT 2 IN  bulk, 64
off 86: 07 05 83 03 08 00 FF                                           ENDPOINT 3 IN  interrupt, 8, interval 255
```

As one string:

```
09 02 5D 00 01 01 00 A0 32 09 04 00 00 03 0B 00 00 04 36 21 10 01 00 07 03 00 00 00 FC 0D 00 00 F0 37 00 00
00 80 25 00 00 00 C2 01 00 00 FE 00 00 00 00 00 00 00 00 00 00 00 BE 00 12 00 0F 01 00 00 FF FF 00 00 00 01
07 05 01 02 40 00 00 07 05 82 02 40 00 00 07 05 83 03 08 00 FF
```

Expected walk: 6 descriptors; descriptors at offsets 0, 9, 18, 72, 79, 86 with lengths 9, 9, 54, 7, 7, 7; sum 93 =
wTotalLength; `interfaces()` yields one view (interface 0, alt 0) whose `smart_card()` is Some(CcidDescriptor) and
whose three endpoints are (Out,Bulk,#1), (In,Bulk,#2), (In,Interrupt,#3); `classify` -> `Ccid` (protocol 0 and the ICCD
fingerprint fails: bVoltageSupport is 07h, dwFeatures low word is 0x00BE); validation yields no violations (wake-up bit
set and config D5 = 1). Catches: a walker that skips the class descriptor (counting 5 descriptors instead of 6), one that
stops after the CCID descriptor, one that advances by a fixed 0x36 instead of bLength for unknown types, one that treats
type 0x21 as anything but CCID under class 0x0B.

Variant for the wake-up rule: the same blob with byte 7 changed from A0 to 80 (remote wakeup cleared) must produce
exactly one `CcidViolation::WakeupBitWithoutRemoteWakeup`.

### 6.4 Negative and edge vectors (built from the blob in 6.3 unless stated), all constructed

| ID | Construction | Expected | Catches |
|----|--------------|----------|---------|
| N-TRUNC | blob cut to its first 90 bytes (header still says 93) | `Truncated`/`ExceedsInput { available: 90 }` at config parse; if walked, `Truncated { offset: 86, needed: 7, available: 4 }` | reading past the slice; trusting wTotalLength over the real length |
| N-ZERO | byte at offset 18 set to 00 | `BadLength { offset: 18, b_length: 0 }` then end | infinite loop on bLength = 0 |
| N-ONE | byte at offset 18 set to 01 | `BadLength` (cannot read bDescriptorType) | indexing byte 1 of a 1-byte descriptor |
| N-CCID-SHORT | byte at offset 18 set to 0x35 | `CcidDescriptor::parse` -> `BadLength { min: 54 }` | accepting a short CCID descriptor and reading offset 53 out of range |
| N-CCID-LONG | insert one extra byte `00` after the CCID descriptor, set its bLength to 0x37, wTotalLength 0x5E | parses; CCID fields identical; next descriptor located at offset 18+55=73 | rule 3: surplus ignored but bLength still used |
| N-EP-SHORT | endpoint at offset 72 gets bLength 6 | `BadLength { kind: Endpoint, min: 7 }` | rule 3 for the smaller side |
| N-TYPE | `EndpointDescriptor::parse` called on the interface descriptor | `BadType { found: 4, expected: 5 }` | typed parsers ignoring the type byte |
| N-TOTAL-LOW | wTotalLength = 0x0040 (64) | `EndsInsideDescriptor { offset: 18 }` (CCID descriptor spans 18..71) | descriptors crossing the declared end |
| N-TOTAL-TINY | wTotalLength = 0x0005 | `BelowHeader` | length < 9 |
| N-TRAILING | blob + `AA BB CC` | parses; `trailing() == [AA BB CC]` | requiring input length == wTotalLength |
| N-UNKNOWN | insert `05 24 00 00 00` (type 0x24 is an arbitrary unknown value I chose) between interface and CCID descriptor, wTotalLength 0x62 | one extra `Other` descriptor, rest unchanged | failing on unknown types instead of skipping by bLength |
| N-NUMEP | drop the interrupt endpoint (last 7 bytes), wTotalLength 0x56, interface still says bNumEndpoints 3 | parses; an `Issue` reports 3 declared vs 2 found | treating the mismatch as fatal or ignoring it silently |
| N-HID | same as the blob but interface class 0x03 and the 54-byte descriptor kept (type 0x21) | descriptor reported as `Other`, not `SmartCard` | 0x21 collision with HID (5.3) |
| N-STR-ODD | `05 03 41 00 42` | `BadLength` (payload 3 bytes) | decoding half a code unit (crate policy) |
| N-IAD | insert V-IAD (`08 0B 00 01 0B 00 00 05`) before the interface, wTotalLength 0x65 | `InterfaceView.association == Some(..)`; counts unchanged otherwise | parser that drops or mis-sizes the IAD |

Every wTotalLength edit above must be written little-endian into offsets 2..3; the "0x62", "0x65", "0x5E", "0x56"
values are the 93-byte total plus the inserted or minus the removed bytes (93+5, 93+8, 93+1, 93-7).

---------------------------------------------------------------------------------------------------

## 7. Ambiguities and open points (none resolved by the sources)

- **A1. IAD source.** The IAD layout is not in USB2 and not in IADDOC; the only table in the corpus is in USB32 (§9.6.4).
  bLength 8 is derived, not quoted. If the crate must cite a USB 2.0 ECN, that ECN is not in `index.json`; the zip the
  USB2 text came from (`usb_20_20250603.zip`) may contain it but I did not open it.
- **A2. Placement of the CCID class descriptor.** CCID §4.3/§5.1/§5.2 never say whether the 54-byte descriptor sits
  between the interface descriptor and the endpoints or after them, nor the endpoint order. Only the generic USB2 rule
  (class descriptors follow the standard descriptor they extend, §9.5 lines 14170-14173) applies. The crate must accept
  it anywhere inside the interface's run. My vectors place it directly after the interface descriptor; that placement is
  a choice, not a quote.
- **A3. Fixed bLength values** for device (18), qualifier (10), configuration (9), IAD (8) are derived by summing the
  tables; USB2 and USB32 give "Number". Literals exist only for interface 09h and endpoint 07h (CCID tables) and the 12h
  in ICCD §4.1.
- **A4. Scoping of class-specific type codes.** The sources say class descriptors use the standard header and must
  follow the standard descriptor they extend, and (USB32 lines 19398-19402) that standard type values "shall not be
  redefined ... in any USB class specification". They do not say in so many words that 0x21 means different things in
  different classes; that is inferred from HID and CCID both using 0x21. Later read: USB Common Class
  Specification 1.0 §3.11 does say the class or vendor definition gives the low five bits their meaning (and that the
  host ignores bit 7).
- **A5. CCID APDU rule vs ICCD.** CCID says APDU level requires 0x02 and (0x40 or 0x80); the ICCD descriptor declares an
  APDU level with low word 0x0840 (0x40 + 0x0800, no 0x02). The two documents disagree if the ICCD descriptor is
  validated as CCID, so classification must precede validation.
- **A6. dwFeatures bit 0x0800 and bit 0x00000001** are undefined in CCID Rev 1.1 but 0x0800 is used by ICCD. Treat as
  unknown, not as errors.
- **A7. ICCD protocol 00h with fewer than two endpoints**: ICCD allows bNumEndpoints 00h/01h only with control-transfer
  protocols 01h/02h per Table 4.3-1's notes, but the table lists the endpoint counts and protocol values independently
  (the text is garbled, 8.3). I read "control transfers => 0 or 1 endpoints; bulk => 2 or 3" from Table 5.2-1
  (ICCD lines 564-578) and §3.1; the combination rule is not stated as a single sentence.
- **A8. Bulk wMaxPacketSize legal values** are quoted from the CCID/ICCD tables only. The USB2 chapter-5 rules (full-speed bulk
  8/16/32/64, high-speed 512) were not read, so the crate cannot yet cite them; it should not hard-fail on other values.
- **A9. Errata and ECNs.** I did not look at USB 2.0 ECNs or CCID/ICCD errata; whatever the zip or usb.org lists beyond
  the base text is unchecked.

---------------------------------------------------------------------------------------------------

## 8. Tables the two-column pdftotext layout garbled, and how each was checked

Method: for each table, I compared the corpus `.txt` (layout mode) with `pdftotext -raw` of the same PDF pages
(poppler's `pdftotext`). In `-raw` mode each table
row comes out as one line (offset, field, size, value, description). Mapping PDF page = book page + 28 for USB2.
This check is textual only: I did not render the PDFs to images (no `pdftoppm` available here), so row order in `-raw` is
trusted, not eyeballed. Where the raw rows were unambiguous I relied on them.

### 8.1 USB 2.0 (usb-20-specification) and USB 3.2

| Table | `.txt` lines | Garble in `.txt` | Check |
|-------|--------------|------------------|-------|
| 9-8 Device | 14227-14317 | none serious; description text wraps | `dev_raw.txt`: all 14 rows offset/field/size match (PDF 289-291) |
| 9-9 Device_Qualifier | 14327-14348 | none | `dev_raw.txt` lines 120-129 match |
| 9-10 Configuration | 14389-14467 | offsets 7 (bmAttributes) and 8 (bMaxPower) are interleaved: the size/type cells "1 Bitmap", "1 mA" appear before the offsets and the description of bMaxPower is split around bmAttributes' D7 note (lines 14418-14467) | `cfg_raw.txt` lines 28-68 show `7 bmAttributes 1 Bitmap` and `8 bMaxPower 1 mA` as separate clean rows; D7/D6/D5 text belongs to offset 7 |
| 9-11 Other_Speed_Configuration | 14478-14498 | none | `os_raw.txt` lines 53-61 match |
| 9-12 Interface | 14536-14620 | none material (blank lines) | `os_raw.txt` / `ep_raw.txt` rows 0-8 match |
| 9-13 Endpoint | 14631-14751 | **yes**: rows 0-2 mix their Description cells ("Size of this descriptor in bytes" printed next to bDescriptorType; "ENDPOINT Descriptor Type" next to bEndpointAddress); offsets `4 wMaxPacketSize` and `6 bInterval` are printed together (lines 14697-14699) with bInterval's size/type "1 Number" on line 14726 detached from its offset | `ep_raw.txt` lines 29-96 show each row correctly: `0 bLength 1 Number Size of this descriptor in bytes`, `1 bDescriptorType 1 Constant ENDPOINT Descriptor Type`, `4 wMaxPacketSize 2 Number ...`, `6 bInterval 1 Number Interval for polling endpoint ...` |
| 9-15 / 9-16 String | 14855-14883 | minor alignment | `str_raw.txt` lines 36-49 match |
| 9-24 IAD (USB32) | 21202-21231 | **yes**: in the `.txt` the Description column is split from the field rows ("Size of this descriptor in bytes" sits on the bDescriptorType line; the descriptions of offsets 2-7 are stacked below the field list) | `iad_raw.txt` lines 117-137 show each row whole; the mapping used in 2.5 is from there |
| 9-6 Descriptor Types (USB32) | 19404-19421 | none | read directly from `.txt` |

### 8.2 CCID Rev 1.1

| Table | `.txt` lines | Garble | Check |
|-------|--------------|--------|-------|
| 4.3-1 Interface | 742-778 | **yes**: bNumEndpoints values 02h/03h sit on different lines from their row; bInterfaceClass "0Bh" and bInterfaceSubClass "00h" split; the protocol row shows "00h" three times | `ccid_p16.txt`: rows `4 bNumEndpoints 1 02h 03h ...`, `5 bInterfaceClass 1 0Bh`, `6 bInterfaceSubClass 1 00h`, `7 bInterfaceProtocol 1 00h` (PDF p.16) |
| **5.1-1 Class descriptor** | 790-1036 | **severe**: the Offset column (0,1,2,4,5,6,10,14,18,19,23,27,28,32,36,40,44,48,49,50,52,53) is printed as a detached column in lines 793-803 and again beside unrelated rows; field names for offsets 44-53 are stacked (lines 993-999) before their sizes/descriptions; the dwFeatures list loses indentation | `ccid_raw.txt` (PDF pp.17-20) has every row as `offset name size value description`; all 22 rows present in that order; sizes sum to 54. **Do not use the `.txt` table for offsets; use 3.3.** |
| 5.2-1 endpoints | 1044-1051 | the Direction and Option columns interleave (lines 1046-1051) | `ccid_raw.txt` tail: `Bulk OUT OUT Mandatory CCID Command pipe` / `Bulk IN IN Mandatory CCID Response pipe` / `Interrupt IN Optional CCID Event Notification pipe` |
| 5.2.1 / 5.2.2 endpoint tables | 1064-1132 | minor | `ccid_p21.txt` rows match |
| 5.2.3 Interrupt-IN | 1146-1190 | **yes**: Description cells shifted one row (line 1148 shows "Size of this descriptor in bytes" against bDescriptorType; "ENDPOINT descriptor type" against bEndpointAddress; wMaxPacketSize/bmAttributes values crossed on lines 1151-1153) | `ccid_p21.txt` lines 60-90: `2 bEndpointAddress 1 81-8Fh ...`, `3 bmAttributes 1 03h This is an Interrupt endpoint`, `4 wMaxPacketSize 2 0xzyh ...` |
| 5.3-1 requests | 1199-1207 | none | direct |

### 8.3 ICCD Rev 1.0

| Table | `.txt` lines | Garble | Check |
|-------|--------------|--------|-------|
| 4.1-1 | 355-366 | rows interleaved ("00h" three times) | `iccd_raw.txt` lines 5-12: clean 3-row table |
| 4.3-1 Interface | 381-424 | **severe**: field names printed as a column (lines 384-394), values in another; bAlternateSetting value 04h appears against the wrong row | `iccd_raw.txt` lines 15-38 give the rows whole; used for 3.6 |
| 5.1-1 Class descriptor | 443-551 | **severe**: offset numbers detached (446-460), dwFeatures values `0000/0840h`, `0002/0840h`, `0004/0840h` split across lines 513-523, dwProtocols and dwDefaultClock rows merged | `iccd_raw.txt` lines 41-132 rows whole; the features values come out as the three pairs `0000 0840h` / `0002 0840h` / `0004 0840h`, which I read as the 32-bit values 0x00000840, 0x00020840, 0x00040840 |
| 5.2-1 endpoint config | 566-578 | columns scrambled | `iccd_raw.txt` tail: table as 4 rows; used only for A7 |
| 5.2-2..4 endpoint tables | 588-684 | offsets 0,1,2,3,4,6 stacked | not re-extracted; field/values are the same as CCID's with ICCD's own constraints, read from the `.txt` and cross-read against CCID's table; **not PDF-checked** |
| 6.2-1 Version A requests | 1132-1145 | **severe** (names/values/directions separated) | `i25.txt`: rows whole (62h IN, 63h OUT, 65h OUT, 6Fh IN, A0h IN) |
| 6.2-8 Version B requests | 1567-1590 | **severe** | `i32.txt`: rows whole for 62h, 63h, 65h, 6Fh; the SLOT_STATUS 81h IN row is read from the `.txt` (line 1582) and was **not** re-checked in the PDF text beyond the first rows |

---------------------------------------------------------------------------------------------------

## 9. What I did not verify

- No PDF page was rendered to an image; only `pdftotext -raw` was compared with the layout `.txt`. Both come from the
  same text layer, so an error in the PDF's text layer would be invisible to this check.
- No device capture. All hex in section 6 is constructed from tables and was not run through any parser (there is none
  yet); I only asserted that the CCID descriptor is 54 bytes and the configuration blob is 93 bytes, via the generator
  script.
- No Rust was written or compiled; signatures are a sketch and have not been checked against the borrow checker or
  `no_std` constraints.
- USB 2.0 Chapter 5 (endpoint size and polling rules), Chapter 9 request details beyond GET_DESCRIPTOR, USB 2.0 ECNs, and
  CCID/ICCD errata were not read.
- The CCID message layer (§6), control request formats (§5.3.1-5.3.3), and ICCD state machines were deliberately
  not read; only their request-code summary tables are quoted for classification.
- I did not read `device-class-definition-hid-111` beyond the two lines that show type 0x21.
- ICCD Table 6.2-8's last row (SLOT_STATUS, 81h) and ICCD Tables 5.2-2..5.2-4 were not PDF-checked (8.3).
