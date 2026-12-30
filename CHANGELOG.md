# Changelog

All notable changes to CoreExtendedNFC are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Rakuten Edy, WAON and nanaco readers for the prepaid e-money purses in the FeliCa common area (system code `FE00`): `EdyReader`, `WAONReader` and `NanacoReader`, with constants in `EdyConstants`, `WAONConstants`, `NanacoConstants` and `FeliCaCommonAreaConstants`, and the facades `CoreExtendedNFC.readEdyBalance(transport:)`, `readWAONBalance(transport:)` and `readNanacoBalance(transport:)`.
  - Each reader returns the yen balance and history, with the number printed on the card as `serialNumber` (the IDm when that block cannot be read; the IDm is always in `metadata["idm"]`). WAON and nanaco add the point balance in `metadata["points"]`; Edy and nanaco set `validFrom` to the issue date, and nanaco adds `metadata["lastUseDate"]`.
  - Payments are purchases and charges top-ups; Edy gifts and nanaco point exchanges are top-ups. Other record types, including nanaco transfers, are `.unknown` with no amount. WAON history is sorted newest first.
  - `readTransitBalance` routes `FE00` cards to Edy, then WAON, then nanaco. A reader whose balance service is missing throws `tagNotSupported`, which moves on to the next one. Apps must list `FE00` under `com.apple.developer.nfc.readersession.felica.systemcodes`; the example app already does.
  - The readers are tested with mock transports and, for Edy, against published sample records. CardBal's Edy, WAON and nanaco decoders have been tested on real cards. Regression tests replay ACR122U captures from 2026-10-31: Edy with a confirmed 542-yen balance and six purchase records; nanaco with a confirmed 200-yen balance, 36 points (25 + 11) and five purchase records; WAON in Apple Wallet with a confirmed 77-yen balance and three purchase records, and another WAON with a confirmed 239-yen balance, 0 points and three purchase records. Identifiers are omitted or replaced.

- **Example app:** an App Clip (`CENFCClip`, `wiki.qaq.nfc.app.Clip`, iOS 17) that scans one card or tag and shows its details, then offers the full app. It stores nothing and reads NFC with the `TAG` format only. Not yet tested on a device.

- **Example app:** Fill In with Camera on the Passport Info page reads the document number, date of birth and date of expiry from the machine-readable zone of a passport or ID card (TD3, TD1 and TD2). It fills them in only when the whole zone is there, all its check digits are right and two readings agree; the chip is still read with Read Chip. Pictures are read in memory on the device and never stored. The app asks for the camera when the entry is tapped, and says Unable to Open Camera when it finds no rear camera. The App Clip has neither the entry nor the permission. Not yet tested on a device.

- **Example app:** runs on iPad as a viewer for records exported from CENFC on an iPhone. Wherever Core NFC reports that tags cannot be read (`NFCReaderSession.readingAvailable`, checked once at launch), the app hides what needs a card: the Scanner, Dump and Passport lists show Import from File in place of their scan button (touch and hold for Sort By), the NDEF add menu drops Scan from Card and Format Tag, writing to a card and Raw Communication are hidden, Tools hides Transit Balance, the empty lists say where records come from and offer an Import from File button, and the welcome page lists only Protocol Tools, Offline & Private and Import & Export. iPhones that read NFC, the iPhone Duo included, are unchanged.
  - On iPadOS 18 and later the tabs are a sidebar (the same five tabs, icons and order); the system turns it into a tab bar in narrow windows. iPadOS 16 and 17 keep the bottom tab bar.
  - Record files (`.cenfc`, `.cndef`, `.cenfcpass`, property lists) can be dropped anywhere on the iPad window. They are imported as if opened from Files: the matching tab is selected, and several NDEF files give one summary. Other files show Import Failed.
  - All four orientations, Split View and Stage Manager; one window, as before. The App Clip installs on iPad too, where Scan Card says NFC is not available.

- Japanese, French, German, Spanish, Vietnamese and Korean, alongside English and Simplified Chinese. The library's user-facing text (error descriptions, NFC session prompts and dump summaries) and, in the **example app**, CENFC and the CENFC Lite App Clip, including their home screen names, document type names and NFC permission prompts, follow the device language. Spanish is written for Spain.

- `PassportModel.checkSigningKey()` looks for known weaknesses in the RSA key that signed the EF.SOD, offline: close primes (Fermat), a prime shared with one of the published weak certificates, the ROCA fingerprint, and the 59 certificates published at [hannob/passportcerts](https://github.com/hannob/passportcerts), by SHA-256 fingerprint. `SigningKeyChecker` also checks a parsed `SODContent` or a single DER certificate. The result is a `SigningKeyCheckResult`: `noKnownWeakness`, `weak(reasons:isRevoked:)`, `notApplicable` (not an RSA key) or `unableToCheck`. Passive Authentication is unchanged.
- **Example app:** the passport security report has a Signing Key row with the result of that check, for chip reads, saved records and imported records. A weak key is explained in the row.

- `MemoryDump.localizedSummary`: the dump summary in the user's language (any of the languages above), for showing in an app. `summary` stays in English for exports.

### Changed

- Dump summaries use the singular for a count of one: "1 NDEF record", "1 page", "1 byte". `technicalSummary` is now a short comma-separated line such as "16 pages, 64 bytes, 1 NDEF record" ("16 页，64 字节，1 条 NDEF 记录" in Simplified Chinese) instead of parts joined with " · ", so the text of hex exports and the `technicalSummary` field of JSON exports change.
- A Type 2 `writeNDEF` writes only the pages from the message to its terminator. Old data after the message stays in the tag's memory, where NDEF readers do not look; it used to be cleared. `formatNDEF` still clears the whole user memory.
- `MemoryDump.localizedTechnicalSummaryLines` gives the same summary as lines for display: the size ("16 pages, 64 bytes"), then the NDEF records ("1 NDEF record").
- `NDEFRecord.displayValue` for a Smart Poster reads "Title (URI)" instead of "Title · URI". Without a title it is the URI alone, not "Untitled · URI".
- **Example app:** no UI text is joined with " · " or " • " any more. The dump list shows the date and the summary on separate lines, the passport list the document number and the date, and transit transactions the entry, exit and bus on separate lines. The log list reads "time [level] source".
- **Example app:** the security report says "Signature valid, issuer not verified", "Hashes match, issuer not verified" and "Not re-verified" instead of three longer texts.
- `CardInfoRefiner.detectByProbing(transport:)` is now `async throws`; direct callers need `try`.
- **Passport:** the images DG2, DG5 and DG7 are read after the other data groups, so a photo that breaks off does not cost them.
- **Passport:** a tag or NFC session lost after DG1 was read (session timeout included) gives a partial model with the missing groups as `notRead`, for transports that conform to `ReconnectableTransport`. It used to throw. A cancel still does.
- **Passport:** the Active Authentication stage is `pending` when the tag or the session was lost before the chip answered. A chip that refuses it or drops secure messaging still makes it `failed`.

### Fixed

- **Transit:** Octopus balances are no longer HK$15 too high. Octopus raised the stored offset from 350 to 500 on 2017-10-01, and `OctopusConstants.defaultBalanceRawOffset` is now 500. `legacyBalanceRawOffset` stays 350, for blocks captured before that date.
- **FeliCa:** FeliCa Lite and Lite-S can be dumped. They answer only Polling, Read and Write Without Encryption (FeliCa Lite-S User's Manual 1.4, Table 2-3), so the Request Service the dump began with was never answered. They are now read block by block: the user blocks and REG, ID, D_ID, SER_C, SYS_C, CKV and MC, and on Lite-S WCNT, STATE and CRC_CHECK, plus the NDEF message. Blocks that need authentication are left out and the dump is marked `authenticationRequired` and `partiallyReadable`. A tag with the NDEF system code `12FC` that does not answer Request Service is dumped as its NDEF area.
- **Card identification:** cancelling the scan or losing the card while an ISO 7816 card is probed throws, as for the other families. The coarse type was returned instead, so the **example app** and App Clip showed a cancelled scan as a card, and the app saved it.
- **Type 2:** the dump of a tag that is not identified (NTAG203, NTAG I2C, Ultralight AES, NTAG 223 / 224 DNA) goes on to the end of the data area its CC declares, so it holds the NDEF message `readNDEF` finds, and is marked `partiallyReadable` with a `Memory Size` fact. It stopped after 16 pages and was reported as complete. The original 16-page Ultralight still is.
- **ISO 15693:** a block the tag refuses, such as a read-protected one on ST25TV and ST25DV (error `15h`), no longer throws the whole dump away: it is left out, a `Blocks Read` fact is added and the dump is marked `partiallyReadable`. Losing the tag above block 255 now throws instead of ending in a partial dump.
- **ISO 15693:** EXTENDED GET SYSTEM INFORMATION is sent with the MOI bit set (`14h`), as the ST25DV16K / 64K data sheet requires (DS10925, Tables 161 and 162), and repeated with the previous `04h` when the tag refuses. Not yet confirmed on a tag.
- **ISO 15693:** `ISO15693Transport.send(_:)` throws `iso15693Error(code:)` when the answer has the error flag set, instead of returning the error code as data.
- **DESFire:** a file that fails with an error other than "access denied" is counted as skipped instead of ending the dump. DESFire Light, which has no GetApplicationIDs, is dumped as a Type 4 tag like NTAG 424 DNA.
- **DESFire:** `DESFireVersionInfo.cardType` reports hardware type `02h` as MIFARE Plus (SL3); MIFARE Plus EV2 was named DESFire EV2.
- **Example app:** Transit Balance shows the raw HKD, CNY and NZD balance in the unit the card stores, "12340 × 0.01 HKD" instead of "12340 HKD".
- **NDEF:** formatting a Type 2 tag no longer makes its Capability Container wrong for good. Page 3 can only gain bits, so it is now read before anything is written.
  - A tag with a valid Capability Container keeps it, together with its Lock and Memory Control TLVs. A read-only one throws `tagLocked`.
  - When the chip or its memory size is not certain, nothing is written and `tagNotSupported` is thrown; the size used to be guessed. This covers blank NTAG I2C, NTAG203, NTAG 223 DNA, Ultralight AES, Ultralight Nano and chips of other makers, and a tag whose page 3 cannot be read. It also covers an unidentified chip whose Capability Container declares a data area past page 27h, such as a formatted NTAG I2C, because configuration pages could lie inside it. NTAG21x, Ultralight, Ultralight C and Ultralight EV1 are formatted as before.
  - A page 3 that already has other bits set throws `irreversibleWriteRefused(page: 3)`, and a Capability Container the tag did not store throws `writeFailed(page: 3)`.
- **NDEF:** a Type 2 write no longer fails on locked pages after the message, and takes fewer page writes.
- **NDEF:** formatting writes the empty message, then the Capability Container, and clears the rest of the user memory last, so an interrupted format leaves an empty message instead of announcing old data. A page or block the tag refuses, such as a locked one, is skipped instead of ending the format; losing the tag still throws. The counter block of ICODE SLIX2, ICODE DNA and ICODE 3 is no longer overwritten.
- **NDEF:** a Type 5 message that fills the data area exactly is written, without the optional terminator, as on Type 2 tags. It was refused as one byte too long.
- **ISO 15693:** writes and locks set the Option flag for Texas Instruments tags (UID `E0 07`), which Tag-it HF-I tags require. Not yet tested on a real tag; other tags are written as before.
- **Ultralight:** only NXP chips are identified as Ultralight C. ST25TN and my-d chips were, too; they are now generic Ultralight, with the same 44 pages in a dump but without facts about key pages and authentication they do not have.
- **Ultralight:** a dump no longer shows the first pages again after the last readable page, and a message cut off there is no longer completed with them.
- **Example app:** an address that already has its scheme (`https://…`, `tel:…`) is saved as it is in the URI editor. The chosen prefix was put in front of it, which gave `https://https://…`.
- **Example app:** records scanned from one tag are listed in the order of the tag, and selected records are written from top to bottom of the list.
- **Example app:** Raw Communication sends APDUs to every card reached over ISO 7816, such as unidentified smart cards, which refused the raw bytes it sent before.
- **Example app:** titles are no longer cut off beside their value, such as "Active Authentica…" on the passport page. When both do not fit beside each other the value goes under the title, and a title wider than the row (large text sizes) wraps. Korean values with large text no longer run over their title.
- **Passport:** Passive Authentication accepts the EF.SOD encodings of three countries whose genuine passports were reported as failed. The signature, the data group hashes and the certification path are checked as before.
  - China: id-data (`1.2.840.113549.1.7.1`) as eContentType. The signed contentType attribute must still have the same value. New: `SODParser.idDataOID`, `SODParser.eContentTypeOIDs`.
  - New Zealand: indefinite lengths in the CMS structure. New: `ASN1Parser.replacingIndefiniteLengths(in:)`.
  - Malaysia: a SignerInfo that lists the attributes of the issuer in another order than the certificate. The certificate is used only when it is the only one embedded and has the same attributes and serial number.
- **Passport:** PACE is tried on chips that refuse SELECT MF with `3F00`. The reader then sends SELECT MF without data (new: `CommandAPDU.selectMasterFileWithoutData()`) and selects EF.CardAccess even when both are refused.
- **Passport:** Active Authentication accepts a signature returned with the status word 6282 and an ECDSA signature in DER encoding, and reads DG14 for the signature algorithm of an ECDSA key when EF.COM or EF.SOD lists it.
- **Passport:** `MRZKeyGenerator.computeMRZKey` leaves out characters of the document number that the MRZ cannot contain, such as spaces, hyphens and dots.
- **Passport:** DG11 other names are found inside tag `A0` (several names are joined with a line break), and DG11 and DG12 dates stored as BCD are returned as digits.
- **Passport:** bytes after the codestream of a JPEG 2000 face image, which can keep iOS from decoding it, are cut off.
- **Passport:** a photo that breaks off partway is read to the end. When the connection fails or the chip ends secure messaging in the middle of a file, the reader connects to the tag again in the same NFC session, repeats PACE or BAC, checks that it is the same chip and goes on where it stopped, in smaller pieces. Until now the photo was left out and the passport saved without it. Not yet confirmed on a real passport.
  - At most twice for one file and four times for one passport; then only that file is `notRead`. An ended NFC session is not retried; what was read is kept.
  - New: `ReconnectableTransport`, which `ISO7816Transport` implements; `DataGroupReadSession.continueReading(over:)` and `recordFailure(_:for:endsSecureMessaging:)`.
  - The log says at the info and error levels how each file was read and where it stopped, with the CoreNFC error code.
- **Passport:** chips that refuse READ BINARY with 160 bytes are asked for 96 and 64 bytes, chips that refuse `B1` for files over 32 KB for the rest with one long `B0`, and bytes sent after the end of a file are ignored. Each of these cost the whole data group before.
- **Passport:** the face image starts at the first complete JPEG, JP2 or JPEG 2000 codestream signature; a header that contained `0000000C` or `FFD8` gave a wrong start. DG2 with ISO/IEC 39794-5 data, with a first face without an image or with a TLV level that does not parse gives its image too.
- **Example app:** when the photo of a passport could not be read, an alert says so after the rest is saved and offers to read again, and the detail page shows it. A later read that holds all of the same files and more takes the place of the incomplete record. A photo that was read but cannot be shown is no longer missing from the page without a word.

## [2.1.0] - 2026-10-17

2.1.0 is a minor release: it adds public API (an experimental NTAG 424 DNA module, `DESFireVersionInfo.ntagHardwareType`, `FeliCaFrame.REQUEST_RESPONSE`, `DESFireStatus.authenticationDelay` and the passport and ISO 15693 helpers listed below) and fixes conformance issues found by checking every supported card family against its standard, cross-checked with closed-source readers. Not yet confirmed on real hardware: the passport Chip Access Procedure order and extended-length Active Authentication, ISO 15693 Extended Get System Information, and the NTAG 424 DNA module.

### Added

- NTAG 424 DNA module (`Cards/NTAG424/`, issue #14) for plain native file operations over the ISO 7816 wrapped transport:
  - `NTAG424Commands.getFileSettings(fileID:)` (`F5h`) and `CoreExtendedNFC.getNTAG424FileSettings(fileID:transport:)` return the new `NTAG424FileSettings`. Its parser is strict: it decodes FileType, FileOption (communication mode, SDM bit 6), the Read / Write / ReadWrite / Change access-right nibbles and the 24-bit file size, and, when SDM is enabled, SDMOptions, SDMAccessRights and the offsets that SDMOptions and SDMAccessRights make present (UID, SDMReadCtr, PICCData, TTStatus on NTAG 424 DNA TT, SDMMACInput, SDMENC offset and length, SDMMAC, SDMReadCtrLimit). Truncated responses, trailing bytes (such as a response MAC), a file type other than StandardData and a reserved SDMMetaRead value throw `invalidResponse`.
  - `NTAG424Commands.writeDataPlain(fileID:offset:data:chunkSize:)` and `CoreExtendedNFC.writeNTAG424DataPlain(fileID:offset:data:chunkSize:transport:)` send the NTAG 424 native WriteData `8Dh` (not the DESFire `3Dh`) in CommMode.Plain, with 3-byte little-endian offset and length. Data is split into commands of at most `chunkSize` bytes (default 111, so each command fits one tearing-protected 128-byte ISO 14443-4 frame; at most 248, the datasheet limit per WriteData). Arguments are checked before anything is sent (`invalidParameter`), and the first non-`9100` status stops the write.
  - `dumpCard` on an NTAG 424 DNA that iOS reports as DESFire no longer fails with `desfireError(.illegalCommand)`: when GetApplicationIDs answers `91 1C` and GetVersion reports hardware type `04h` (`DESFireVersionInfo.ntagHardwareType`), the tag is dumped as a Type 4 tag (CC and NDEF file).
  - CommMode.MAC / Full, ChangeFileSettings / SDM provisioning and EV2 command counters are not implemented.

### Fixed

- `FeliCaFrame.POLLING` is `0x00`, the JIS X 6319-4 Polling command; it was `0x04`, which is Request Response (now `FeliCaFrame.REQUEST_RESPONSE`).
- `DESFireStatus.authenticationDelay` (`91 AD`) is decoded instead of surfacing as `unexpectedStatusWord`. A `switch` over every `DESFireStatus` case without `default` needs the new case.
- `authenticateEV2First` rejects PCD capabilities with PCDCap2.1 bit 1 set before sending anything: that bit requests LRP secure messaging (NT4H2421Gx §9.1), whose answer the EV2 path would misread.
- Japan IC history records with stations carry `metadata["entryRegion"]` / `metadata["exitRegion"]` from byte 15, and process type `17h` (bus auto-charge) is a top-up.
- Passport reading follows the Chip Access Procedure order of ICAO 9303-11 §4.2. PACE now runs right after EF.CardAccess, with the Master File as current DF, and the eMRTD application is then selected under the PACE Secure Messaging. Before, the application was selected in plain before PACE and never again under Secure Messaging. The plain SELECT now happens only before BAC (no usable PACEInfo, or PACE failed). A protected SELECT after PACE that the chip refuses with a protected status throws `NFCError.secureMessagingError`; a refusal sent as a plain status word surfaces as `NFCError.unexpectedStatusWord`. The new `open` `PassportReader.selectPassportApplication(transport:)` performs the SELECT.
- Active Authentication asks for an extended response (Ne 65 536: DO'97 `00 00`, outer Le `00 00`) when the DG15 signature or its Secure Messaging reply does not fit 256 bytes (ISO/IEC 7816-4 §5.1, ICAO 9303-11 §6.1.4). RSA keys above 1 848 bits (3DES Secure Messaging) or 1 784 bits (AES), including RSA-2048 and RSA-3072, could not return their signature with the short Le `00`. Smaller RSA keys and ECDSA keys keep the short Le. New API: `CommandAPDU.internalAuthenticate(data:expectedResponseLength:)`, `PassportReader.activeAuthenticationExpectedResponseLength(for:mode:)` and `SMEncryptionMode.protectedResponseLength(plaintextLength:)`.
- **ISO 15693:** block lock flags read only Lock_flag (bit b1) of each block security status byte, as ISO/IEC 15693-3 defines; the other bits are RFU, and ST tags that use them for password protection were reported as locked. The mapping lives in the new `ISO15693BlockSecurityStatus`.
- **ISO 15693:** tags with more than 256 blocks are sized with EXTENDED GET SYSTEM INFORMATION (3Bh, ISO/IEC 15693-3:2019) when GET SYSTEM INFORMATION reports 256 blocks or no memory size. 2Bh holds the block count in one byte, so a 2048-block ST25DV64K was dumped, read and formatted as 256 blocks. `ISO15693Reader.getSystemInfo()` does the query and is used by `getISO15693SystemInfo`, the dump and the Type 5 NDEF paths; the parser is `ISO15693ExtendedSystemInfo`, and transports gain `extendedGetSystemInfo(infoFlags:)` (default: unsupported). A tag that rejects 3Bh keeps the 2Bh result.
- **NDEF:** Type 2 `readNDEF` reads up to the data area the CC declares (CC byte 2 × 8 bytes, NFC Forum T2T 1.0 §6.1) instead of stopping at the product memory map, which is 16 pages for unidentified products such as NTAG I2C and NTAG203; a message past page 15 was reported as `ndefMessageNotFound`. It reads further only when the scan of the map found no complete NDEF TLV (an erased tag's `03 00` reads nothing more), stops at the first page the tag refuses, and writes are unchanged.
- **NDEF:** the parser rejects a message whose first record lacks MB or whose later record sets MB (NDEF 1.0 §3.2.1). Only the presence of MB somewhere was checked before.

## [2.0.0] - 2026-10-16

2.0 is a major release because it breaks source and behaviour compatibility with 1.1.2. The Swift tools version (6.2), the iOS 15 deployment target and the async/await API style are unchanged. See the [migration guide](docs/guide/migrating-to-2.html) for before/after code.

### Highlights

- Typed errors: `NFCError` gains cases for conditions that were reported as message strings, is `Equatable`, and `error.isNFCCancellation` tells you when to stay silent.
- Safer writes: Ultralight / NTAG writes refuse lock, OTP and configuration pages unless you pass `allowIrreversible: true`; ISO 15693 locks need `permanentlyLock: true`.
- Stricter passport trust: Passive and Active Authentication only report `succeeded` when the Document Signer certificate (DSC) in EF.SOD has a validated certification path to a CSCA you supply in `trustAnchorsDER`.
- Open API: transports, `NFCSessionManager` and every reader / command type are `open` classes you can subclass, and the top-level flows accept an injected `manager:`.
- Consistent facade names (`readUltralightPages`, `getDESFireApplicationIDs`, `authenticateISO15693`, ...). The old names still work as deprecated forwarders.
- ISO 15693 tags with more than 256 blocks are read, written, dumped and NDEF-formatted with the extended commands.
- Singapore CEPAS balance and history reader.
- PACE on Brainpool curves (brainpoolP224r1 to brainpoolP512r1) as well as NIST P-256/384/521, with the first supported PACEInfo picked from EF.CardAccess.
- Fixes from four rounds of bug hunting and a spec-verification round across protocol parsing, session lifecycle, passport conformance, DESFire, NDEF mapping and transit readers.

### Breaking changes

#### Errors

- `NFCError` has new cases: `userCanceled`, `systemBusy`, `sessionInvalidatedByCaller`, `scanInProgress`, `checksumMismatch`, `responseChainTooLong(maxFrames:)`, `applicationNotFound(aid:)`, `iso15693Error(code:)`, `pinVerificationFailed(remainingAttempts:)`, `pinRequired(MyNumberPINType)`, `irreversibleWriteRefused(page:)`, `tagNotNDEFFormatted`, `ndefMessageNotFound`, `ndefCapacityExceeded(required:capacity:)`, `invalidParameter(String)`, `malformedDump(String)`. Exhaustive `switch` statements over `NFCError` no longer compile; add the cases or a `default`.
- Errors that were reported differently in 1.1.2:
  - A user dismissing the NFC sheet is `.userCanceled`, not `.sessionInvalidated(String)`. Check `error.isNFCCancellation`.
  - The FeliCa Type 3 attribute-block checksum is `.checksumMismatch`, not `.crcMismatch`.
  - ISO 15693 error codes `0x12` / `0x14` and Type 4 UPDATE BINARY `6982` / `6985` are `.tagLocked`. Other ISO 15693 error codes are `.iso15693Error(code:)`.
  - A transit card that no reader recognizes is `.tagNotSupported`.
  - Conditions that used `unsupportedOperation` / `invalidResponse` strings (no NDEF, capacity, PIN, bad arguments, malformed dumps) now throw their typed case.

#### Passport / eMRTD

- The Passive Authentication stage is `succeeded` only for `PassiveAuthenticationStatus.fullyVerified` (the Document Signer certificate (DSC) has a validated certification path to a CSCA in `trustAnchorsDER`). A valid signature without a validated certification path is `fallback`.
- The Active Authentication stage is `succeeded` only when Passive Authentication is fully verified and DG15 matches its hash in EF.SOD. A valid signature over an unauthenticated DG15 is `fallback`, and the result status is the new `ActiveAuthenticationStatus.verifiedUnauthenticatedKey`. A DG15 hash mismatch is `failed`.
- An empty Passive Authentication result is not valid, and a data group that was read but is missing from EF.SOD fails verification.
- Only `NFCError.dataGroupNotAvailable` skips a data group. Secure-messaging and transport errors propagate. `readPassport` throws when DG1 was requested but could not be read, or when nothing could be read. Otherwise it returns a partial model with `PassportModel.dataGroupReadStatus`.
- Only data groups listed in EF.COM or EF.SOD are selected.
- `onProgress` messages are localized.
- Passive Authentication is stricter: EF.SOD must have eContentType `2.23.136.1.1.1` and a matching signed contentType attribute, an LDSSecurityObject version of 0 or 1, and exactly one SignerInfo; a DSC with a keyUsage extension must assert digitalSignature (`trustChainInvalid` otherwise). An unknown LDSSecurityObject hash algorithm is `unsupportedHashAlgorithm` (it used to fall back to the SignedData digest algorithm and report a hash mismatch).
- Active Authentication fails for RSA moduli under 1024 bits (`ActiveAuthenticationVerifier.minimumRSAModulusBits`), RSA signatures that are not exactly the modulus length, and ECDSA signatures whose `r` / `s` are not exactly the curve order length.
- `PACEHandler.performPACE` throws `unsupportedOperation` for an unknown protocol OID (was `secureMessagingError`) and checks every parameter before sending any APDU. MSE:Set AT now carries tag `84` (domain parameter ID).
- `SecurityInfos.paceInfos` no longer contains PACEDomainParameterInfo entries (10-arc OID with an AlgorithmIdentifier); they are in the new `paceDomainParameterInfos`.
- `SecureMessagingTransport` accepts an AES SSC of 16 bytes (block size) or 8 bytes (zero-extended). Any other SSC length makes every exchange throw `invalidParameter` without sending anything.
- `MRZData` reassembles TD1 / TD2 document numbers longer than nine characters: `documentNumber` includes the overflow from the optional data field, and `optionalData1` no longer starts with the overflow and its check digit.
- **Data compatibility:** the raw values of `SecurityProtocol.taECDSASHA224` and `.taECDSASHA256` were swapped in 1.x and now match BSI TR-03110 (`0.4.0.127.0.7.2.2.2.2.2` is SHA-224, `...2.2.3` is SHA-256). `Codable` data stored by 1.x decodes to the other case for these two values. Re-parse stored DG14 / EF.CardAccess bytes instead of trusting saved enum values.
- Once DG15 is known to exist, the Active Authentication stage is `failed` unless the chip returns a valid signature. This covers a chip that refuses INTERNAL AUTHENTICATE with a plain status word or drops Secure Messaging there (it was `skipped`), and a DG15 that EF.SOD or EF.COM lists but that the chip does not return (it was `notAdvertised`). `activeAuthResult` is then `.commandFailed`. `skipped` now means only that you disabled AA, and `notAdvertised` that nothing lists DG15. `PassportReader.activeAuthenticationStage(...)` gains `dg15Evidence:` (default `nil`), and there is a new `PassportReader.dg15Evidence(rawDataGroups:sod:com:)`.
- The PACE stage is `failed` (possible PACE-to-BAC downgrade) when DG14 was read and lists a PACEInfo this library supports, but PACE did not complete. This covers EF.CardAccess missing, stripped or unsupported, and PACE failing before the BAC fallback (ICAO 9303-11 §9.2.11: DG14 repeats the SecurityInfos of the unprotected EF.CardAccess). BAC still runs and the data is returned. DG14 PACEInfos the library does not support change nothing. See the new `PassportReader.paceStage(_:paceCompleted:dg14SecurityInfos:passiveAuthResult:)`.
- `PACEHandler.performPACE` throws `secureMessagingError` before the mapping step when the chip's encrypted nonce is empty or not a whole number of cipher blocks (16 bytes for AES, 8 for 3DES; ICAO 9303-11 §4.4.3.3), and when the decrypted nonce is 0 modulo the curve order. The reader falls back to BAC, as it does for any PACE failure that does not end the session.
- `DG14Parser.decodeInteger(_:)` returns `Int?`: `nil` for an empty, negative or wider-than-`Int` INTEGER, which used to wrap silently. A PACEInfo, ChipAuthenticationInfo, ChipAuthenticationPublicKeyInfo, ActiveAuthenticationInfo or TerminalAuthenticationInfo with such an INTEGER is dropped, and so is an EF.SOD hash entry with such a data group number.
- `DG2Parser.maxSearchDepth` is 8 (was 32).

#### Ultralight / NTAG writes

- `UltralightCommands.writePage` / `compatibilityWrite` gain `memoryMap:` and `allowIrreversible:` parameters (both have defaults). Without `allowIrreversible: true` they throw `NFCError.irreversibleWriteRefused(page:)` for pages 0-2, for page 3 (OTP) unless the write changes no bit, and, with a memory map, for every page outside the user data area.
- The top-level page writes also refuse every page above 15 when no memory map is passed.
- WRITE and COMPATIBILITY_WRITE require the `0Ah` ACK; an empty answer is a failure.
- `UltralightDump.restore(dump:map:target:)` gains `target: CardInfo?` and validates every page (and the card type when a target is given) before writing.
- `UltralightCommands.probeUltralightCMemory()` is `async throws` and rethrows session loss.
- `UltralightCAccessConfiguration.requiresAuthenticationForReads` is now `true` when AUTH1 bit 0 is `0` (it was inverted), and an AUTH0 of `30h` or higher means no protection (`firstProtectedPage == nil`), not only exactly `30h`.
- GET_VERSION identification: NTAG I2C (product subtype `05h`) is `.mifareUltralight`; the 1k variant was reported as `.ntag216`, and the undocumented Ultralight storage code `06h` is no longer MF0UL11.
- GET_VERSION identification also requires the major version of the matching datasheet (`01h`; NTAG210u `02h`, NTAG213 TT `03h`): Ultralight Nano (`02h`/`03h`) and NTAG 223 DNA (`04h`) were mapped to MF0UL11 / NTAG213 and are now `.mifareUltralight` (proxmark3 `cmdhfmfu.c` version table).

#### ISO 15693

- `ISO15693SystemInfo.dsfid`, `afi` and `icReference` are `UInt8?` (`nil` when the tag does not report them).
- `configureAFI` / `configureDSFID` (on `ISO15693SecurityManager` and the facade) take `permanentlyLock:`. The `lock:` overloads are deprecated and their `lock:` argument has no default, so `configureAFI(x)` always calls the non-locking variant.
- Tags that do not report their memory size are rejected by dump and NDEF write (`unsupportedOperation`).
- Tags with more than 256 blocks are dumped with extended reads; a tag that rejects them is dumped up to block 255 and marked `partiallyReadable` instead of throwing.

#### NDEF

- Writing a message with no records erases the tag (Type 2 / Type 5: `03 00 FE`). Type 2 capacity is capped at CC2 × 8 bytes.
- Type 5 writes read and validate the CC first; an unformatted tag throws `tagNotNDEFFormatted`.
- A message that does not fit throws `ndefCapacityExceeded(required:capacity:)`. Records are encoded with `validatedData()` before anything is written.
- RFU URI prefix codes decode to no prefix. UTF-16 text records without a BOM are big-endian.
- Reading an erased Type 3, Type 4 or Type 5 tag (empty NDEF message) throws `ndefMessageNotFound`, as Type 2 already did (was a parse error).
- On Type 2, `ndefCapacityExceeded(required:)` no longer counts the Terminator TLV, and a message that fills the data area exactly is accepted and written without one.
- Type 5 tags whose CC requires the special frame format (CC byte 3 b4) are refused with `unsupportedOperation`.
- Parsing is strict (NDEF 1.0 §3.2.6, Android `NdefMessage`): bytes after the record carrying ME, TNF Empty with a type / ID / payload, and TNF Unknown or Unchanged with a type throw `invalidResponse`. The reserved TNF `07h` is read like Unknown. `validatedData()` (and so `writeNDEF`) also refuses those records and any `.unchanged` / `.reserved` record with `invalidParameter`.
- Absolute-URI records (TNF `03h`) decode the URI from the TYPE field (was the payload); a Smart Poster without a `U` record takes its URI from an absolute-URI child.
- Type 2 reads skip the lock and reserved bytes declared by Lock Control / Memory Control TLVs (T2T 1.0 §2.3.4 / §2.3.5). Type 2 writes keep NULL and control TLVs at the start of the data area (so a preserved control TLV costs its bytes of capacity), stop before declared reserved bytes, and may read pages 7-10 once.
- `NDEFTagMapping.encodeNDEFTLV(_:)` now `throws`: a message longer than `FFFEh` bytes (the largest 3-byte TLV length; `FFFFh` is reserved) throws `ndefCapacityExceeded` instead of encoding a truncated length. Type 5 writes and `buildType5Blocks` cap their capacity there.
- Type 5 reads check the CC like writes do: a major version above 1 throws `tagNotNDEFFormatted` and a CC denying read access (CC1 b3-b2 ≠ `00b`) throws `tagLocked`; `extractType5Message` / `type5FormattedCCLength` return `nil` for them. New `NDEFTagMapping.type5ReadableCCLength(leadingBytes:)`.
- `buildType5Blocks` (and so `formatNDEF`) puts the NDEF TLV right after the CC (byte 4 or 8) for every block size; with 8-byte blocks and a 4-byte CC it used to start at byte 8.
- Type 2 writes keep leading Lock / Memory Control TLVs only when they are well formed (length 3) and followed by an NDEF or Terminator TLV (or only by NULL TLVs through page 10); other leading bytes are overwritten from page 4 instead of being kept or refusing the write.

#### DESFire

- `DESFireFileType` gains `.transactionMAC` (exhaustive switches must handle it).
- EV2 session keys and IVs follow AN12196; hardware versions `0x12` / `0x22` / `0x42` are EV2 and `0x33` is EV3. The dump skips locked applications / files and Transaction MAC files.
- `pcdCapabilities` (AuthenticateEV2First and the EV2 read helpers / facades) defaults to empty instead of six zero bytes and accepts 0 to 6 bytes. 1.1.2 required six bytes but always sent Part 1 as `KeyNo ‖ 00`; the empty default keeps that wire format. A non-empty value is now actually sent as `LenCap ‖ PCDcap2`, so an explicit six-zero-byte argument, ignored in 1.1.2, now sends `LenCap = 06` and six bytes; drop it. The EV2First Part 2 answer must be exactly 32 bytes.
- The AuthenticateISO read helpers (`readDataAuthenticatedISO`, `readRecordsAuthenticatedISO`, `getValueAuthenticatedISO`) strip the 8-byte CMAC the card appends, so they return 8 bytes less than before. The MAC is not verified.
- Hardware major version `0x43` is EV3.

#### FeliCa

- `FeliCaCommands.readPlainServices` is `async throws` (was `async`). Tag loss throws instead of returning an empty result.
- `writeFeliCaBlocks` writes one block per Write Without Encryption by default (was 4), because FeliCa Lite / Lite-S accept only one. Pass `maxBlocksPerWrite:` for cards that accept more.

#### Transit

- `TransitTransaction.amount` and `balanceAfter` are `Int?` (were `Int`). `nil` means no recognized amount / no balance exposed; do not show it as zero.
- `amount` is an unsigned magnitude for every reader; the direction comes from `type`.
- Tag loss and cancellation throw instead of returning zero balances or truncated history.
- KS X 6924 history comes from SFI 4 records. CEPAS timestamps count from 1995-01-01 00:00 Singapore time.
- Japan IC: ticket-machine and fare-adjustment records (console types `03`, `07`, `08`, `12`-`15`) have `exitStation == nil`; bus records (console type `05`) have no stations and put the line and stop codes in `metadata["busLineCode"]` / `metadata["busStopCode"]`.
- CEPAS: type `76` (bus refund) is a `.topup` and `04` (service charge) a `.purchase`, both with an amount (were `.unknown` without one).
- Japan IC: history slots whose date field is zero (unused slots such as `00 00 00 80 …`) are dropped, as Metrodroid does; records with an out-of-range date or purchase time are kept with `date == nil`; process `07h` (new issue, initial deposit) is a `.topup`.

#### MemoryDump

- Flipper, Proxmark3 MFU and libnfc MFD exports throw when a page is not exactly 4 bytes.
- Imports throw on out-of-range or duplicate pages, more than 256 pages, or a Proxmark header whose page count does not match. Proxmark header detection changed: a file that also matches a plain page dump is read as plain unless the header's version field is a GET_VERSION response or all zero.

#### Logging

- `NFCLogConfiguration.logger` is a lock-backed computed static property.
- Payload bytes, UIDs and block contents are hidden by default; set `NFCLogConfiguration.logPayloads = true` to log them. PIN, password and authentication exchanges are always redacted.
- Removed the app-template `Logger` statics: `Logger.app`, `.ui`, `.network`, `.model`, `.database`, `.syncEngine`, `.chatService` and `Logger.loggingSubsystem`. Create your own `Logger(subsystem:category:)`.
- Renamed `Logger.debugFile` / `infoFile` / `errorFile` to `nfcDebugFile` / `nfcInfoFile` / `nfcErrorFile` (no forwarders).

#### Session

- A second concurrent `scan` on the same `NFCSessionManager` throws `NFCError.scanInProgress`.
- Cancelling the calling task (while waiting for a tag or while connecting) invalidates the session and throws `CancellationError`.
- Ending a pending scan with `invalidate()` throws `NFCError.sessionInvalidatedByCaller`.
- A failure that races a user cancel is reported as `.userCanceled`.

#### API shape

- `NFCSessionManager`, `MiFareTransport`, `ISO7816Transport`, `FeliCaTransport`, `ISO15693Transport`, `SecureMessagingTransport` and `LogStore` are `open class` (were `public final class`).
- Reader and command types are `open class` (were `struct`): `UltralightCommands`, `UltralightDump`, `DESFireCommands`, `DESFireDump`, `FeliCaCommands`, `FeliCaType3Reader`, `ISO15693Reader`, `ISO15693SecurityManager`, `Type4Reader`, `Type4Tag`, `PassportReader`, `MyNumberCardReader`, `JapanICReader`, `OctopusReader`, `KSX6924Reader`, `TUnionReader`, `CEPASReader`. All stored state is immutable and the initializers are unchanged, so call sites compile as before; they are now reference types.
- Facade functions were renamed to verb + family + noun. The old names remain as deprecated forwarders (see Deprecated).
- `MyNumberCardReader.read(items:cardInfoInputSupportPIN:onProgress:)` is the `open` override point. `read(items:cardInfoInputSupportPIN:)` is `public`, not overridable, and forwards to it.
- `CommandAPDU.le` is a computed property derived from the new `expectedResponseLength`.
- Card identification changes: ATQA `0304` + SAK `20` is DESFire; other SAK `20` (including MIFARE Plus ATQAs `0002` / `0004` / `0042` / `0044`, previously `.mifarePlusSL3_2K` / `_4K`) and SAK `28` / `38` are `.smartMX`; Ultralight C is detected by READ `2Bh`; system code `88B4` is split into FeliCa Lite / Lite-S; NTAG210 / NTAG212 are detected from GET_VERSION.
- My Number: a refused PIN or a blocked PIN throws `pinVerificationFailed(remainingAttempts:)`; the PIN is never sent when the retry counter is already 0.
- `ISO14443.parseATS` accepts an ATS that still starts with TL and returns empty fields when T0 b8 is set; `ATSInfo.maxFrameSize` maps FSCI 9-C to 512-4096 bytes (was 256).

### Added

- `Error.isNFCCancellation`, `NFCError.isUserCancellation`, `NFCError: Equatable, LocalizedError` with localized (en, zh-Hans) descriptions.
- `CoreExtendedNFC.scan(pollingTargets:message:manager:)` and `scanAndDump(pollingTargets:message:manager:)`.
- `CoreExtendedNFC.readPassport(...manager:onProgress:)` and `readPassport(transport:mrzKey:dataGroups:performActiveAuth:trustAnchorsDER:onProgress:)` for a transport you already hold.
- `CoreExtendedNFC.readMyNumberCard(items:cardInfoInputSupportPIN:message:manager:onProgress:)`, `readMyNumberCard(transport:items:cardInfoInputSupportPIN:onProgress:)` and `lookupMyNumberRemainingPINAttempts(transport:pinType:)`.
- `NFCSessionManager` subclass hooks: `sessionDidBecomeActive(_:)`, `sessionDidInvalidate(_:error:)`, `invalidateAfterFailure(_:)`, and the class functions `identifyTag(_:monitor:)`, `pollingOptions(from:)`, `invalidationError(from:)`, `failureOutcome(for:userCanceled:)`. Also `wasCanceledByUser`.
- `PassportModel(rawDataGroups:cardAccessRaw:performPassiveAuthentication:trustAnchorsDER:dataGroupReadStatus:)` builds a model offline with the reader's own parsers.
- `PassportModel.dataGroupReadStatus`, `reverifyPassiveAuthentication(trustAnchorsDER:)`, `reverifyingSecurity(trustAnchorsDER:)`; `ActiveAuthenticationResult.classified(by:)`; `PassportSecurityStageResult.passiveAuthentication(_:sodPresent:)` and `activeAuthentication(_:passiveAuthentication:)`.
- ISO 15693 extended commands: `ISO15693Reader.readBlock(at:)`, `writeBlock(at:data:)`, `readAllBlocks(info:)`; reads, dumps, NDEF writes and `formatNDEF` past block 255.
- ISO 15693 facade ranges as `ClosedRange<Int>` (bounds-checked).
- Singapore CEPAS reader (`CEPASReader`), included in `readTransitBalance`.
- `NFCLogConfiguration.logPayloads` and `NFCLogRedaction`.
- `CommandAPDU.expectedResponseLength` with extended Lc / Le, `APDUExchange.transmit` (6Cxx retry, bounded 61xx chaining), `ResponseAPDU.binaryData(for:)`, `ResponseAPDU.isApplicationNotFound`.
- `CardIdentifier.identify(atqaValue:sak:)` and `atqaValue(wireOrder:)`.
- Public memberwise initializers for `ISO15693SystemInfo` and `UltralightMemoryMap`.
- Parsers, constants, crypto helpers, NDEF mapping (`NDEFTagMapping`) and facade helpers are `public`.
- PACE on the Brainpool curves brainpoolP224r1, P256r1, P320r1, P384r1 and P512r1 (parameter IDs 11, 13, 14, 16, 17), alongside NIST P-256/384/521; `DomainParameterID.isBrainpoolCurve` and `isSupportedForPACE`.
- `PACEHandler.selectPACEInfo(from:)`, `isSupported(_:)` and `unsupportedReason(for:)`; `performPACE(...mappingPrivateKey:ephemeralPrivateKey:)` to replay test vectors such as ICAO 9303-11 Appendix G.1; `OpenSSLPACECurve.isValidPrivateScalar(_:)`.
- `PACEDomainParameterInfo` and `SecurityInfos.paceDomainParameterInfos`. `SecurityInfos` saved before these fields existed still decode.
- `ActiveAuthenticationVerifier.minimumRSAModulusBits`, `SODParser.ldsSecurityObjectOID` and `SODParser.validateLDSSecurityObjectVersion(_:)`.
- T4T mapping 1.0 support: `Type4Reader` falls back to the NDEF application `D2760000850100` (selecting files with P2 = `00h`); `Type4Constants.ndefAIDVersion1`, `Type4Reader.selectedApplicationAID`.
- `NDEFTagMapping.lengthLastWriteOrder(_:blockSize:tlvOffset:)` and `type5SpecialFrameFlag`; `UltralightCAccessConfiguration.firstProtectedPage(fromAUTH0:)`; `writeFeliCaBlocks(...maxBlocksPerWrite:...)`.
- Reference documents: vendored RFC 4493, RFC 5280, RFC 5652, NIST FIPS 197, FIPS 180-4 and SP 800-38B in `docs/references/` (licences in its README), and `docs/research/references.html` linking the ICAO, BSI, ISO/IEC, NFC Forum, NXP and Sony specifications and open-source cross-references.

### Changed

- Type 5 `formatNDEF` on a tag with more than 256 blocks covers the whole memory with extended commands (CC magic `E2h`). It falls back to blocks 0-255 (CC magic `E1h`) when the tag rejects them.
- Type 5 `readNDEF` reads only the CC and the blocks covering the MLEN area.
- Type 4 writes split the NLEN / ENLEN header by MLc, and T4T 3.0 extended NDEF files (ENLEN) are supported.
- `FeliCaCommands.ServiceReadResult` and `CardInfoRefiner.FeliCaLiteConstants` are nested under their owners and public (they were private / internal top-level types).
- `LockedValue`, `AsyncExchangeGate`, `SessionTerminationMonitor` and `OpenSSLPACECurve` stay `final`. `OpenSSLPACECurve` is intentionally not `Sendable`: it owns an OpenSSL `BN_CTX` and is used within a single PACE run.

### Deprecated

Facade functions (each forwards to the new name):

| Deprecated | Use instead |
| --- | --- |
| `readPages(startPage:transport:)` | `readUltralightPages(startPage:transport:)` |
| `writePage(_:data:memoryMap:allowIrreversible:transport:)` | `writeUltralightPage(_:data:memoryMap:allowIrreversible:transport:)` |
| `fastRead(from:to:transport:)` | `fastReadUltralightPages(from:to:transport:)` |
| `compatibilityWrite(_:data:memoryMap:allowIrreversible:transport:)` | `compatibilityWriteUltralightPage(_:data:memoryMap:allowIrreversible:transport:)` |
| `readSignature(transport:)` | `readNTAGSignature(transport:)` |
| `readCounter(counterID:transport:)` | `readNTAGCounter(counterID:transport:)` |
| `passwordAuth(password:transport:)` | `authenticateUltralightPassword(password:transport:)` |
| `readAuthConfig(configStartPage:transport:)` | `readUltralightAuthenticationConfiguration(configStartPage:transport:)` |
| `getApplicationIDs(transport:)` | `getDESFireApplicationIDs(transport:)` |
| `selectApplication(_:transport:)` | `selectDESFireApplication(_:transport:)` |
| `getFileIDs(transport:)` | `getDESFireFileIDs(transport:)` |
| `getFileSettings(_:transport:)` | `getDESFireFileSettings(_:transport:)` |
| `iso15693CustomCommand(code:parameters:transport:)` | `sendISO15693CustomCommand(code:parameters:transport:)` |
| `iso15693Challenge(cryptoSuiteIdentifier:message:transport:)` | `challengeISO15693(cryptoSuiteIdentifier:message:transport:)` |
| `iso15693Authenticate(cryptoSuiteIdentifier:message:transport:)` | `authenticateISO15693(cryptoSuiteIdentifier:message:transport:)` |
| `iso15693KeyUpdate(keyIdentifier:message:transport:)` | `updateISO15693Key(keyIdentifier:message:transport:)` |
| `readISO15693Blocks(range: NSRange, transport:)` | `readISO15693Blocks(range: ClosedRange<Int>, transport:)` |
| `getISO15693BlockSecurityStatus(range: NSRange, transport:)` | `getISO15693BlockSecurityStatus(range: ClosedRange<Int>, transport:)` |
| `configureISO15693AFI(_:lock:transport:)` | `configureISO15693AFI(_:permanentlyLock:transport:)` |
| `configureISO15693DSFID(_:lock:transport:)` | `configureISO15693DSFID(_:permanentlyLock:transport:)` |
| `readType4CC(transport:)` | `readType4CapabilityContainer(transport:)` |
| `readMyNumberCard(info:transport:items:cardInfoInputSupportPIN:)` | `readMyNumberCard(transport:items:cardInfoInputSupportPIN:onProgress:)` |
| `lookupMyNumberRemainingPINAttempts(info:transport:pinType:)` | `lookupMyNumberRemainingPINAttempts(transport:pinType:)` |

Types and members:

| Deprecated | Use instead |
| --- | --- |
| `typealias ActiveAuthStatus` | `ActiveAuthenticationStatus` |
| `typealias PassiveAuthStatus` | `PassiveAuthenticationStatus` |
| `typealias ActiveAuthPublicKey` | `ActiveAuthenticationPublicKey` |
| `Type4Tag` | `Type4Reader` (`readCC()` is `readCapabilityContainer()`) |
| `ISO15693SecurityManager.configureAFI(_:lock:)` | `configureAFI(_:permanentlyLock:)` |
| `ISO15693SecurityManager.configureDSFID(_:lock:)` | `configureDSFID(_:permanentlyLock:)` |
| `ISO15693Reader.readAllBlocks(transport:)` | `readAllBlocks(info:)` |
| `ISO15693Reader.writeBlock(_:data:transport:)` | `writeBlock(at:data:)` |

### Fixed

- **Protocol parsing:** ASN.1 lengths and tags are bounded and slice-safe; APDU encoding never traps; NDEF chunked records are reassembled, Smart Poster decoding is not recursive, and URI abbreviation picks the longest prefix; `Data(hexString:)` rejects signs.
- **Session lifecycle:** lock-protected scan state, stale-session callbacks ignored, every continuation resumed exactly once, CoreNFC reader errors mapped to `NFCError` in every transport, the session closed when refinement fails, and a released manager invalidates its session.
- **Passport / eMRTD (ICAO 9303):** PACE K_pi and authentication token, rejection of reflected PACE keys, mandatory DO'8E / DO'99, strict unpadding, odd-INS and extended-length Secure Messaging, serialized exchanges so the SSC cannot desynchronize, SM session poisoning after an unsafe exchange, CA session keys, the DSC certification path validated on the certificate CMS actually used, constant-time MAC / token comparisons, AA before EAC data groups, and per-file read caps.
- **NDEF mapping:** Type 2 CC check, Type 5 8-byte CC and MLEN bounds, CC access bits, Type 4 read/write loops terminate and NLEN is bounded.
- **Ultralight / NTAG:** NTAG210/212 maps, two-phase COMPATIBILITY_WRITE, FAST_READ guards, partial dumps of read-protected tags, and log redaction of password and key writes.
- **DESFire:** zero IV for EV2First part 2, empty record files, record-size overflow, bounded AF chaining.
- **FeliCa:** 3-byte block list elements, service attribute codes, Type 3 attribute validation, 16-service read chunks.
- **Transit:** Japan IC console / process tables and purchase times, KS X 6924 SFI 4 records and Snapper detection, T-Union top-up type, AID labels.
- **MemoryDump:** imports, exports and diffs never trap or truncate.
- **Spec test vectors (self-check round 2):** executable tests for FIPS 197 / SP 800-38B / FIPS 180-4 examples, ICAO 9303-11 Appendices D, F, G and I plus Parts 3-6 and 10 specimens, proxmark3 DESFire / Ultralight vectors, AN10833 and MF1S50 access conditions, ndeflib / nfcpy / Android CTS NDEF vectors, and Metrodroid / FareBot transit dumps (`Tests/CoreExtendedNFCTests/Vectors/`).
- **Logging:** UTF-8-safe `readTail`, no queue deadlock, race-free logger configuration, file protection on log files.
- **My Number:** the retry counter is checked before VERIFY, items are de-duplicated so VERIFY is sent once, and the individual number is no longer found by regex.
- **PACE (spec verification):** the first supported PACEInfo is used instead of always the first (ICAO 9303-11 §4.4.4.1); MSE:Set AT sends the domain parameter ID in tag `84` (§4.4.4.1); PACEDomainParameterInfo is no longer parsed as PACEInfo (§9.2); unsupported parameters fall back to BAC before any PACE APDU.
- **Secure Messaging:** extended outer Le `0000` whenever the protected command is extended (ICAO 9303-11 §9.8, Figure 5); 16-byte AES SSC (§9.8.2); verified against the Appendix D.4 READ BINARY vector.
- **Passive Authentication:** eContentType and contentType attribute checked (RFC 5652 §11.1, ICAO 9303-10 §4.6.2); LDSSecurityObject version and PrintableString LDSVersionInfo (ICAO 9303-10 §4.6.2.2); DSC keyUsage digitalSignature (ICAO 9303-12). Documented limits: no CRL checks, CSCA link certificates must be supplied in `trustAnchorsDER` with their CSCA, exactly one SignerInfo.
- **Active Authentication:** RSA modulus and signature length checks (ICAO 9303-11 §6.1, ISO/IEC 9796-2), ECDSA `r ‖ s` length (BSI TR-03111 §5.2.1); `verify` documents that its result must go through `classified(by:)`.
- **MRZ:** TD1 / TD2 document numbers longer than nine characters (ICAO 9303-5 / -6 §4.2.2, Note j).
- **Passport (adversarial review round 3):** PACE no longer completes with a chip that sends an empty encrypted nonce or one that decrypts to 0 mod n. Such a nonce maps the generator to H, so the session keys did not depend on the password. A clone that refuses INTERNAL AUTHENTICATE or hides a listed DG15 no longer gets a `skipped` / `notAdvertised` AA stage. A PACE-to-BAC downgrade is detected from DG14. DG2 parsing walks TLV levels as slices, so deep nesting no longer copies a multi-megabyte payload at every level. `ASN1Parser.findTag` copies only the node it finds. There is a new `ASN1Parser.parseTLVHeaders(_:)` / `TLVHeader` for parsing without copies. DG14 INTEGERs no longer wrap.
- **API safety (adversarial review round 3):** an Ultralight C whose GET_VERSION NAK reaches the library as `tagConnectionLost` (how CoreNFC reports a NAKed optional command) is now probed with READ `2Bh` and identified, instead of staying `.mifareUltralight`; user cancel, session invalidation, timeouts and task cancellation still propagate (`CardInfoRefiner.isGetVersionNAK(_:)`). Public helpers no longer trap on caller input: `UltralightMemoryMap.isUserDataPage(_:)` is `false` for an empty range, `userDataByteCount` is computed in `Int` (0 for an empty range), the new `isValid` / `validate()` let `writePage` / `compatibilityWrite` / `UltralightDump.restore` refuse a malformed map with `invalidParameter`, `DESFireCommands.deriveISOSessionKey(key:rndA:rndB:)` throws `invalidParameter` for a key that is not 16 bytes or an RndA / RndB shorter than 8 bytes, and `readAuthConfig(configStartPage:)` checks the READ length. The `rndA:` / `randomA:` overloads are documented as test and trace seams. Log redaction also covers DESFire ChangeKeyEV2 (`C6h`), Ultralight AES key pages `30h`-`37h` (MF0AES(H)20 §8.6.3) and FeliCa Write Without Encryption to the Lite / Lite-S CK block `87h` (FeliCa Lite-S User's Manual §3.1.11).
- **DESFire:** AuthenticateISO session key for single-DES keys, including the all-zero factory key (proxmark3 `desfirecore.c`); CMAC stripped from plain responses after AuthenticateISO (proxmark3 `DesfireSecureChannelDecodeEV1`); EV2First sends PCDcap2 and requires a 32-byte Part 2 (AN12343 §10.1); GetVersion `0x43` = EV3 (proxmark3 `cmdhfmfdes.c`); `AESCMAC` accepts `Data` slices. Unsupported features are documented: AuthenticateAES, AuthenticateEV2NonFirst, CMAC secure messaging, command counter, TMAC.
- **NDEF (spec verification):** Type 2 and Type 5 write the TLV length as zero first and the real length last (NFC Forum T2T §6.4.3, T5T §7.5.1); erased Type 3 / 4 / 5 tags read as `ndefMessageNotFound`; T4T mapping 1.0 (nfcpy `tt4.py`); Type 5 special-frame CC refused (T5T §4.3.1); Type 2 exact-fill without terminator (T2T §2.3).
- **Identification:** SAK `20` with a MIFARE Plus ATQA is `.smartMX` (AN10833 §2.1); FSCI 9-C (ISO/IEC 14443-4:2016); ATS with TL, T0 b8 (ISO/IEC 14443-4 §5.2); NTAG I2C not taken for NTAG216 and storage code `06h` removed (NXP GET_VERSION tables); Ultralight C AUTH1 bit 0 and AUTH0 ≥ `30h` (MF0ICU2 §7.5.8, Table 12).
- **FeliCa:** one block per write by default (FeliCa Lite-S User's Manual, Write Without Encryption); failure logs print Status Flag 1 and 2 in hex; purse service attribute comments.
- **Transit (spec verification):** CEPAS bus refund `76` and service charge `04` amounts (Metrodroid `CEPASTransaction`); Japan IC ticket-machine and bus records (Metrodroid `SuicaTrip`); the Octopus offset documents that sources disagree (350 vs 500 after 2017-10-01) and how to override it with `OctopusReader(transport:balanceOffset:)`.
- **NDEF (adversarial review round 3):** a Type 2 / Type 5 write interrupted while finalising a 3-byte TLV length that spans two blocks no longer leaves a wrong non-zero length: the block holding the first length byte is written last. Type 5 formats with block sizes other than 4 or 8 read back. `extractTLVNDEF`, `parseTLVLength`, `type2WriteLayout`, `buildType2Area` and the Type 5 CC helpers accept `Data` slices. Type 4 writes document that the length update is not atomic when MLc is smaller than the NLEN / ENLEN field.
- **Transit / MemoryDump (adversarial review round 3):** `MemoryDump.importProxmark3MFU`, `CEPASReader.transaction(_:recordNumber:)`, `CEPASReader.readBalanceAndHistory(purse:)` and `TUnionReader.parseFileInfo(_:source:)` accept `Data` slices; a CEPAS record shorter than 16 bytes is an `.unknown` transaction and a T-Union file 15 shorter than 28 bytes gives `source == "unavailable"` instead of trapping. Proxmark3 MFU exports of 2, 6, 27, 31, 34, 121 or 217 pages, whose size equals a plain dump, import back as written (were read as plain pages or rejected). `TUnionReader.parseBCDDateTime` rejects non-BCD nibbles. Japan IC history keeps records whose date field is non-zero but out of range (Metrodroid `SuicaUtil.extractDate`); they were dropped.
- **Example app:** the MIFARE Classic access-bits decoder follows NXP MF1S50 Tables 7 and 8 (5 of 8 data-block and 6 of 8 sector-trailer conditions were wrong).

[2.1.0]: https://github.com/Lakr233/CoreExtendedNFC/compare/2.0.0...2.1.0
[2.0.0]: https://github.com/Lakr233/CoreExtendedNFC/compare/1.1.2...2.0.0

Earlier versions: see [GitHub releases](https://github.com/Lakr233/CoreExtendedNFC/releases).
