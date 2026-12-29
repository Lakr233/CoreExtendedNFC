// DESFire dump orchestration tests (hand-built transcripts, not card captures).
//
// Native status words follow the DESFire 0x91xx class: 91 00 OK, 91 AE
// authentication error. File type 0x05 is the EV2/EV3 Transaction MAC file
// (NXP MF3D(H)x2 / MF3D(H)x3 datasheets).
@testable import CoreExtendedNFC
import Foundation
import Testing

struct DESFireDumpTests {
    private static func ok(_ bytes: [UInt8] = []) -> ResponseAPDU {
        ResponseAPDU(data: Data(bytes), sw1: 0x91, sw2: 0x00)
    }

    private static let authError = ResponseAPDU(data: Data(), sw1: 0x91, sw2: 0xAE)

    @Test
    func `Files with the same ID in different applications get distinct identifiers`() async throws {
        let mock = MockTransport()
        mock.apduResponses = [
            Self.ok([0x01, 0x00, 0x00, 0x02, 0x00, 0x00]), // GetApplicationIDs
            Self.ok(), // Select app 1
            Self.ok([0x01]), // GetFileIDs
            Self.ok([0x00, 0x00, 0xEE, 0xEE, 0x04, 0x00, 0x00]), // Standard file, 4 bytes
            Self.ok([0xA1, 0xA2, 0xA3, 0xA4]), // ReadData
            Self.ok(), // Select app 2
            Self.ok([0x01]),
            Self.ok([0x00, 0x00, 0xEE, 0xEE, 0x04, 0x00, 0x00]),
            Self.ok([0xB1, 0xB2, 0xB3, 0xB4]),
        ]

        let dump = try await CoreExtendedNFC.dumpCard(
            info: CardInfo(type: .mifareDesfireEV1, uid: mock.identifier),
            transport: mock
        )

        #expect(dump.files.map(\.identifier) == [
            Data([0x01, 0x00, 0x00, 0x01]),
            Data([0x02, 0x00, 0x00, 0x01]),
        ])
        #expect(dump.files.map(\.data) == [Data([0xA1, 0xA2, 0xA3, 0xA4]), Data([0xB1, 0xB2, 0xB3, 0xB4])])
        #expect(dump.files.first?.name == "App 010000 / File 01")
    }

    @Test
    func `Application refusing GetFileIDs is skipped and the dump continues`() async throws {
        let mock = MockTransport()
        mock.apduResponses = [
            Self.ok([0x01, 0x00, 0x00, 0x02, 0x00, 0x00]),
            Self.ok(), // Select app 1
            Self.authError, // GetFileIDs -> 91 AE
            Self.ok(), // Select app 2
            Self.ok([0x01]),
            Self.ok([0x00, 0x00, 0xEE, 0xEE, 0x02, 0x00, 0x00]),
            Self.ok([0xCA, 0xFE]),
        ]

        let dump = try await CoreExtendedNFC.dumpCard(
            info: CardInfo(type: .mifareDesfireEV1, uid: mock.identifier),
            transport: mock
        )

        #expect(dump.files.count == 1)
        #expect(dump.files.first?.identifier == Data([0x02, 0x00, 0x00, 0x01]))
        #expect(dump.facts.contains(.init(key: "Locked Applications", value: "1")))
    }

    @Test
    func `Transaction MAC and unknown file types do not abort the dump`() async throws {
        let mock = MockTransport()
        mock.apduResponses = [
            Self.ok([0x01, 0x00, 0x00]),
            Self.ok(), // Select
            Self.ok([0x0F, 0x1E, 0x01]), // GetFileIDs
            Self.ok([0x05, 0x00, 0xF0, 0xFF, 0x00, 0x00, 0x00]), // TMAC file, not read
            Self.ok([0x77, 0x00, 0xF0, 0xFF, 0x00, 0x00, 0x00]), // Unknown type
            Self.ok([0x00, 0x00, 0xEE, 0xEE, 0x01, 0x00, 0x00]),
            Self.ok([0x42]),
        ]

        let dump = try await CoreExtendedNFC.dumpCard(
            info: CardInfo(type: .mifareDesfireEV2, uid: mock.identifier),
            transport: mock
        )

        #expect(dump.files.map(\.identifier) == [Data([0x01, 0x00, 0x00, 0x01])])
        #expect(dump.facts.contains(.init(key: "Skipped Files", value: "2")))
        // GetVersion is never re-sent and the TMAC file is never read.
        #expect(mock.sentAPDUs.map(\.ins) == [0x6A, 0x5A, 0x6F, 0xF5, 0xF5, 0xF5, 0xBD])
    }

    @Test
    func `Empty record files are dumped as empty files instead of aborting`() async throws {
        // READ_RECORDS on a record file with no records answers 91 BE
        // (BOUNDARY_ERROR). The dump must keep going.
        let mock = MockTransport()
        mock.apduResponses = [
            Self.ok([0x01, 0x00, 0x00]),
            Self.ok(), // Select
            Self.ok([0x01, 0x02, 0x03]), // GetFileIDs
            // Cyclic record file: recSize 16, maxRecords 4, currentRecords 0.
            Self.ok([0x04, 0x00, 0xEE, 0xEE, 0x10, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]),
            // Linear record file whose settings claim 1 record, but the PICC says 91 BE.
            Self.ok([0x03, 0x00, 0xEE, 0xEE, 0x10, 0x00, 0x00, 0x04, 0x00, 0x00, 0x01, 0x00, 0x00]),
            ResponseAPDU(data: Data(), sw1: 0x91, sw2: 0xBE),
            Self.ok([0x00, 0x00, 0xEE, 0xEE, 0x01, 0x00, 0x00]),
            Self.ok([0x42]),
        ]

        let dump = try await CoreExtendedNFC.dumpCard(
            info: CardInfo(type: .mifareDesfireEV1, uid: mock.identifier),
            transport: mock
        )

        #expect(dump.files.map(\.identifier) == [
            Data([0x01, 0x00, 0x00, 0x01]),
            Data([0x01, 0x00, 0x00, 0x02]),
            Data([0x01, 0x00, 0x00, 0x03]),
        ])
        #expect(dump.files.map(\.data) == [Data(), Data(), Data([0x42])])
        // The zero-record file is never read; the stale one is read once.
        #expect(mock.sentAPDUs.map(\.ins) == [0x6A, 0x5A, 0x6F, 0xF5, 0xF5, 0xBB, 0xF5, 0xBD])
    }

    @Test
    func `Locked application directory yields an empty dump instead of an error`() async throws {
        let mock = MockTransport()
        mock.apduResponses = [Self.authError]

        let dump = try await CoreExtendedNFC.dumpCard(
            info: CardInfo(type: .mifareDesfireEV1, uid: mock.identifier),
            transport: mock
        )

        #expect(dump.files.isEmpty)
        #expect(dump.capabilities.contains(.authenticationRequired))
    }

    @Test
    func `Files that fail with another status do not end the dump`() async throws {
        let mock = MockTransport()
        let integrityError = ResponseAPDU(data: Data(), sw1: 0x91, sw2: 0x1E)
        mock.apduResponses = [
            Self.ok([0x01, 0x00, 0x00]),
            Self.ok(), // Select
            Self.ok([0x01, 0x02, 0x03]), // GetFileIDs
            Self.ok([0x00, 0x00, 0xEE, 0xEE, 0x01, 0x00, 0x00]),
            Self.ok([0x41]),
            integrityError, // GetFileSettings of file 2
            Self.ok([0x00, 0x00, 0xEE, 0xEE, 0x01, 0x00, 0x00]),
            integrityError, // ReadData of file 3
        ]

        let dump = try await CoreExtendedNFC.dumpCard( // before: threw desfireError, file 1 was lost
            info: CardInfo(type: .mifareDesfireEV1, uid: mock.identifier),
            transport: mock
        )

        #expect(dump.files.map(\.data) == [Data([0x41])])
        #expect(dump.facts.contains(.init(key: "Skipped Files", value: "2")))
        #expect(dump.capabilities == [.partiallyReadable])
    }

    @Test
    func `Tag lost while reading a file still ends the dump`() async {
        let mock = MockTransport()
        mock.apduResponses = [
            Self.ok([0x01, 0x00, 0x00]),
            Self.ok(),
            Self.ok([0x01]),
            Self.ok([0x00, 0x00, 0xEE, 0xEE, 0x01, 0x00, 0x00]),
        ]
        mock.apduFailures = [4: .tagConnectionLost]

        await #expect(throws: NFCError.tagConnectionLost) {
            _ = try await CoreExtendedNFC.dumpCard(
                info: CardInfo(type: .mifareDesfireEV1, uid: mock.identifier),
                transport: mock
            )
        }
    }

    @Test
    func `Transport failures still propagate`() async {
        let mock = MockTransport()
        mock.apduResponses = [Self.ok([0x01, 0x00, 0x00]), Self.ok()]
        mock.apduFailures = [2: .tagConnectionLost]

        await #expect(throws: NFCError.self) {
            _ = try await CoreExtendedNFC.dumpCard(
                info: CardInfo(type: .mifareDesfireEV1, uid: mock.identifier),
                transport: mock
            )
        }
    }

    @Test
    func `Dump honours task cancellation`() async {
        let mock = MockTransport()
        mock.apduResponses = [Self.ok([0x01, 0x00, 0x00])] + Array(repeating: Self.ok(), count: 10)
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await DESFireDump(commands: DESFireCommands(transport: mock))
                .dumpAll(cardInfo: CardInfo(type: .mifareDesfireEV1, uid: mock.identifier))
        }
        await #expect(throws: CancellationError.self) {
            _ = try await task.value
        }
        // Only GetApplicationIDs went out before the per-application check.
        #expect(mock.sentAPDUs.count == 1)
    }

    // DESFire Light (hardware type 08h, major 30h in Proxmark3 `getCardType`) has no
    // GetApplicationIDs either.
    @Test(arguments: [UInt8(0x04), 0x08])
    func `NTAG 424 DNA and DESFire Light are dumped as a Type 4 tag`(hardwareType: UInt8) async throws {
        // NTAG 424 DNA shares DESFire's ATQA 0344h / SAK 20h (NT4H2421Gx §6) but has no
        // GetApplicationIDs: Table 22 omits 6Ah and Table 23 answers an unknown command
        // with 91 1C. GetVersion frames are the AN12196 Table 12 transcript; hardware
        // type 04h is "HW type for NTAG" (NT4H2421Gx Table 54).
        let mock = MockTransport()
        let ndefMessage = Data([0xD1, 0x01, 0x05, 0x54, 0x02, 0x65, 0x6E, 0x48, 0x69])
        let cc = Data([
            0x00, 0x17, 0x20, 0x01, 0x00, 0x00, 0xFF,
            0x04, 0x06, 0xE1, 0x04, 0x01, 0x00, 0x00, 0x00,
            0x05, 0x06, 0xE1, 0x05, 0x00, 0x80, 0x82, 0x83,
        ])
        let isoOK = ResponseAPDU(data: Data(), sw1: 0x90, sw2: 0x00)
        mock.apduResponses = [
            ResponseAPDU(data: Data(), sw1: 0x91, sw2: 0x1C), // GetApplicationIDs
            ResponseAPDU(data: Data([0x04, hardwareType, 0x08, 0x30, 0x00, 0x11, 0x05]), sw1: 0x91, sw2: 0xAF),
            ResponseAPDU(data: Data([0x04, 0x04, 0x02, 0x01, 0x01, 0x11, 0x05]), sw1: 0x91, sw2: 0xAF),
            Self.ok([0x04, 0x96, 0x8C, 0xAA, 0x5C, 0x5E, 0x80, 0xCD, 0x65, 0x93, 0x5D, 0x40, 0x21, 0x18]),
            isoOK, // SELECT NDEF application
            isoOK, // SELECT CC
            ResponseAPDU(data: cc, sw1: 0x90, sw2: 0x00),
            isoOK,
            isoOK,
            ResponseAPDU(data: cc, sw1: 0x90, sw2: 0x00),
            isoOK, // SELECT NDEF file
            ResponseAPDU(data: Data([0x00, UInt8(ndefMessage.count)]), sw1: 0x90, sw2: 0x00),
            ResponseAPDU(data: ndefMessage, sw1: 0x90, sw2: 0x00),
        ]

        let dump = try await CoreExtendedNFC.dumpCard(
            info: CardInfo(type: .mifareDesfire, uid: mock.identifier),
            transport: mock
        )

        #expect(Array(mock.sentAPDUs.prefix(4).map(\.ins)) == [0x6A, 0x60, 0xAF, 0xAF])
        #expect(dump.ndefMessage == ndefMessage)
        #expect(dump.files.map(\.identifier) == [Type4Constants.ccFileID, Data([0xE1, 0x04])])
    }

    @Test
    func `DESFire illegal command is still reported when the chip is not an NTAG`() async {
        let mock = MockTransport()
        mock.apduResponses = [
            ResponseAPDU(data: Data(), sw1: 0x91, sw2: 0x1C),
            ResponseAPDU(data: Data([0x04, 0x01, 0x01, 0x01, 0x00, 0x18, 0x05]), sw1: 0x91, sw2: 0xAF),
            ResponseAPDU(data: Data([0x04, 0x01, 0x01, 0x01, 0x04, 0x18, 0x05]), sw1: 0x91, sw2: 0xAF),
            Self.ok(Array(repeating: 0x11, count: 14)),
        ]

        await #expect(throws: NFCError.desfireError(.illegalCommand)) {
            _ = try await CoreExtendedNFC.dumpCard(
                info: CardInfo(type: .mifareDesfireEV1, uid: mock.identifier),
                transport: mock
            )
        }
        #expect(mock.sentAPDUs.count == 4)
    }
}
