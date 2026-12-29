// Reading the photo (EF.DG2) when the link or the chip fails in the middle of it.
//
// ## References
// - ICAO Doc 9303 Part 10, §4.7.2 (EF.DG2) and Part 11, §9.8 (secure messaging)
// - ISO/IEC 7816-4 §11.2.3 (READ BINARY B0 / B1), §5.1 (short and extended Le)
// - ISO/IEC 15444-1 Annex A (codestream markers) and Annex I (JP2 signature box)
// - ISO/IEC 39794-5 (face image data), encoded as in JMRTD `FaceImageDataBlock`
// - AndyQ/NFCPassportReader issues 183 and 206: reads that break off in DG2
@testable import CoreExtendedNFC
import CryptoKit
import Foundation
import Testing

struct PassportPhotoReadTests {
    private static let mrzKey = "L898902C<369080619406236"

    // MARK: - Fixtures

    private static func bytes(_ count: Int, seed: Int = 0) -> Data {
        // No FF, so no image signature appears by accident.
        Data((0 ..< count).map { UInt8(truncatingIfNeeded: ($0 &* 31 &+ $0 >> 8 &+ seed) % 251) })
    }

    private static func jpeg(_ count: Int, seed: Int = 0) -> Data {
        vectorHex("FFD8FFE000104A46494600") + bytes(count - 11, seed: seed)
    }

    /// 75 { 7F61 { 02 01, 7F60 { A1, `biometricData` } ... } }
    private static func dg2(_ biometricData: Data...) -> Data {
        let templates = biometricData.reduce(Data()) { $0 + vectorTLV(0x7F60, vectorHex("A1048702" + "0101") + $1) }
        return vectorTLV(0x75, vectorTLV(0x7F61, Data([0x02, 0x01, UInt8(biometricData.count)]) + templates))
    }

    /// A facial record header (ISO/IEC 19794-5) before `image`.
    private static func faceRecord(_ image: Data) -> Data {
        vectorHex("46414300303130000000502E0001") + image
    }

    private struct Document {
        let chip: SimulatedBACChip
        let files: [DataGroupId: Data]
    }

    /// A passport with DG1, a photo and Active Authentication.
    private static func document(photo: Data? = nil, seed: Int = 0) -> Document {
        let key = P256.Signing.PrivateKey()
        // ActiveAuthenticationInfo { id-AA, version 1, ecdsa-plain-SHA256 }
        let algorithm = vectorTLV(0x30, vectorHex("0606678108010105" + "020101" + "060A04007F00070101040103"))
        let files: [DataGroupId: Data] = [
            .com: PassportReaderSessionTests.makeCOM(tags: [0x61, 0x75, 0x6E, 0x6F]),
            .sod: PassportReaderSessionTests.makeUnsignedSOD(hashedDataGroups: [1, 2, 14, 15]),
            .dg1: PassportReaderSessionTests.makeDG1(),
            .dg2: photo ?? dg2(vectorTLV(0x5F2E, faceRecord(jpeg(9000, seed: seed)))),
            .dg14: vectorTLV(0x6E, vectorTLV(0x31, algorithm)),
            .dg15: vectorTLV(0x6F, key.publicKey.derRepresentation),
        ]
        let chip = SimulatedBACChip(files: Dictionary(uniqueKeysWithValues: files.map { ($0.fileID, $1) }))
        chip.internalAuthenticate = { try (key.signature(for: $0).rawRepresentation, 0x9000) }
        return Document(chip: chip, files: files)
    }

    private static func read(_ transport: any NFCTagTransport) async throws -> PassportModel {
        try await PassportReader(transport: transport).readPassport(mrzKey: mrzKey)
    }

    private static func isComplete(_ model: PassportModel, _ document: Document) -> Bool {
        model.rawDataGroups == document.files && model.activeAuthResult?.status == .verifiedUnauthenticatedKey
    }

    // MARK: - Broken off once

    @Test(arguments: BreakingTransport.Failure.allCases)
    func `A photo that breaks off once is read completely`(failure: BreakingTransport.Failure) async throws {
        let document = Self.document()
        let transport = BreakingTransport(document.chip)
        transport.failure = { read in
            read.offset == 4000 && transport.reconnectCount == 0 ? failure : nil
        }

        let model = try await Self.read(transport)

        #expect(Self.isComplete(model, document))
        #expect(model.faceImageData == Self.jpeg(9000))
        #expect(transport.reconnectCount == 1)
        // It goes on where it stopped, with a smaller piece, and never starts over.
        let photoReads = transport.reads.filter { $0.file == DataGroupId.dg2.fileID }
        let broken = try #require(photoReads.firstIndex { $0.offset == 4000 })
        #expect(photoReads[broken].length == 160)
        let next = try #require(photoReads.dropFirst(broken + 1).first)
        #expect(next.offset == 4000)
        #expect(next.length == 96)
        #expect(photoReads.count(where: { $0.offset == 0 && $0.length > 4 }) == 1)
        // The same chip is recognised by its SOD.
        #expect(transport.reads.count(where: { $0.file == DataGroupId.sod.fileID && $0.offset == 0 }) == 4)
    }

    @Test
    func `CoreNFC error 102 is not reported as a lost tag by the mapping`() {
        // Card probing and other cards go on after 102, so only the passport reader treats
        // it as the end of a connection.
        #expect(NFCReaderErrorMapping.map(code: 102) == .invalidResponse(Data()))
    }

    // MARK: - Broken off again and again

    @Test(arguments: [(allowed: 96, reconnects: 1), (allowed: 64, reconnects: 2)])
    func `A chip that breaks at the same place reads on in smaller pieces`(allowed: Int, reconnects: Int) async throws {
        let document = Self.document()
        let transport = BreakingTransport(document.chip)
        transport.failure = { read in
            let covers = read.file == DataGroupId.dg2.fileID && read.offset + read.length > 5000
            return covers && read.length > allowed ? .tagResponseError : nil
        }

        let model = try await Self.read(transport)

        #expect(Self.isComplete(model, document))
        #expect(transport.reconnectCount == reconnects)
    }

    @Test(arguments: [BreakingTransport.Failure.tagResponseError, .connectionLost, .secureMessagingStatus])
    func `A photo that always breaks off costs only the photo`(failure: BreakingTransport.Failure) async throws {
        let document = Self.document()
        let transport = BreakingTransport(document.chip)
        transport.failure = { read in
            read.file == DataGroupId.dg2.fileID && read.offset + read.length > 5000 ? failure : nil
        }

        let model = try await Self.read(transport)

        #expect(model.rawDataGroups == document.files.filter { $0.key != .dg2 })
        #expect(model.faceImageData == nil)
        #expect(model.dataGroupReadStatus?[.dg2]?.state == .notRead)
        // Active Authentication runs on a session of its own.
        #expect(model.activeAuthResult?.status == .verifiedUnauthenticatedKey)
        #expect(transport.reconnectCount == PassportReadRecovery.maxPerFile + 1)
    }

    /// A lost tag leaves Active Authentication open; a chip that drops its keys at DG15 fails it.
    @Test(arguments: [(BreakingTransport.Failure.connectionLost, PassportSecurityStageStatus.pending), (.secureMessagingStatus, .failed)])
    func `Reconnections are limited for the whole passport`(
        failure: BreakingTransport.Failure,
        activeAuthentication: PassportSecurityStageStatus
    ) async throws {
        let document = Self.document()
        let transport = BreakingTransport(document.chip)
        transport.failure = { read in
            [DataGroupId.dg2.fileID, DataGroupId.dg15.fileID].contains(read.file) ? failure : nil
        }

        let model = try await Self.read(transport)

        #expect(model.rawDataGroups == document.files.filter { [.com, .sod, .dg1].contains($0.key) })
        #expect(transport.reconnectCount == PassportReadRecovery.maxPerPassport)
        #expect(model.securityReport.activeAuthentication.status == activeAuthentication)
    }

    @Test
    func `DG1 that always breaks off fails the read at once`() async {
        let transport = BreakingTransport(Self.document().chip)
        transport.failure = { $0.file == DataGroupId.dg1.fileID ? .connectionLost : nil }

        await #expect(throws: NFCError.tagConnectionLost) { _ = try await Self.read(transport) }
        #expect(!transport.reads.contains { $0.file == DataGroupId.dg2.fileID })
    }

    // MARK: - Reader session ended

    @Test(arguments: [NFCError.sessionTimeout, .sessionInvalidated("103"), .systemBusy], [DataGroupId.dg2, .dg14, .dg15])
    func `An ended reader session keeps what was read`(error: NFCError, file: DataGroupId) async throws {
        let document = Self.document()
        let transport = BreakingTransport(document.chip)
        var commandCount = 0
        transport.failure = { read in
            guard read.file == file.fileID, file != .dg2 || read.offset > 4000 else { return nil }
            commandCount = transport.commandCount
            return .other(error)
        }

        let model = try await PassportReader(transport: transport).readPassport(
            mrzKey: Self.mrzKey, dataGroups: [.com, .sod, .dg1, .dg14, .dg15, .dg2]
        )

        let order: [DataGroupId] = [.com, .sod, .dg1, .dg14, .dg15, .dg2]
        let missing = try order[#require(order.firstIndex(of: file))...]
        #expect(model.rawDataGroups == document.files.filter { !missing.contains($0.key) })
        for dgId in missing {
            #expect(model.dataGroupReadStatus?[dgId]?.state == .notRead)
            #expect(model.dataGroupReadStatus?[dgId]?.detail.contains(error.localizedDescription) == true)
        }
        #expect(model.activeAuthResult == nil)
        #expect(model.securityReport.activeAuthentication.status == .pending)
        #expect(transport.commandCount == commandCount, "nothing is sent after the session ended")
        #expect(transport.reconnectCount == 0)
    }

    @Test(arguments: [NFCError.sessionTimeout, .tagConnectionLost, .invalidResponse(Data())])
    func `A connection lost in Active Authentication costs only its result`(error: NFCError) async throws {
        let document = Self.document()
        document.chip.internalAuthenticate = { _ in throw error }
        let transport = BreakingTransport(document.chip)

        let model = try await Self.read(transport)

        #expect(model.rawDataGroups == document.files)
        #expect(model.faceImageData == Self.jpeg(9000))
        #expect(model.activeAuthResult == nil)
        #expect(model.securityReport.activeAuthentication.status == .pending)
        #expect(transport.reconnectCount == 0)
    }

    @Test
    func `A cancel in Active Authentication ends the read`() async {
        let document = Self.document()
        document.chip.internalAuthenticate = { _ in throw NFCError.userCanceled }
        await #expect(throws: NFCError.userCanceled) { _ = try await Self.read(BreakingTransport(document.chip)) }
    }

    @Test(arguments: [DataGroupId.sod, .dg1])
    func `A reader session that ends before DG1 was read fails with its own error`(file: DataGroupId) async {
        let transport = BreakingTransport(Self.document().chip)
        transport.failure = { read in
            // An earlier file that failed for another reason is not reported instead.
            if read.file == DataGroupId.com.fileID { return .other(.dataGroupParseFailed("EF.COM")) }
            return read.file == file.fileID ? .other(.sessionTimeout) : nil
        }

        await #expect(throws: NFCError.sessionTimeout) { _ = try await Self.read(transport) }
    }

    @Test
    func `Without DG1 requested, an ended reader session keeps what was read, if anything`() async throws {
        let document = Self.document()
        let transport = BreakingTransport(document.chip)
        transport.failure = { $0.file == DataGroupId.dg2.fileID && $0.offset > 4000 ? .other(.sessionTimeout) : nil }
        let reader = PassportReader(transport: transport)

        let model = try await reader.readPassport(mrzKey: Self.mrzKey, dataGroups: [.sod, .dg2], performActiveAuth: false)
        #expect(model.rawDataGroups == document.files.filter { $0.key == .sod })

        transport.reset()
        await #expect(throws: NFCError.sessionTimeout) {
            _ = try await reader.readPassport(mrzKey: Self.mrzKey, dataGroups: [.dg2], performActiveAuth: false)
        }
    }

    @Test(arguments: [NFCError.userCanceled, .sessionInvalidatedByCaller])
    func `A cancelled reader session ends the read`(error: NFCError) async {
        let transport = BreakingTransport(Self.document().chip)
        transport.failure = { $0.file == DataGroupId.dg2.fileID && $0.offset > 4000 ? .other(error) : nil }

        await #expect(throws: error) { _ = try await Self.read(transport) }
        #expect(transport.reconnectCount == 0)
    }

    @Test
    func `A cancelled task is not retried`() async {
        let transport = BreakingTransport(Self.document().chip)
        transport.failure = { $0.file == DataGroupId.dg2.fileID && $0.offset > 4000 ? .cancellation : nil }

        await #expect(throws: CancellationError.self) { _ = try await Self.read(transport) }
        #expect(transport.reconnectCount == 0)
    }

    @Test
    func `A cancel while connecting again ends the read, a timeout keeps what was read`() async throws {
        let document = Self.document()
        let transport = BreakingTransport(document.chip)
        transport.failure = { $0.file == DataGroupId.dg2.fileID && $0.offset > 4000 ? .connectionLost : nil }

        transport.reconnectError = .userCanceled
        await #expect(throws: NFCError.userCanceled) { _ = try await Self.read(transport) }
        #expect(transport.reconnectCount == 1)

        transport.reset()
        transport.reconnectError = .sessionTimeout
        let model = try await Self.read(transport)
        #expect(model.rawDataGroups == document.files.filter { [.com, .sod, .dg1].contains($0.key) })
        #expect(model.dataGroupReadStatus?[.dg2]?.state == .notRead)
        #expect(transport.reconnectCount == 1, "the reader session is over")
    }

    @Test(arguments: [NFCError.tagConnectionLost, .sessionTimeout])
    func `A transport that cannot connect again reports a loss as before`(error: NFCError) async {
        let transport = MockLosingTransport(Self.document().chip, error: error)
        await #expect(throws: error) { _ = try await Self.read(transport) }
    }

    // MARK: - Another chip

    @Test
    func `Another chip after the reconnection is never mixed in`() async throws {
        let document = Self.document()
        // Same MRZ data, so BAC succeeds; other hashes in the SOD and another photo.
        let other = SimulatedBACChip(files: [
            DataGroupId.com.fileID: PassportReaderSessionTests.makeCOM(tags: [0x61, 0x75]),
            DataGroupId.sod.fileID: PassportReaderSessionTests.makeUnsignedSOD(hashedDataGroups: [1, 2]),
            DataGroupId.dg1.fileID: PassportReaderSessionTests.makeDG1(),
            DataGroupId.dg2.fileID: Self.dg2(vectorTLV(0x5F2E, Self.faceRecord(Self.jpeg(9000, seed: 99)))),
        ])
        let transport = BreakingTransport(document.chip)
        transport.failure = { $0.offset == 4000 ? .connectionLost : nil }
        transport.chipAfterReconnect = { _ in other }

        let model = try await Self.read(transport)
        #expect(model.rawDataGroups == document.files.filter { [.com, .sod, .dg1].contains($0.key) })
        #expect(model.dataGroupReadStatus?[.dg2]?.state == .notRead)
        #expect(!other.selectedFileIDs.contains(DataGroupId.dg2.fileID))

        // The right passport comes back on the second try.
        transport.reset()
        transport.failure = { $0.offset == 4000 && transport.reconnectCount == 0 ? .connectionLost : nil }
        transport.chipAfterReconnect = { $0 == 1 ? other : document.chip }
        transport.use(document.chip)
        #expect(try await Self.isComplete(Self.read(transport), document))
        #expect(transport.reconnectCount == 2)
    }

    @Test
    func `Without a file to recognise the chip by, the file starts over`() async throws {
        let document = Self.document()
        let transport = BreakingTransport(document.chip)
        transport.failure = { $0.offset == 4000 && transport.reconnectCount == 0 ? .connectionLost : nil }

        let model = try await PassportReader(transport: transport).readPassport(
            mrzKey: Self.mrzKey, dataGroups: [.dg2], performActiveAuth: false
        )

        #expect(model.rawDataGroups == document.files.filter { $0.key == .dg2 })
        #expect(transport.reads.count(where: { $0.offset == 0 && $0.length == 4 }) == 2)
    }

    // MARK: - Subclasses

    /// Reads another file before each data group.
    private final class NotingReader: PassportReader, @unchecked Sendable {
        override func readDataGroup(_ dgId: DataGroupId, transport: SecureMessagingTransport) async throws -> Data {
            _ = try await super.readDataGroup(.com, transport: transport)
            return try await super.readDataGroup(dgId, transport: transport)
        }
    }

    /// Reads whole files its own way.
    private final class SlowReader: PassportReader, @unchecked Sendable {
        override func readBinaryChunk(offset: Int, length: Int, transport: any NFCTagTransport) async throws -> Data {
            try await super.readBinaryChunk(offset: offset, length: min(length, 48), transport: transport)
        }
    }

    @Test
    func `Readers that override a read step still get whole files after a reconnection`() async throws {
        let readers: [(any NFCTagTransport) -> PassportReader] = [
            { NotingReader(transport: $0) }, { SlowReader(transport: $0) },
        ]
        for makeReader in readers {
            let document = Self.document()
            let transport = BreakingTransport(document.chip)
            transport.failure = { $0.offset > 4000 && transport.reconnectCount == 0 ? .tagResponseError : nil }
            let model = try await makeReader(transport).readPassport(mrzKey: Self.mrzKey)
            #expect(Self.isComplete(model, document))
            #expect(transport.reconnectCount == 1)
        }
    }

    // MARK: - Photos larger than 32 KB

    private static let largePhoto = dg2(vectorTLV(0x5F2E, faceRecord(jpeg(41000))))

    @Test
    func `A large photo is read from a chip that knows B1`() async throws {
        let document = Self.document(photo: Self.largePhoto)
        #expect(try await Self.isComplete(Self.read(document.chip), document))
        #expect(document.chip.oddReadBinaryCount > 50)
    }

    @Test
    func `A large photo that breaks off past 32 KB goes on there`() async throws {
        let document = Self.document(photo: Self.largePhoto)
        let transport = BreakingTransport(document.chip)
        transport.failure = { _ in
            document.chip.oddReadBinaryCount == 20 && transport.reconnectCount == 0 ? .tagResponseError : nil
        }
        #expect(try await Self.isComplete(Self.read(transport), document))
        #expect(transport.reconnectCount == 1)
    }

    @Test(arguments: [0x6D00, 0x6A86, 0x6700, 0x6B00] as [UInt16])
    func `A chip that refuses B1 is read with a long B0`(status: UInt16) async throws {
        let document = Self.document(photo: Self.largePhoto)
        document.chip.oddReadBinaryStatus = status
        #expect(try await Self.isComplete(Self.read(document.chip), document))
        #expect(document.chip.oddReadBinaryCount == 1)
    }

    @Test
    func `A chip that ends the session on B1 is read with a long B0 after a reconnection`() async throws {
        let document = Self.document(photo: Self.largePhoto)
        document.chip.oddReadBinaryStatus = 0x6D00
        document.chip.endSessionAfterPlainError = true
        let refusing = BreakingTransport(document.chip)
        #expect(try await Self.isComplete(Self.read(refusing), document))
        #expect(refusing.reconnectCount == 1)

        // The chip does not answer B1 at all.
        let silent = Self.document(photo: Self.largePhoto)
        let transport = BreakingTransport(silent.chip)
        transport.failure = { $0.isOdd ? .connectionLost : nil }
        #expect(try await Self.isComplete(Self.read(transport), silent))
        #expect(transport.reconnectCount == 1)
    }

    @Test
    func `A large photo that no command can read is reported, never cut off`() async throws {
        let document = Self.document(photo: Self.largePhoto)
        document.chip.oddReadBinaryStatus = 0x6D00
        document.chip.readAnswer = { _, _, length in length > 256 ? (Data(), 0x6700) : nil }

        let model = try await Self.read(document.chip)

        #expect(model.rawDataGroups == document.files.filter { $0.key != .dg2 })
        #expect(model.dataGroupReadStatus?[.dg2]?.state == .failed)
        #expect(model.activeAuthResult?.status == .verifiedUnauthenticatedKey)
    }

    // MARK: - Unusual answers

    /// Changes the answers for large files only, so the other files are read as usual.
    private static func answering(
        photo: Data? = nil,
        _ answer: @escaping (_ file: Data, _ offset: Int, _ length: Int) -> (Data, UInt16)?
    ) -> Document {
        let document = document(photo: photo)
        document.chip.readAnswer = { file, offset, length in file.count > 5000 ? answer(file, offset, length) : nil }
        return document
    }

    private static func slice(_ file: Data, _ offset: Int, _ length: Int) -> Data {
        Data(file.dropFirst(offset).prefix(length))
    }

    @Test
    func `Answers with an odd length are put together`() async throws {
        // Shorter than asked, with B0 and B1.
        let short = Self.answering(photo: Self.largePhoto) { (Self.slice($0, $1, min($2, 101)), 0x9000) }
        #expect(try await Self.isComplete(Self.read(short.chip), short))

        // The chip ignores Le and always returns 200 bytes, also past the end of the TLV object.
        let photo = Self.dg2(vectorTLV(0x5F2E, Self.faceRecord(Self.jpeg(9000))))
        let long = Self.document(photo: photo)
        long.chip.readAnswer = { file, offset, _ in
            file.count > 5000 ? (Self.slice(file + Data(repeating: 0xFF, count: 300), offset, 200), 0x9000) : nil
        }
        #expect(try await Self.isComplete(Self.read(long.chip), long))

        // 6282 with the last bytes.
        let atEnd = Self.answering { file, offset, length in
            (Self.slice(file, offset, length), offset + length >= file.count ? 0x6282 : 0x9000)
        }
        #expect(try await Self.isComplete(Self.read(atEnd.chip), atEnd))
    }

    @Test
    func `A chip that refuses the normal size is asked for less`() async throws {
        for refusal: UInt16 in [0x6700, 0x6F00, 0x9000] {
            // 9000 without data: some chips answer a size they cannot handle that way.
            let document = Self.answering { file, offset, length in
                length > 96 ? (Data(), refusal) : (Self.slice(file, offset, length), 0x9000)
            }
            #expect(try await Self.isComplete(Self.read(document.chip), document))
        }
    }

    @Test
    func `A photo file that ends before its TLV length is reported, never cut off`() async throws {
        let document = Self.answering { file, offset, length in
            let end = file.count - 7
            return offset < end ? (Self.slice(file, offset, min(length, end - offset)), 0x9000) : (Data(), 0x6B00)
        }

        let model = try await Self.read(document.chip)

        #expect(model.rawDataGroups[.dg2] == nil)
        #expect(model.dataGroupReadStatus?[.dg2]?.state == .failed)
        #expect(model.activeAuthResult?.status == .verifiedUnauthenticatedKey)
    }

    @Test
    func `Photo lengths in three and four octets are read`() async throws {
        let content = Self.dg2(vectorTLV(0x5F2E, Self.faceRecord(Self.jpeg(6000)))).dropFirst(4)
        for length in ["8300", "840000"] {
            let photo = vectorHex("75" + length) + Data([UInt8(content.count >> 8), UInt8(content.count & 0xFF)]) + content
            let document = Self.document(photo: photo)
            #expect(try await Self.isComplete(Self.read(document.chip), document))
        }
    }

    // MARK: - Order

    @Test
    func `The images are read after the small files`() {
        #expect(PassportReader.readOrder(for: [.com, .dg1, .dg2, .dg7, .dg11, .dg3, .dg12, .dg14, .dg15, .dg5, .sod]) == [
            .com, .sod, .dg1, .dg11, .dg12, .dg14, .dg15, .dg2, .dg7, .dg5, .dg3,
        ])
    }

    // MARK: - Log

    @Test
    func `The log says where a file broke off and what the photo is`() async throws {
        let photo = Self.dg2(vectorTLV(0x5F2E, Self.faceRecord(Self.jpeg(7777))))
        let transport = BreakingTransport(Self.document(photo: photo).chip)
        transport.failure = { $0.offset == 4000 && transport.reconnectCount == 0 ? .secureMessagingStatus : nil }
        let log = CollectingLogger()
        NFCLogConfiguration.logger = log
        defer { NFCLogConfiguration.logger = nil }

        _ = try await Self.read(transport)

        let lines = log.lines
        let stop = try #require(lines.first { $0.contains("stopped at offset 4000 of \(photo.count), 160-byte pieces") })
        #expect(stop.contains("6988"))
        #expect(lines.contains { $0.contains("DG2 (Face Image): \(photo.count) bytes") })
        #expect(lines.contains("DG2 image: JPEG, 7777 bytes"))
    }

    // MARK: - Finding the image

    private static let jp2 = vectorHex(
        "0000000C6A5020200D0A870A" + "00000014667479706A703220000000006A703220" + "0000000C6A703268AABBCCDD"
            + "000000106A703263FF4FFF51AABBCCDD"
    )
    private static let codestream = vectorHex("FF4FFF51002F") + bytes(200)

    @Test
    func `The first complete image signature decides where the image starts`() throws {
        // 0000000C alone, and FFD8 that is no JPEG, are not the start of an image.
        for decoy in ["0000000C", "FFD80000", "0000000CFFD800"] {
            for image in [Self.jpeg(500), Self.jp2, Self.codestream] {
                let record = Self.faceRecord(vectorHex(decoy) + image)
                #expect(try DataGroupParser.parseDG2(Self.dg2(vectorTLV(0x5F2E, record))) == image)
            }
        }
        // Signatures inside the image data do not count.
        let codestream = Self.codestream + vectorHex("0000000C") + vectorHex("FFD8FF") + Self.bytes(20)
        #expect(try DataGroupParser.parseDG2(Self.dg2(vectorTLV(0x5F2E, Self.faceRecord(codestream)))) == codestream)
    }

    @Test
    func `A DG2 without a known image returns the biometric data`() throws {
        let record = Self.faceRecord(Self.bytes(100))
        let data = Self.dg2(vectorTLV(0x5F2E, record))
        #expect(try DataGroupParser.parseDG2(data) == record)
        #expect(DG2Parser.formatName(of: record) == nil)
        #expect(throws: NFCError.self) { _ = try DataGroupParser.parseDG2(vectorTLV(0x75, vectorHex("7F6103020100"))) }
    }

    @Test
    func `The first face with an image is taken`() throws {
        let empty = vectorTLV(0x5F2E, Self.faceRecord(Self.bytes(30)))
        let first = vectorTLV(0x5F2E, Self.faceRecord(Self.jpeg(300)))
        let second = vectorTLV(0x5F2E, Self.faceRecord(Self.jpeg(300, seed: 5)))
        #expect(try DataGroupParser.parseDG2(Self.dg2(first, second)) == Self.jpeg(300))
        #expect(try DataGroupParser.parseDG2(Self.dg2(empty, vectorTLV(0x5F2E, Data()), second)) == Self.jpeg(300, seed: 5))
    }

    @Test
    func `An image inside a constructed biometric data block ends where its object ends`() throws {
        let nested = vectorTLV(0x7F2E, vectorTLV(0x5F2E, Self.faceRecord(Self.jpeg(300))) + vectorHex("8101AA"))
        #expect(try DataGroupParser.parseDG2(Self.dg2(nested)) == Self.jpeg(300))

        // ISO/IEC 39794-5: block { [0] version, [1] { representation { [0] id, [1] { [0] base { [0] 2D
        // { [0] image, [1] information } } } } } }
        let twoDimensional = vectorTLV(0x80, Self.jpeg(300)) + vectorTLV(0xA1, vectorHex("A003800102"))
        let base = vectorTLV(0xA0, vectorTLV(0xA0, twoDimensional))
        let representation = vectorTLV(0x30, vectorHex("800101") + vectorTLV(0xA1, base))
        let block = vectorTLV(0x65, vectorTLV(0xA0, vectorHex("800103810207E3")) + vectorTLV(0xA1, representation))
        #expect(try DataGroupParser.parseDG2(Self.dg2(vectorTLV(0x7F2E, block))) == Self.jpeg(300))
        #expect(try DataGroupParser.parseDG2(Self.dg2(vectorTLV(0x7F2E, vectorTLV(0xA1, block)))) == Self.jpeg(300))
    }

    @Test
    func `An image is found although a TLV level around it does not parse`() throws {
        // The inner template claims more bytes than there are.
        let template = vectorHex("7F6082FFFF") + vectorTLV(0x5F2E, Self.faceRecord(Self.jpeg(300)))
        #expect(try DataGroupParser.parseDG2(vectorTLV(0x75, vectorTLV(0x7F61, template))) == Self.jpeg(300))
    }
}

/// Passes commands to a chip and breaks off some READ BINARY commands. The link then stays down
/// until ``reconnect()``.
final class BreakingTransport: ReconnectableTransport, @unchecked Sendable {
    enum Failure: Sendable, CaseIterable {
        /// CoreNFC 102 "Tag response error".
        case tagResponseError
        /// CoreNFC 100, 101 or 104.
        case connectionLost
        /// A plain 6988.
        case secureMessagingStatus
        case wrongMAC
        case cancellation
        case other(NFCError)

        static let allCases: [Failure] = [.tagResponseError, .connectionLost, .secureMessagingStatus, .wrongMAC]
    }

    struct Read {
        let file: Data
        /// Offset of a `B0`; `B1` hides it in its encrypted data field.
        let offset: Int
        let length: Int
        let isOdd: Bool
    }

    let identifier = Data([0x08, 0x01, 0x02, 0x03])
    var failure: (Read) -> Failure? = { _ in nil }
    /// The chip in the field after the given reconnection; the same one by default.
    var chipAfterReconnect: ((Int) -> SimulatedBACChip)?
    var reconnectError: NFCError?
    private(set) var reads: [Read] = []
    private(set) var reconnectCount = 0
    private(set) var commandCount = 0
    private var chip: SimulatedBACChip
    private var isLinkUp = true

    init(_ chip: SimulatedBACChip) {
        self.chip = chip
    }

    /// Start again with an undisturbed link.
    func reset() {
        reads = []
        reconnectCount = 0
        isLinkUp = true
        chip.reset()
    }

    func use(_ chip: SimulatedBACChip) {
        self.chip = chip
        chip.reset()
    }

    func reconnect() async throws {
        reconnectCount += 1
        if let reconnectError { throw reconnectError }
        if let chipAfterReconnect { chip = chipAfterReconnect(reconnectCount) }
        chip.reset()
        isLinkUp = true
    }

    func send(_: Data) async throws -> Data {
        throw NFCError.unsupportedOperation("Raw transport is not used")
    }

    func sendAPDU(_ apdu: CommandAPDU) async throws -> ResponseAPDU {
        commandCount += 1
        guard isLinkUp else { throw NFCError.tagConnectionLost }
        guard apdu.cla == 0x0C, apdu.ins & 0xFE == 0xB0, let file = chip.selectedFileIDs.last else {
            return try await chip.sendAPDU(apdu)
        }
        // P1-P2 and DO'97 are not encrypted (ICAO 9303-11 §9.8).
        let le = try ASN1Parser.parseTLV(apdu.data ?? Data()).first { $0.tag == 0x97 }?.value.first ?? 0
        let isOdd = apdu.ins == 0xB1
        let read = Read(file: file, offset: isOdd ? -1 : Int(apdu.p1) << 8 | Int(apdu.p2), length: Int(le), isOdd: isOdd)
        reads.append(read)
        switch failure(read) {
        case nil:
            return try await chip.sendAPDU(apdu)
        case .tagResponseError:
            isLinkUp = false
            throw NFCReaderErrorMapping.map(code: 102) ?? .tagNotSupported
        case .connectionLost:
            isLinkUp = false
            throw NFCReaderErrorMapping.map(code: 100) ?? .tagNotSupported
        case .secureMessagingStatus:
            chip.reset()
            return ResponseAPDU(data: Data(), sw1: 0x69, sw2: 0x88)
        case .wrongMAC:
            let answer = try await chip.sendAPDU(apdu)
            var data = answer.data
            data[data.endIndex - 1] ^= 0x01
            return ResponseAPDU(data: data, sw1: answer.sw1, sw2: answer.sw2)
        case .cancellation:
            throw CancellationError()
        case let .other(error):
            throw error
        }
    }
}

/// Loses the tag in the middle of the photo and cannot connect again.
private final class MockLosingTransport: NFCTagTransport, @unchecked Sendable {
    let identifier = Data([0x08, 0x01, 0x02, 0x03])
    private let inner: BreakingTransport

    init(_ chip: SimulatedBACChip, error: NFCError) {
        inner = BreakingTransport(chip)
        inner.failure = { $0.file == DataGroupId.dg2.fileID && $0.offset > 4000 ? .other(error) : nil }
    }

    func send(_ data: Data) async throws -> Data {
        try await inner.send(data)
    }

    func sendAPDU(_ apdu: CommandAPDU) async throws -> ResponseAPDU {
        try await inner.sendAPDU(apdu)
    }
}

private final class CollectingLogger: NFCLogger {
    private let storage = LockedValue<[String]>([])

    var lines: [String] {
        storage.withLock { $0 }
    }

    func log(_ level: LogLevel, _ message: String, source _: String) {
        // Debug lines are not kept in release builds.
        if level != .debug { storage.withLock { $0.append(message) } }
    }
}
