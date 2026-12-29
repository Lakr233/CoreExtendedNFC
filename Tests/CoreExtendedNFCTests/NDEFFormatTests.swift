// NDEF formatting of tags whose first bytes can never be corrected, chips that share a
// card type, partial writes and READ roll-over, on Type 2 and Type 5 tag memory models.
//
// ## References
// - NXP MF0ICU1 / MF0ICU2 / NTAG213/215/216 datasheets: page 3 (OTP / CC) bits are OR-ed and
//   never cleared; READ rolls over to page 0 at the end of the accessible memory
// - NXP NT3H2111/2211 (NTAG I2C plus) §8.3.8: page 3 is delivered as 00 00 00 00
// - ST ST25TN512/01K: 64 blocks, no GET_VERSION, CC pre-programmed
// - NFC Forum Type 2 Tag 1.0 §2.3, §6.1; Type 5 Tag 1.0 §4.3.1, §4.4
@testable import CoreExtendedNFC
import Foundation
import Testing

/// Type 2 tag memory: READ rolls over at the end, page 3 is OTP, and refusals are a NAK or,
/// as Core NFC can report them, a missing answer.
private final class Type2TagModel: NFCTagTransport, @unchecked Sendable {
    let identifier: Data
    let version: Data?
    /// Pages a READ may start at; pages after them are refused and never rolled into.
    let readablePages: Int
    let refusalIsSilence: Bool
    var memory: [Data]
    var lockedPages: Set<Int> = []
    /// Answers returned instead of the memory for a READ of the page.
    var readOverrides: [Int: Result<Data, NFCError>] = [:]
    var writtenPages: [Int] = []
    var programsPage3 = true
    /// Page writes the tag still answers; afterwards every command fails as a lost tag.
    var writesUntilLost = Int.max
    /// Whether a refusal ends the connection, so that the tag never answers again.
    var refusalEndsConnection = false
    private var isLost = false
    var onWrite: ((Int) -> Void)?

    init(
        uid: [UInt8] = [0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
        pageCount: Int,
        readablePages: Int? = nil,
        version: [UInt8]? = nil,
        cc: [UInt8] = [0x00, 0x00, 0x00, 0x00],
        refusalIsSilence: Bool = false
    ) {
        identifier = Data(uid)
        self.version = version.map { Data($0) }
        self.readablePages = readablePages ?? pageCount
        self.refusalIsSilence = refusalIsSilence
        // User pages hold data that must not be mistaken for an NDEF message or be lost.
        memory = Array(repeating: Data([0xAB, 0xCD, 0xEF, 0x01]), count: pageCount)
        memory[0] = Data(uid.prefix(3)) + Data([0x88 ^ uid[0] ^ uid[1] ^ uid[2]])
        memory[1] = Data(uid.dropFirst(3))
        memory[2] = Data([uid[3] ^ uid[4] ^ uid[5] ^ uid[6], 0x48, 0x00, 0x00])
        memory[3] = Data(cc)
    }

    var info: CardInfo {
        CardInfo(type: .mifareUltralight, uid: identifier)
    }

    func store(_ bytes: Data, fromPage page: Int) {
        for (index, offset) in stride(from: 0, to: bytes.count, by: 4).enumerated() {
            let chunk = Data(bytes.dropFirst(offset).prefix(4))
            memory[page + index] = chunk + Data(count: 4 - chunk.count)
        }
    }

    func send(_ command: Data) async throws -> Data {
        let bytes = [UInt8](command)
        guard !isLost else { throw NFCError.tagConnectionLost }
        switch bytes.first {
        case 0x60:
            return try version ?? refuse()
        case 0x30:
            let page = Int(bytes[1])
            if let override = readOverrides[page] { return try override.get() }
            guard page < readablePages else { return try refuse() }
            return (0 ..< 4).reduce(into: Data()) { $0 += memory[(page + $1) % readablePages] }
        case 0xA2:
            let page = Int(bytes[1])
            guard writtenPages.count < writesUntilLost else {
                isLost = true
                throw NFCError.tagConnectionLost
            }
            guard page < memory.count, !lockedPages.contains(page) else { return try refuse() }
            writtenPages.append(page)
            onWrite?(page)
            let new = Data(bytes[2...])
            if page != 3 {
                memory[page] = new
            } else if programsPage3 {
                memory[page] = Data(zip(memory[page], new).map { $0 | $1 })
            }
            return Data([0x0A])
        default:
            return try refuse()
        }
    }

    private func refuse() throws -> Data {
        isLost = refusalEndsConnection
        guard !refusalIsSilence else { throw NFCError.tagConnectionLost }
        return Data([0x00])
    }

    func sendAPDU(_: CommandAPDU) async throws -> ResponseAPDU {
        throw NFCError.unsupportedOperation("Type 2 tag model")
    }
}

/// Type 5 tag memory with single-byte block addresses.
private final class Type5TagModel: ISO15693TagTransporting, @unchecked Sendable {
    let identifier = Data([0xE0, 0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
    let icManufacturerCode = 0x04
    let reportsMemorySize: Bool
    let failAfter: Int
    var blocks: [Data]
    var writtenBlocks: [Int] = []
    /// Blocks that refuse a write, with the error Core NFC reports.
    var refusedBlocks: [Int: NFCError] = [:]

    init(blocks: [Data], reportsMemorySize: Bool = true, failAfter: Int = .max) {
        self.blocks = blocks
        self.reportsMemorySize = reportsMemorySize
        self.failAfter = failAfter
    }

    func readBlock(_ number: UInt8) async throws -> Data {
        guard writtenBlocks.count < failAfter else { throw NFCError.tagConnectionLost }
        return blocks[Int(number)]
    }

    func writeBlock(_ number: UInt8, data: Data) async throws {
        guard writtenBlocks.count < failAfter else { throw NFCError.tagConnectionLost }
        if let refusal = refusedBlocks[Int(number)] { throw refusal }
        writtenBlocks.append(Int(number))
        blocks[Int(number)] = data
    }

    func getSystemInfo() async throws -> ISO15693SystemInfo {
        ISO15693SystemInfo(
            uid: identifier,
            dsfid: 0x00,
            afi: 0x00,
            blockSize: reportsMemorySize ? 4 : -1,
            blockCount: reportsMemorySize ? blocks.count : -1,
            icReference: 0x01
        )
    }

    func send(_: Data) async throws -> Data {
        throw NFCError.unsupportedOperation("unused")
    }

    func sendAPDU(_: CommandAPDU) async throws -> ResponseAPDU {
        throw NFCError.unsupportedOperation("unused")
    }

    func readBlocks(range _: NSRange) async throws -> [Data] {
        throw NFCError.unsupportedOperation("unused")
    }

    func getBlockSecurityStatus(range _: NSRange) async throws -> [Bool] {
        []
    }
}

struct NDEFFormatTests {
    private static let ntag213Version: [UInt8] = [0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x0F, 0x03]
    private static let ntag215Version: [UInt8] = [0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x11, 0x03]

    private static func format(_ tag: Type2TagModel) async throws {
        let info = try await CoreExtendedNFC.refineCardInfo(tag.info, transport: tag)
        try await CoreExtendedNFC.formatNDEF(info: info, transport: tag)
    }

    // MARK: - Page 3 is read before anything is written

    @Test
    func `Formatting a tag with a valid CC keeps it and clears the user memory`() async throws {
        // A CC the library would not write itself: mapping 1.1 and a smaller data area.
        let tag = Type2TagModel(pageCount: 135, version: Self.ntag215Version, cc: [0xE1, 0x11, 0x20, 0x00])
        tag.store(try NDEFTagMapping.encodeNDEFTLV(NDEFMessage.text("old message").data), fromPage: 4)
        let before = tag.memory

        try await Self.format(tag)

        // The chip is known, so pages past the declared area are cleared too, up to the
        // dynamic lock bytes in page 130. before: page 3 became E1 11 3E 00.
        #expect(tag.writtenPages == Array(4 ... 129))
        #expect(tag.memory[3] == Data([0xE1, 0x11, 0x20, 0x00]))
        #expect(tag.memory[4] == Data([0x03, 0x00, 0xFE, 0x00]))
        #expect(tag.memory[5 ... 129].allSatisfy { $0 == Data(count: 4) })
        #expect(tag.memory[130...] == before[130...])
        await #expect(throws: NFCError.ndefMessageNotFound) {
            _ = try await CoreExtendedNFC.readNDEF(info: tag.info, transport: tag)
        }
    }

    @Test
    func `Formatting keeps the factory Lock Control TLV`() async throws {
        // NTAG213 datasheet §8.5.6: pages 4-5 are delivered as 01 03 A0 0C 34 03 00 FE.
        let tag = Type2TagModel(pageCount: 45, version: Self.ntag213Version, cc: [0xE1, 0x10, 0x12, 0x00])
        tag.store(Data([0x01, 0x03, 0xA0, 0x0C, 0x34, 0x03, 0x00, 0xFE]), fromPage: 4)
        try await Self.format(tag)
        #expect(tag.memory[4] == Data([0x01, 0x03, 0xA0, 0x0C]))
        #expect(tag.memory[5] == Data([0x34, 0x03, 0x00, 0xFE]))
        #expect(tag.writtenPages == Array(5 ... 39))
    }

    @Test
    func `Formatting does not touch bytes that control TLVs reserve`() async throws {
        // Lock Control TLV: 2 bytes at 32 (page 8). Memory Control TLV: 6 bytes at 82 (pages 20-21).
        let tag = Type2TagModel(pageCount: 45, version: Self.ntag213Version, cc: [0xE1, 0x10, 0x12, 0x00])
        tag.store(Data([0x01, 0x03, 0x20, 0x10, 0x34, 0x02, 0x03, 0x52, 0x06, 0x04, 0x03, 0x00, 0xFE]), fromPage: 4)
        let before = tag.memory
        try await Self.format(tag)
        #expect(tag.writtenPages == [6, 7] + Array(9 ... 19) + Array(22 ... 39))
        for page in [4, 5, 8, 20, 21] {
            #expect(tag.memory[page] == before[page], "page \(page)")
        }
    }

    @Test
    func `Formatting a tag whose CC is read-only is refused as locked`() async {
        let tag = Type2TagModel(pageCount: 45, version: Self.ntag213Version, cc: [0xE1, 0x10, 0x12, 0x0F])
        // before: the user pages were cleared.
        await #expect(throws: NFCError.tagLocked) { try await Self.format(tag) }
        #expect(tag.writtenPages.isEmpty)
    }

    @Test
    func `Formatting a blank identified tag writes an empty message, the CC and then zeros`() async throws {
        let tag = Type2TagModel(pageCount: 45, version: Self.ntag213Version)
        let info = try await CoreExtendedNFC.refineCardInfo(tag.info, transport: tag)
        #expect(info.type == .ntag213)
        try await CoreExtendedNFC.formatNDEF(info: info, transport: tag)
        #expect(tag.writtenPages == [4, 3] + Array(5 ... 39))
        #expect(tag.memory[3] == Data([0xE1, 0x10, 0x12, 0x00]))
        #expect(tag.memory[5 ... 39].allSatisfy { $0 == Data(count: 4) })
        await #expect(throws: NFCError.ndefMessageNotFound) {
            _ = try await CoreExtendedNFC.readNDEF(info: info, transport: tag)
        }
        try await CoreExtendedNFC.writeNDEF(.text("new"), info: info, transport: tag)
        #expect(try await CoreExtendedNFC.readNDEF(info: info, transport: tag) == .text("new"))
    }

    @Test(arguments: [
        [0x00, 0x00, 0x00, 0x01], // OTP bits used by an application
        [0xE1, 0x10, 0x6D, 0x00], // valid CC, see below
        [0xE1, 0x20, 0x12, 0x00], // mapping version 2
        [0xFF, 0xFF, 0xFF, 0xFF],
    ] as [[UInt8]])
    func `Formatting never turns foreign page 3 bits into a wrong CC`(page3: [UInt8]) async throws {
        let tag = Type2TagModel(pageCount: 45, version: Self.ntag213Version, cc: page3)
        if page3 == [0xE1, 0x10, 0x6D, 0x00] {
            try await Self.format(tag)
            // The declared size is wrong, but the chip's is known.
            #expect(tag.writtenPages == Array(4 ... 39))
        } else {
            // before: the user pages were cleared and page 3 became the OR of both values.
            await #expect(throws: NFCError.irreversibleWriteRefused(page: 3)) { try await Self.format(tag) }
            #expect(tag.writtenPages.isEmpty)
        }
        #expect(tag.memory[3] == Data(page3))
    }

    @Test
    func `Formatting reports a CC the tag acknowledged but did not store`() async {
        let tag = Type2TagModel(pageCount: 45, version: Self.ntag213Version)
        tag.programsPage3 = false
        // before: reported as formatted.
        await #expect(throws: NFCError.writeFailed(page: 3)) { try await Self.format(tag) }
    }

    // MARK: - Chip or capacity not certain: nothing is written

    /// Blank chips the library cannot name; every one was formatted with a guessed size before.
    private static func uncertainTags(refusalIsSilence: Bool) -> [(name: String, tag: Type2TagModel)] {
        func tag(_ uid0: UInt8, _ pages: Int, readable: Int? = nil, version: [UInt8]? = nil) -> Type2TagModel {
            Type2TagModel(
                uid: [uid0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                pageCount: pages,
                readablePages: readable,
                version: version,
                refusalIsSilence: refusalIsSilence
            )
        }
        return [
            ("NTAG I2C plus 1k", tag(0x04, 234, version: [0x00, 0x04, 0x04, 0x05, 0x02, 0x02, 0x13, 0x03])),
            ("Ultralight AES", tag(0x04, 60, readable: 48, version: [0x00, 0x04, 0x03, 0x01, 0x04, 0x00, 0x0F, 0x03])),
            ("NTAG 223 DNA", tag(0x04, 61, version: [0x00, 0x04, 0x04, 0x02, 0x04, 0x00, 0x0F, 0x03])),
            ("Ultralight Nano", tag(0x04, 11, version: [0x00, 0x04, 0x03, 0x01, 0x02, 0x00, 0x0B, 0x03])),
            ("GET_VERSION of another maker", tag(0x53, 45, version: [0x00, 0x53, 0x04, 0x02, 0x01, 0x00, 0x0F, 0x03])),
            ("NTAG203", tag(0x04, 42)),
            ("ST25TN01K", tag(0x02, 64)),
            ("my-d move lean, 16 pages", tag(0x05, 16)),
            ("NTAG213 whose GET_VERSION got lost", tag(0x04, 45)),
        ]
    }

    @Test(arguments: [false, true])
    func `A blank tag whose chip or size is not certain is refused without a write`(refusalIsSilence: Bool) async {
        for (name, tag) in Self.uncertainTags(refusalIsSilence: refusalIsSilence) {
            let before = tag.memory
            await #expect(throws: NFCError.tagNotSupported, "\(name)") { try await Self.format(tag) }
            #expect(tag.writtenPages.isEmpty, "\(name)")
            #expect(tag.memory == before, "\(name)")
        }
    }

    @Test(arguments: [CardType.mifareUltralight, .mifareUltralightC])
    func `A type the caller did not refine is not trusted for the size`(type: CardType) async {
        for (name, tag) in Self.uncertainTags(refusalIsSilence: false) {
            let info = CardInfo(type: type, uid: tag.identifier)
            await #expect(throws: NFCError.tagNotSupported, "\(name)") {
                try await CoreExtendedNFC.formatNDEF(info: info, transport: tag)
            }
            #expect(tag.writtenPages.isEmpty, "\(name)")
        }
    }

    @Test(arguments: [false, true])
    func `Blank NXP Ultralight and Ultralight C are certain by their memory size`(refusalIsSilence: Bool) async throws {
        let ultralight = Type2TagModel(pageCount: 16, refusalIsSilence: refusalIsSilence)
        try await Self.format(ultralight)
        #expect(ultralight.memory[3] == Data([0xE1, 0x10, 0x06, 0x00]))
        #expect(ultralight.writtenPages == [4, 3] + Array(5 ... 15))

        // 48 pages, of which the key pages 2Ch-2Fh are never readable.
        let ultralightC = Type2TagModel(pageCount: 48, readablePages: 44, refusalIsSilence: refusalIsSilence)
        try await Self.format(ultralightC)
        #expect(ultralightC.memory[3] == Data([0xE1, 0x10, 0x12, 0x00]))
        #expect(ultralightC.writtenPages == [4, 3] + Array(5 ... 39))
    }

    @Test(arguments: [
        .success(Data([0x00])), // NAK
        .success(Data([0xE1, 0x10, 0x12])), // garbled
        .success(Data()),
        .failure(.tagConnectionLost), // a refusal as Core NFC can report it
        .failure(.invalidResponse(Data([0x01]))),
    ] as [Result<Data, NFCError>])
    func `A refused or garbled read of page 3 stops formatting before a write`(answer: Result<Data, NFCError>) async {
        for tag in [
            Type2TagModel(pageCount: 45, version: Self.ntag213Version),
            Type2TagModel(pageCount: 16),
        ] {
            tag.readOverrides[3] = answer
            await #expect(throws: NFCError.tagNotSupported) { try await Self.format(tag) }
            #expect(tag.writtenPages.isEmpty)
        }
    }

    @Test(arguments: [NFCError.tagConnectionLost, .userCanceled, .sessionTimeout])
    func `A tag that is gone before page 3 is read is not reported as unsupported`(loss: NFCError) async {
        let tag = Type2TagModel(pageCount: 45, version: Self.ntag213Version)
        let info = CardInfo(type: .ntag213, uid: tag.identifier)
        tag.readOverrides = [0: .failure(loss), 3: .failure(loss)]
        await #expect(throws: loss) { try await CoreExtendedNFC.formatNDEF(info: info, transport: tag) }
        #expect(tag.writtenPages.isEmpty)
    }

    @Test
    func `A Type 5 tag that does not report its memory size is refused without a write`() async {
        let tag = Type5TagModel(blocks: Array(repeating: Data(count: 4), count: 28), reportsMemorySize: false)
        let info = CardInfo(type: .iso15693_generic, uid: tag.identifier, icManufacturer: 0x04)
        await #expect(throws: NFCError.unsupportedOperation("The ISO 15693 tag did not report its memory size")) {
            try await CoreExtendedNFC.formatNDEF(info: info, transport: tag)
        }
        #expect(tag.writtenBlocks.isEmpty)
    }

    // MARK: - Clearing the rest of the memory

    /// Tags whose message is emptied by the first write, and the last page formatting clears.
    private static func tagsWithOldData(refusalIsSilence: Bool) throws -> [(tag: Type2TagModel, firstWrites: [Int], lastPage: Int)] {
        let cc: [UInt8] = [0xE1, 0x10, 0x12, 0x00]
        let tags = [
            // NTAG213 with and without a CC, and an NTAG203, whose CC tells its size.
            (tag: Type2TagModel(pageCount: 45, version: ntag213Version, cc: cc, refusalIsSilence: refusalIsSilence), firstWrites: [4], lastPage: 39),
            (tag: Type2TagModel(pageCount: 45, version: ntag213Version, refusalIsSilence: refusalIsSilence), firstWrites: [4, 3], lastPage: 39),
            (tag: Type2TagModel(pageCount: 42, cc: cc, refusalIsSilence: refusalIsSilence), firstWrites: [4], lastPage: 39),
        ]
        let old = try NDEFTagMapping.encodeNDEFTLV(NDEFMessage.text(String(repeating: "old ", count: 20)).data)
        for tag in tags { tag.tag.store(old, fromPage: 4) }
        return tags
    }

    @Test(arguments: [false, true])
    func `A locked page is skipped and the pages after it are cleared`(refusalIsSilence: Bool) async throws {
        for (tag, firstWrites, lastPage) in try Self.tagsWithOldData(refusalIsSilence: refusalIsSilence) {
            tag.lockedPages = [8, 9, 20, lastPage]
            let before = tag.memory
            try await Self.format(tag)
            #expect(tag.writtenPages == firstWrites + (5 ... lastPage).filter { !tag.lockedPages.contains($0) })
            for page in 5 ..< tag.memory.count {
                let isKept = page > lastPage || tag.lockedPages.contains(page)
                #expect(tag.memory[page] == (isKept ? before[page] : Data(count: 4)), "page \(page)")
            }
            #expect(tag.memory[4] == Data([0x03, 0x00, 0xFE, 0x00]))
        }
    }

    @Test(arguments: [2, 3, 20])
    func `Losing the tag while it is cleared throws and leaves a valid empty message`(writes: Int) async throws {
        for (tag, _, _) in try Self.tagsWithOldData(refusalIsSilence: false) {
            let info = try await CoreExtendedNFC.refineCardInfo(tag.info, transport: tag)
            tag.writesUntilLost = writes
            await #expect(throws: NFCError.tagConnectionLost) {
                try await CoreExtendedNFC.formatNDEF(info: info, transport: tag)
            }
            #expect(tag.writtenPages.count == writes)
            #expect(tag.memory[3] == Data([0xE1, 0x10, 0x12, 0x00]))
            #expect(tag.memory[4] == Data([0x03, 0x00, 0xFE, 0x00]))
        }
    }

    @Test(arguments: [false, true])
    func `A refusal that ends the connection is not reported as formatted`(refusalIsSilence: Bool) async throws {
        for (tag, firstWrites, _) in try Self.tagsWithOldData(refusalIsSilence: refusalIsSilence) {
            let info = try await CoreExtendedNFC.refineCardInfo(tag.info, transport: tag)
            tag.lockedPages = [8]
            tag.refusalEndsConnection = true
            await #expect(throws: NFCError.tagConnectionLost) {
                try await CoreExtendedNFC.formatNDEF(info: info, transport: tag)
            }
            #expect(tag.writtenPages == firstWrites + [5, 6, 7])
            #expect(tag.memory[4] == Data([0x03, 0x00, 0xFE, 0x00]))
        }
    }

    @Test
    func `Cancelling while the tag is cleared throws and leaves a valid empty message`() async throws {
        let tag = Type2TagModel(pageCount: 45, version: Self.ntag213Version, cc: [0xE1, 0x10, 0x12, 0x00])
        let info = CardInfo(type: .ntag213, uid: tag.identifier)
        let task = Task {
            tag.onWrite = { page in
                if page == 10 { withUnsafeCurrentTask { $0?.cancel() } }
            }
            try await CoreExtendedNFC.formatNDEF(info: info, transport: tag)
        }
        await #expect(throws: CancellationError.self) { try await task.value }
        #expect(tag.writtenPages == Array(4 ... 10))
        #expect(tag.memory[4] == Data([0x03, 0x00, 0xFE, 0x00]))
    }

    /// 16h is what formatting with an earlier release made of 12h.
    @Test(arguments: [0x13, 0x16, 0x1A, 0x6D, 0xEA] as [UInt8])
    func `An unidentified chip whose data area goes past page 27h is refused without a write`(units: UInt8) async {
        for (name, tag) in Self.uncertainTags(refusalIsSilence: false) {
            tag.memory[3] = Data([0xE1, 0x10, units, 0x00])
            await #expect(throws: NFCError.tagNotSupported, "\(name)") { try await Self.format(tag) }
            #expect(tag.writtenPages.isEmpty, "\(name)")
        }
    }

    @Test
    func `An unidentified chip is cleared up to the end of the data area its CC declares`() async throws {
        for units in [0x05, 0x06, 0x12] {
            for (name, tag) in Self.uncertainTags(refusalIsSilence: false) {
                tag.memory[3] = Data([0xE1, 0x10, UInt8(units), 0x00])
                let before = tag.memory
                try await Self.format(tag)
                // Taken for an Ultralight C, whose user memory ends at the same page 27h.
                let lastPage = min(name == "NTAG213 whose GET_VERSION got lost" ? 39 : 3 + units * 2, tag.memory.count - 1)
                #expect(tag.writtenPages == Array(4 ... lastPage), "\(name)")
                #expect(tag.memory[(lastPage + 1)...] == before[(lastPage + 1)...], "\(name)")
            }
        }
    }

    @Test
    func `A Type 5 block that refuses the write is skipped and the blocks after it are cleared`() async throws {
        let old = Data([0xAB, 0xCD, 0xEF, 0x01])
        for refusal in [NFCError.tagLocked, .iso15693Error(code: 0x15), .invalidResponse(Data()), .tagConnectionLost] {
            let tag = Type5TagModel(blocks: Array(repeating: old, count: 28))
            tag.refusedBlocks = [5: refusal, 27: refusal]
            let info = CardInfo(type: .iso15693_generic, uid: tag.identifier, icManufacturer: 0x04)
            try await CoreExtendedNFC.formatNDEF(info: info, transport: tag)
            #expect(tag.writtenBlocks == [1, 0] + (2 ... 27).filter { $0 != 5 && $0 != 27 })
            #expect(tag.blocks[5] == old)
        }
    }

    @Test
    func `Formatting leaves the counter block of an ICODE SLIX2 alone`() async throws {
        let counter = Data([0x2A, 0x00, 0x00, 0x01])
        for (manufacturer, isCleared) in [(0x04, false), (0x02, true)] {
            let tag = Type5TagModel(blocks: Array(repeating: Data(count: 4), count: 79) + [counter])
            let info = CardInfo(type: .iso15693_generic, uid: tag.identifier, icManufacturer: manufacturer)
            try await CoreExtendedNFC.formatNDEF(info: info, transport: tag)
            #expect(tag.blocks[79] == (isCleared ? Data(count: 4) : counter))
            #expect(tag.blocks[0] == Data([0xE1, 0x40, 0x27, 0x00])) // blocks 1-78
        }
    }

    // MARK: - Chips that were taken for an Ultralight C

    @Test
    func `Only NXP chips are identified as Ultralight C`() async throws {
        let st25tn = Type2TagModel(uid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66], pageCount: 64, cc: [0xE1, 0x10, 0x14, 0x00])
        let info = try await CoreExtendedNFC.refineCardInfo(st25tn.info, transport: st25tn)
        #expect(info.type == .mifareUltralight) // before: mifareUltralightC

        // Dump, read and write reach as far as they did under the wrong type.
        let dump = try await CoreExtendedNFC.dumpCard(info: info, transport: st25tn)
        #expect(dump.pages.count == 44)
        #expect(dump.pages.map(\.data) == Array(st25tn.memory.prefix(44)))
        #expect(!dump.facts.contains { $0.key == "Secret Key Pages" }) // it has none

        let message = NDEFMessage(records: [.mime(type: "a/b", data: Data(repeating: 0x5A, count: 120))])
        try await CoreExtendedNFC.writeNDEF(message, info: info, transport: st25tn)
        #expect(try await CoreExtendedNFC.readNDEF(info: info, transport: st25tn) == message)
        #expect(st25tn.writtenPages.allSatisfy { (4 ... 39).contains($0) })

        // Restoring its own dump puts every user page back.
        try await CoreExtendedNFC.restoreUltralight(dump: dump, info: info, transport: st25tn)
        #expect(Array(st25tn.memory[4 ... 39]) == dump.pages[4 ... 39].map(\.data))
    }

    // MARK: - Only the pages of the message are written

    @Test
    func `Type 2 write touches only the pages of the message`() async throws {
        let tag = Type2TagModel(pageCount: 45, version: Self.ntag213Version, cc: [0xE1, 0x10, 0x12, 0x00])
        tag.lockedPages = Set(16 ..< 45) // locked pages after the message
        let before = tag.memory
        let info = CardInfo(type: .ntag213, uid: tag.identifier)
        // before: writeFailed(page: 16), after the message was already on the tag.
        try await CoreExtendedNFC.writeNDEF(.text("Hi"), info: info, transport: tag)
        #expect(tag.writtenPages == [4, 5, 6, 4])
        #expect(tag.memory[7...] == before[7...])
        #expect(try await CoreExtendedNFC.readNDEF(info: info, transport: tag) == .text("Hi"))
    }

    @Test
    func `Type 5 format leaves an empty message in front of old data at every interruption`() async throws {
        let old = NDEFMessage.text("old message, longer than one block")
        let tlv = try NDEFTagMapping.encodeNDEFTLV(old.data) + Data(count: 3)
        let oldBlocks = stride(from: 0, to: tlv.count - 3, by: 4).map { Data(tlv[$0 ..< $0 + 4]) }
        // One tag still holds its CC, the other lost it.
        for cc in [Data([0xE1, 0x40, 0x0D, 0x00]), Data(count: 4)] {
            let blocks = [cc] + oldBlocks + Array(repeating: Data([0xAB, 0xCD, 0xEF, 0x01]), count: 27 - oldBlocks.count)
            for failAfter in [1, 2, 10, .max] {
                let tag = Type5TagModel(blocks: blocks, failAfter: failAfter)
                let info = CardInfo(type: .iso15693_ICODE_SLIX, uid: tag.identifier, icManufacturer: 0x04)
                if failAfter == .max {
                    try await CoreExtendedNFC.formatNDEF(info: info, transport: tag)
                    #expect(tag.writtenBlocks == [1, 0] + Array(2 ... 27))
                    #expect(tag.blocks[0] == Data([0xE1, 0x40, 0x0D, 0x00]))
                    #expect(tag.blocks[2...].allSatisfy { $0 == Data(count: 4) })
                } else {
                    await #expect(throws: NFCError.tagConnectionLost) {
                        try await CoreExtendedNFC.formatNDEF(info: info, transport: tag)
                    }
                }
                #expect(tag.blocks[1] == Data([0x03, 0x00, 0xFE, 0x00]))
                await #expect(throws: NFCError.self) {
                    _ = try await CoreExtendedNFC.readNDEF(info: info, transport: tag)
                }
            }
        }
    }

    // MARK: - READ roll-over to page 0

    @Test(arguments: [false, true])
    func `A dump does not show page 0 again after the last page`(refusalIsSilence: Bool) async throws {
        // Ultralight Nano: 11 pages under the generic 16-page map, READ 08h → 08h 09h 0Ah 00h.
        let nano = Type2TagModel(pageCount: 11, cc: [0xE1, 0x10, 0x05, 0x00], refusalIsSilence: refusalIsSilence)
        let dump = try await CoreExtendedNFC.dumpCard(info: nano.info, transport: nano)
        #expect(dump.pages.map(\.data) == nano.memory) // before: 12 pages, the last one the UID
        #expect(dump.facts.contains { $0.key == "Unauthenticated Boundary" && $0.value == "Page 11" })

        // Ultralight C protected from page 1Dh: READ 1Ch → 1Ch 00h 01h 02h.
        let protected = Type2TagModel(pageCount: 48, readablePages: 29, refusalIsSilence: refusalIsSilence)
        let partial = try await CoreExtendedNFC.dumpCard(
            info: CardInfo(type: .mifareUltralightC, uid: protected.identifier),
            transport: protected
        )
        #expect(partial.pages.map(\.data) == Array(protected.memory.prefix(29)))
    }

    @Test
    func `Pages that really repeat page 0 stay in the dump`() async throws {
        let tag = Type2TagModel(pageCount: 45, cc: [0xE1, 0x10, 0x12, 0x00])
        // Copies of pages 0-2 at the end of a READ group, and of page 0 alone further on.
        tag.memory[9] = tag.memory[0]
        tag.memory[10] = tag.memory[1]
        tag.memory[11] = tag.memory[2]
        tag.memory[20] = tag.memory[0]
        let dump = try await CoreExtendedNFC.dumpCard(info: CardInfo(type: .ntag213, uid: tag.identifier), transport: tag)
        #expect(dump.pages.map(\.data) == tag.memory)
        #expect(dump.pages.map(\.number) == Array(0 ..< 45))
    }

    @Test
    func `A message cut off at the end of the memory is not completed with page 0`() async throws {
        // NTAG203 size: 42 pages, READ 28h → 28h 29h 00h 01h. The CC claims more than there is,
        // and the TLV runs two bytes past the last page.
        let tag = Type2TagModel(pageCount: 42, cc: [0xE1, 0x10, 0x20, 0x00])
        let message = NDEFMessage(records: [.mime(type: "a/b", data: Data(repeating: 0x5A, count: 146))])
        #expect(message.data.count == 152)
        tag.store((Data([0x03, 152]) + message.data).prefix(38 * 4), fromPage: 4)
        // before: read as a message whose last bytes are the UID.
        await #expect(throws: NFCError.ndefMessageNotFound) {
            _ = try await CoreExtendedNFC.readNDEF(info: tag.info, transport: tag)
        }
    }
}
