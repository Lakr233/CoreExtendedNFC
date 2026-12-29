// FeliCa Lite / Lite-S dump tests.
//
// FeliCa Lite-S User's Manual 1.4 (https://www.sony.net/Products/felica/business/tech-support/data/fls_usmnl_1.4e.pdf):
// Table 2-3 lists the commands the chip answers (Polling, Read and Write Without
// Encryption, Authentication1); it stays silent on any other, so on Request Service.
// Table 3-1 lists the blocks, §4.4.3 the limits of Read Without Encryption.
@testable import CoreExtendedNFC
import Foundation
import Testing

struct FeliCaLiteTests {
    private static let ndef = NDEFMessage.uri("https://example.com/lite").data

    /// S_PAD0-13, REG and the system blocks both products have.
    private static func liteMemory(ndef: Data? = nil) -> [Int: Data] {
        var memory: [Int: Data] = [:]
        for number in Array(0x00 ... 0x0E) + Array(0x82 ... 0x88) {
            memory[number] = Data(repeating: UInt8(number), count: 16)
        }
        memory[0x00] = Data(count: 16)
        if let ndef {
            memory[0x00] = attributeBlock(ndefLength: ndef.count)
            for index in 0 ..< (ndef.count + 15) / 16 {
                let chunk = Data(ndef.dropFirst(index * 16).prefix(16))
                memory[index + 1] = chunk + Data(count: 16 - chunk.count)
            }
        }
        return memory
    }

    private static func liteSMemory(ndef: Data? = nil) -> [Int: Data] {
        liteMemory(ndef: ndef).merging([0x90, 0x92, 0xA0].map { ($0, Data(repeating: UInt8($0), count: 16)) }) { $1 }
    }

    /// Type 3 attribute block: version 1.0, Nbr 4, Nbw 1, Nmaxb 13, read-write.
    private static func attributeBlock(ndefLength: Int) -> Data {
        var block = Data([0x10, 4, 1, 0, 13, 0, 0, 0, 0, 0, 1, 0, 0, UInt8(ndefLength)])
        let sum = block.reduce(0) { $0 + Int($1) }
        block.append(contentsOf: [UInt8(sum >> 8), UInt8(sum & 0xFF)])
        return block
    }

    private static func dump(_ tag: FeliCaLiteTagModel, as type: CardType) async throws -> MemoryDump {
        try await CoreExtendedNFC.dumpCard(
            info: CardInfo(type: type, uid: tag.identifier, systemCode: tag.systemCode, idm: tag.identifier),
            transport: tag
        )
    }

    @Test
    func `FeliCa Lite-S is dumped without Request Service`() async throws {
        let tag = FeliCaLiteTagModel(memory: Self.liteSMemory(ndef: Self.ndef))

        let dump = try await Self.dump(tag, as: .felicaLiteS)

        #expect(dump.blocks.map(\.number) == Array(0x00 ... 0x0E) + [0x82, 0x83, 0x84, 0x85, 0x86, 0x88, 0x90, 0x92, 0xA0])
        #expect(dump.blocks.allSatisfy { $0.data == tag.memory[$0.number] })
        #expect(dump.ndefMessage == Self.ndef)
        #expect(dump.facts.contains(.init(key: "NDEF Bytes", value: "\(Self.ndef.count)")))
        #expect(dump.capabilities == [.readable, .writable])
    }

    @Test
    func `FeliCa Lite without NDEF is dumped up to the MC block`() async throws {
        let tag = FeliCaLiteTagModel(memory: Self.liteMemory())

        let dump = try await Self.dump(tag, as: .felicaLite)

        #expect(dump.blocks.map(\.number) == Array(0x00 ... 0x0E) + [0x82, 0x83, 0x84, 0x85, 0x86, 0x88])
        #expect(dump.ndefMessage == nil)
        #expect(dump.capabilities == [.readable])
    }

    // MC_SP_REG_R_RESTR: a block that needs authentication before a read is refused
    // with a status error, the others stay readable.
    @Test
    func `FeliCa Lite-S blocks that need authentication are left out`() async throws {
        let tag = FeliCaLiteTagModel(memory: Self.liteSMemory(ndef: Self.ndef), protectedBlocks: [5, 6])

        let dump = try await Self.dump(tag, as: .felicaLiteS)

        #expect(dump.blocks.count == 22)
        #expect(!dump.blocks.contains { [5, 6].contains($0.number) })
        #expect(dump.ndefMessage == Self.ndef)
        #expect(dump.facts.contains { $0.key == "Blocks Read" && $0.value.hasPrefix("22 of 24") })
        #expect(dump.capabilities.contains(.partiallyReadable))
        #expect(dump.capabilities.contains(.authenticationRequired))
        #expect(!dump.capabilities.contains(.readable))
    }

    @Test
    func `FeliCa Lite-S dump fails when the tag is lost between two blocks`() async {
        let tag = FeliCaLiteTagModel(memory: Self.liteSMemory(), readsUntilLost: 3)

        await #expect(throws: NFCError.tagConnectionLost) {
            _ = try await Self.dump(tag, as: .felicaLiteS)
        }
    }

    // A Lite-S with SYS_OP set is also found with the NDEF system code 12FC, and other
    // Type 3 tags need not implement Request Service either.
    @Test
    func `Type 3 tag silent on Request Service still yields its NDEF area`() async throws {
        let tag = FeliCaLiteTagModel(memory: Self.liteMemory(ndef: Self.ndef), systemCode: Data([0x12, 0xFC]))

        let dump = try await Self.dump(tag, as: .felicaStandard)

        #expect(dump.ndefMessage == Self.ndef)
        #expect(dump.blocks.map(\.number) == [0, 1, 2])
        #expect(dump.capabilities == [.readable, .writable])
    }
}

/// FeliCa Lite / Lite-S: at most 4 blocks of one service per read, a status error for
/// blocks that do not exist or need authentication, and silence on Request Service,
/// which CoreNFC reports like a tag that left the field.
private final class FeliCaLiteTagModel: FeliCaTagTransporting, @unchecked Sendable {
    let identifier = Data([0x01, 0x2E, 0x34, 0xE1, 0x12, 0x34, 0x56, 0x78])
    let systemCode: Data
    let memory: [Int: Data]
    let protectedBlocks: Set<Int>
    private var readsUntilLost: Int

    init(
        memory: [Int: Data],
        protectedBlocks: Set<Int> = [],
        systemCode: Data = Data([0x88, 0xB4]),
        readsUntilLost: Int = .max
    ) {
        self.memory = memory
        self.protectedBlocks = protectedBlocks
        self.systemCode = systemCode
        self.readsUntilLost = readsUntilLost
    }

    func send(_: Data) async throws -> Data {
        throw NFCError.tagConnectionLost
    }

    func sendAPDU(_: CommandAPDU) async throws -> ResponseAPDU {
        throw NFCError.unsupportedOperation("unused")
    }

    func requestService(nodeCodeList _: [Data]) async throws -> [Data] {
        throw NFCError.tagConnectionLost
    }

    func readWithoutEncryption(serviceCode: Data, blockList: [Data]) async throws -> [Data] {
        guard readsUntilLost > 0 else { throw NFCError.tagConnectionLost }
        readsUntilLost -= 1
        guard serviceCode == Data([0x0B, 0x00]), blockList.count <= 4 else {
            throw NFCError.felicaBlockReadFailed(statusFlag: 0xFF)
        }
        return try blockList.map { element in
            let number = Int(element[element.startIndex + 1])
            guard let block = memory[number], !protectedBlocks.contains(number) else {
                throw NFCError.felicaBlockReadFailed(statusFlag: 0x01)
            }
            return block
        }
    }

    func writeWithoutEncryption(serviceCode _: Data, blockList _: [Data], blockData _: [Data]) async throws {}
}
