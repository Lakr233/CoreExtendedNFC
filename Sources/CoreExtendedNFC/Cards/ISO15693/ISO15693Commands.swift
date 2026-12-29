import Foundation

/// ISO 15693 system information parsed from GET_SYSTEM_INFO response.
public struct ISO15693SystemInfo: Sendable {
    /// Tag UID (8 bytes).
    public let uid: Data
    /// Data Storage Format ID, or `nil` when the tag did not report it
    /// (ISO/IEC 15693-3 Get System Information, Info flags b1).
    public let dsfid: UInt8?
    /// Application Family ID, or `nil` when the tag did not report it (Info flags b2).
    public let afi: UInt8?
    /// Bytes per block.
    public let blockSize: Int
    /// Total number of blocks.
    public let blockCount: Int
    /// IC reference code, or `nil` when the tag did not report it (Info flags b4).
    public let icReference: UInt8?

    public init(
        uid: Data,
        dsfid: UInt8?,
        afi: UInt8?,
        blockSize: Int,
        blockCount: Int,
        icReference: UInt8?
    ) {
        self.uid = uid
        self.dsfid = dsfid
        self.afi = afi
        self.blockSize = blockSize
        self.blockCount = blockCount
        self.icReference = icReference
    }
}

/// ISO 15693 tag reader operations.
///
/// Subclasses must preserve thread safety: any added mutable state must be
/// lock-protected or immutable.
open class ISO15693Reader: @unchecked Sendable {
    public let transport: any ISO15693TagTransporting

    public init(transport: any ISO15693TagTransporting) {
        self.transport = transport
    }

    /// Read every block of the tag through ``transport``.
    ///
    /// Blocks 0-255 use READ SINGLE BLOCK; blocks from 256 on use EXTENDED READ
    /// SINGLE BLOCK (ISO/IEC 15693-3 command 30h, 2-byte block number). When the
    /// tag or transport rejects the extended command at block 256, the dump stops there.
    /// A block the tag refuses, such as a read-protected one (error 15h on ST25TV and
    /// ST25DV), is left out. In both cases the dump is marked
    /// ``CardCapability/partiallyReadable`` and a "Blocks Read" fact records how many
    /// blocks were read.
    ///
    /// Lock flags come from Get Multiple Block Security Status for blocks 0-255;
    /// blocks above 255 are reported unlocked.
    ///
    /// - Parameter info: The scanned card, stored in the dump. When `nil`, a
    ///   generic ISO 15693 ``CardInfo`` is built from the transport's UID and IC
    ///   manufacturer code.
    /// - Throws: ``NFCError/unsupportedOperation(_:)`` when the tag does not
    ///   report its memory size, session loss, and the tag's error when it refuses
    ///   every block.
    open func readAllBlocks(info: CardInfo? = nil) async throws -> MemoryDump {
        let systemInfo = try await getSystemInfo()
        guard systemInfo.blockCount > 0, systemInfo.blockSize > 0 else {
            throw NFCError.unsupportedOperation("The ISO 15693 tag did not report its memory size")
        }
        let singleByteBlocks = min(systemInfo.blockCount, Self.singleByteAddressableBlocks)

        // Get Multiple Block Security Status is optional (ISO/IEC 15693-3 §10.4.13), and
        // a tag may stay silent instead of answering with an error. CoreNFC reports that
        // silence with the same transceive codes (100/101) as a removed tag, so it is not
        // taken as final here: the mandatory block reads below fail on block 0 if the
        // tag is really gone.
        let lockStatuses: [Bool]
        do {
            lockStatuses = try await transport.getBlockSecurityStatus(
                range: NSRange(location: 0, length: singleByteBlocks)
            )
        } catch where !isSessionTerminating(error) || isMissingTagResponse(error) {
            lockStatuses = Array(repeating: false, count: singleByteBlocks)
        }

        var blocks: [MemoryDump.Block] = []
        var readError: (any Error)?
        var missingBlocksReason = "the tag refused the others"
        for blockNumber in 0 ..< systemInfo.blockCount {
            try Task.checkCancellation()
            let isFirstExtendedRead = blockNumber == Self.singleByteAddressableBlocks
            do {
                let data = try await readBlock(at: blockNumber)
                blocks.append(.init(
                    number: blockNumber,
                    data: Data(data.prefix(systemInfo.blockSize)),
                    locked: lockStatuses.indices.contains(blockNumber) ? lockStatuses[blockNumber] : false
                ))
            } catch where !isSessionTerminating(error) || (isFirstExtendedRead && isMissingTagResponse(error)) {
                // The extended commands are optional, and a tag without them may stay
                // silent. A read-protected block shows that the tag knows them.
                if isFirstExtendedRead, (error as? NFCError) != Self.readProtectedError {
                    missingBlocksReason = "the tag rejected extended addressing at block \(blockNumber)"
                    break
                }
                readError = readError ?? error
            }
        }
        if blocks.isEmpty, let readError { throw readError }

        // An NDEF message cannot be put together across a missing block.
        let leadingBlocks = blocks.enumerated().prefix { $0.offset == $0.element.number }.map(\.element)
        let ndefMessage = NDEFTagMapping.extractType5Message(from: leadingBlocks)
        let cardInfo = info ?? CardInfo(
            type: .iso15693_generic,
            uid: transport.identifier,
            icManufacturer: transport.icManufacturerCode
        )
        let isComplete = blocks.count == systemInfo.blockCount

        return MemoryDump(
            cardInfo: cardInfo,
            blocks: blocks,
            ndefMessage: ndefMessage,
            facts: [
                .init(key: "Block Size", value: "\(systemInfo.blockSize) bytes"),
                .init(key: "Blocks", value: "\(systemInfo.blockCount)"),
                isComplete ? nil : .init(
                    key: "Blocks Read",
                    value: "\(blocks.count) of \(systemInfo.blockCount) (\(missingBlocksReason))"
                ),
                systemInfo.dsfid.map { .init(key: "DSFID", value: String(format: "0x%02X", $0), monospaced: true) },
                systemInfo.afi.map { .init(key: "AFI", value: String(format: "0x%02X", $0), monospaced: true) },
                systemInfo.icReference.map { .init(key: "IC Reference", value: String(format: "0x%02X", $0), monospaced: true) },
                ndefMessage.map { .init(key: "NDEF Bytes", value: "\($0.count)") },
            ].compactMap(\.self),
            capabilities: isComplete ? [.readable] : [.partiallyReadable]
        )
    }

    /// System information with the full memory size.
    ///
    /// GET SYSTEM INFORMATION (2Bh) reports the block count in one byte, so it cannot
    /// describe more than 256 blocks. When it reports 256 blocks or no memory size,
    /// EXTENDED GET SYSTEM INFORMATION (ISO/IEC 15693-3:2019, 3Bh) is asked for the
    /// memory size and its 2-byte block count is used when it is consistent (see
    /// ``ISO15693ExtendedSystemInfo/merge(standard:extended:)``). It is asked with the MOI
    /// bit set, as ST requires, and once more without it when the tag refuses. A tag that
    /// rejects 3Bh, stays silent or answers with a malformed response keeps the 2Bh result.
    ///
    /// - Throws: Errors from GET SYSTEM INFORMATION, and session loss or
    ///   cancellation during the extended query.
    open func getSystemInfo() async throws -> ISO15693SystemInfo {
        let standard = try await transport.getSystemInfo()
        guard ISO15693ExtendedSystemInfo.needsExtendedQuery(standard) else { return standard }
        for infoFlags in [
            ISO15693ExtendedSystemInfo.memorySizeRequest,
            ISO15693ExtendedSystemInfo.memorySizeRequestWithoutMOI,
        ] {
            let payload: Data
            do {
                payload = try await transport.extendedGetSystemInfo(infoFlags: infoFlags)
            } catch where !isSessionTerminating(error) || isMissingTagResponse(error) {
                continue
            }
            guard let extended = try? ISO15693ExtendedSystemInfo.parse(payload) else { return standard }
            return ISO15693ExtendedSystemInfo.merge(standard: standard, extended: extended)
        }
        return standard
    }

    /// Read one block, using EXTENDED READ SINGLE BLOCK for blocks from 256 on.
    ///
    /// - Throws: ``NFCError/invalidParameter(_:)`` when `number` is outside
    ///   0...65535; transport errors, including the tag rejecting the extended command.
    open func readBlock(at number: Int) async throws -> Data {
        if let single = UInt8(exactly: number) {
            return try await transport.readBlock(single)
        }
        guard let extended = UInt16(exactly: number) else {
            throw NFCError.invalidParameter("ISO 15693 block number \(number) is out of range")
        }
        return try await transport.extendedReadBlock(extended)
    }

    /// Write one block, using EXTENDED WRITE SINGLE BLOCK for blocks from 256 on.
    ///
    /// - Throws: ``NFCError/invalidParameter(_:)`` when `number` is outside
    ///   0...65535; transport errors, including the tag rejecting the extended command.
    open func writeBlock(at number: Int, data: Data) async throws {
        if let single = UInt8(exactly: number) {
            return try await transport.writeBlock(single, data: data)
        }
        guard let extended = UInt16(exactly: number) else {
            throw NFCError.invalidParameter("ISO 15693 block number \(number) is out of range")
        }
        try await transport.extendedWriteBlock(extended, data: data)
    }

    /// EXTENDED READ SINGLE BLOCK, or `nil` when the tag or transport rejects it.
    ///
    /// The extended commands are optional, and a tag that does not implement them
    /// may stay silent; CoreNFC reports that like a lost tag, so a missing answer
    /// also counts as "not supported". Session loss and cancellation are rethrown.
    open func extendedReadIfSupported(_ number: Int) async throws -> Data? {
        guard let address = UInt16(exactly: number) else { return nil }
        do {
            return try await transport.extendedReadBlock(address)
        } catch where !isSessionTerminating(error) || isMissingTagResponse(error) {
            return nil
        }
    }
}
