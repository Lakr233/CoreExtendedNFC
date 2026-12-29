import Foundation

// MARK: - Memory Dump

public extension CoreExtendedNFC {
    /// Dump a card's memory using an already-connected transport.
    static func dumpCard(
        info: CardInfo,
        transport: any NFCTagTransport
    ) async throws -> MemoryDump {
        try Task.checkCancellation()
        NFCLog.info("Dumping \(info.type.description)", source: "Core")
        switch info.type.family {
        case .mifareUltralight, .ntag:
            let commands = UltralightCommands(transport: transport)
            let map = try await UltralightMemoryMap.forTag(info, commands: commands)
            let dumper = UltralightDump(commands: commands)
            let dump = try await dumper.dumpAll(cardInfo: info, map: map)
            guard info.type == .mifareUltralight else { return dump }
            return try await extendGenericType2Dump(dump, mapPages: Int(map.totalPages), dumper: dumper)

        case .mifareDesfire:
            return try await dumpDESFire(info: info, transport: transport)

        case .type4:
            return try await dumpType4(info: info, transport: transport)

        case .felica:
            return try await dumpFeliCa(info: info, transport: transport)

        case .iso15693:
            return try await dumpISO15693(info: info, transport: transport)

        case .iso14443B where info.type == .myNumberCard:
            return try await dumpMyNumberCard(info: info, transport: transport)

        case .mifareClassic:
            throw NFCError.notOperableOnIOS(info.type)

        case .passport:
            throw NFCError.unsupportedOperation(
                "Use readPassport() for eMRTD chips; the generic dump flow does not run BAC, PACE or Secure Messaging."
            )

        default:
            // No dump flow exists for this card type.
            throw NFCError.tagNotSupported
        }
    }

    /// Continue the dump of a Type 2 tag that was not identified (NTAG203, NTAG I2C,
    /// Ultralight AES, ...) past the 16-page map it is given.
    ///
    /// Only the original Ultralight ends there: its READ 0Fh rolls over to pages 00h-02h
    /// (MF0ICU1 §7.6.5) and `dump` is returned unchanged. Any other tag is read on to the
    /// end of the data area its CC declares, or to the first page it refuses, and marked
    /// ``CardCapability/partiallyReadable``, as its real size stays unknown.
    static func extendGenericType2Dump(
        _ dump: MemoryDump,
        mapPages: Int,
        dumper: UltralightDump
    ) async throws -> MemoryDump {
        guard dump.capabilities == [.readable], dump.pages.count == mapPages else { return dump }
        let end = try await dumper.readPagesUntilRejected(from: mapPages - 1, to: mapPages + 3)
        guard end.dropFirst().map(\.data) != dump.pages.prefix(3).map(\.data) else { return dump }

        let declaredPages = NDEFTagMapping.type2DeclaredPageCount(from: dump.pages) ?? mapPages
        let pages = try await dump.pages + dumper.readPagesUntilRejected(from: mapPages, to: declaredPages)
        let ndefMessage = NDEFTagMapping.extractType2Message(from: pages)
        return MemoryDump(
            cardInfo: dump.cardInfo,
            pages: pages,
            ndefMessage: ndefMessage,
            facts: [
                .init(key: "Pages", value: "\(pages.count)"),
                .init(key: "Memory Size", value: "Unknown (the tag may have more pages)"),
                ndefMessage.map { .init(key: "NDEF Bytes", value: "\($0.count)") },
            ].compactMap(\.self),
            capabilities: [.partiallyReadable]
        )
    }

    /// Dump a DESFire card: list apps, list files, read all accessible data.
    ///
    /// NTAG 424 DNA shares DESFire's ATQA / SAK but answers GetApplicationIDs with
    /// `91 1C` (NT4H2421Gx Tables 22 and 23), and DESFire Light has no such command
    /// either. When that happens and GetVersion reports hardware type `04h` (NTAG,
    /// Table 54) or `08h` (DESFire Light), the tag is dumped as a Type 4 tag.
    static func dumpDESFire(
        info: CardInfo,
        transport: any NFCTagTransport
    ) async throws -> MemoryDump {
        let commands = DESFireCommands(transport: transport)
        do {
            return try await DESFireDump(commands: commands).dumpAll(cardInfo: info)
        } catch NFCError.desfireError(.illegalCommand) {
            let type4HardwareTypes = [DESFireVersionInfo.ntagHardwareType, DESFireVersionInfo.desfireLightHardwareType]
            guard try await type4HardwareTypes.contains(commands.getVersion().hardwareType) else {
                throw NFCError.desfireError(.illegalCommand)
            }
            return try await dumpType4(info: info, transport: transport)
        }
    }

    static func dumpType4(
        info: CardInfo,
        transport: any NFCTagTransport
    ) async throws -> MemoryDump {
        let reader = Type4Reader(transport: transport)
        let capabilityContainer = try await reader.readCapabilityContainer()
        let ndef = try await reader.readNDEF()

        let files: [MemoryDump.FileData] = [
            .init(
                identifier: Type4Constants.ccFileID,
                data: capabilityContainer.encoded,
                name: "Capability Container"
            ),
            .init(identifier: capabilityContainer.ndefFileID, data: capabilityContainer.encodeNDEFFile(ndef), name: "NDEF File"),
        ]

        return MemoryDump(
            cardInfo: info,
            files: files,
            ndefMessage: ndef,
            facts: [
                .init(key: "Mapping Version", value: String(format: "0x%02X", capabilityContainer.mappingVersion), monospaced: true),
                .init(key: "MLe", value: "\(capabilityContainer.mle) bytes"),
                .init(key: "MLc", value: "\(capabilityContainer.mlc) bytes"),
                .init(key: "NDEF File ID", value: capabilityContainer.ndefFileID.hexString, monospaced: true),
                .init(key: "NDEF Bytes", value: "\(ndef.count)"),
                .init(key: "Write Access", value: capabilityContainer.writeAccess == 0x00 ? "Writable" : "Read-only"),
            ],
            capabilities: capabilityContainer.writeAccess == 0x00 ? [.readable, .writable] : [.readable]
        )
    }

    static func dumpMyNumberCard(
        info: CardInfo,
        transport: any NFCTagTransport
    ) async throws -> MemoryDump {
        guard let iso7816Transport = transport as? any ISO7816TagTransporting else {
            throw NFCError.unsupportedOperation("My Number card reading requires an ISO 7816 transport")
        }

        let reader = MyNumberCardReader(transport: iso7816Transport)
        let tokenInfo = try await reader.readTokenInfo()
        let tokenData = Data(tokenInfo.utf8)

        return MemoryDump(
            cardInfo: info,
            files: [
                .init(
                    identifier: MyNumberCardConstants.jpkiTokenEFID,
                    data: tokenData,
                    name: "JPKI Token"
                ),
            ],
            facts: [
                .init(key: "JPKI Token", value: tokenInfo, monospaced: true),
                .init(key: "Protected Data", value: "Individual number requires the card-info-input-support PIN"),
            ],
            capabilities: [.readable, .authenticationRequired]
        )
    }

    static func dumpFeliCa(
        info: CardInfo,
        transport: any NFCTagTransport
    ) async throws -> MemoryDump {
        guard let felicaTransport = transport as? any FeliCaTagTransporting else {
            throw NFCError.unsupportedOperation("FeliCa dump requires a FeliCa transport")
        }
        let systemCode = info.systemCode ?? felicaTransport.systemCode
        if [.felicaLite, .felicaLiteS].contains(info.type) || systemCode == CardInfoRefiner.FeliCaLiteConstants.systemCode {
            return try await dumpFeliCaLite(info: info, transport: felicaTransport)
        }

        let reader = FeliCaType3Reader(transport: felicaTransport)
        let commands = FeliCaCommands(transport: felicaTransport)
        // Probing is best-effort, but a lost tag or ended session must fail the dump
        // instead of producing a smaller "successful" one.
        let serviceProbes: [FeliCaCommands.ServiceProbe]
        let hasNDEFService: Bool
        do {
            serviceProbes = try await commands.probeCommonServices()
            hasNDEFService = serviceProbes.contains { $0.serviceCode == FeliCaType3Reader.readServiceCode }
        } catch where !isSessionTerminating(error) || (isMissingTagResponse(error) && systemCode == FeliCaType3Reader.ndefSystemCode) {
            // Type 3 tags with the NDEF system code need not know Request Service, and a
            // FeliCa Lite stays silent on it. Their NDEF service is read without asking,
            // which fails if the tag is gone.
            serviceProbes = []
            hasNDEFService = systemCode == FeliCaType3Reader.ndefSystemCode
        }

        var blocks: [MemoryDump.Block] = []
        var facts: [MemoryDump.Fact] = [
            .init(key: "System Code", value: systemCode.hexString, monospaced: true),
            .init(key: "Common Services", value: "\(serviceProbes.count)"),
            serviceProbes.isEmpty ? nil : .init(key: "Detected Services", value: summarizeFeliCaServices(serviceProbes)),
        ].compactMap(\.self)
        var capabilities: Set<CardCapability> = []
        var ndefMessage: Data?
        var ndefAttributeInfo: FeliCaAttributeInfo?

        if hasNDEFService {
            do {
                let attributeBlocks = try await felicaTransport.readWithoutEncryption(
                    serviceCode: FeliCaType3Reader.readServiceCode,
                    blockList: [FeliCaFrame.blockListElement(blockNumber: 0)]
                )
                guard let attributeBlock = attributeBlocks.first else {
                    throw NFCError.invalidResponse(Data())
                }

                let attributeInfo = try FeliCaAttributeInfo(data: attributeBlock)
                let ndef = try await reader.readNDEF()
                let totalDataBlocks = (Int(attributeInfo.ndefLength) + FeliCaMemory.blockSize - 1) / FeliCaMemory.blockSize
                blocks.append(.init(number: 0, data: attributeBlock))

                for index in 0 ..< totalDataBlocks {
                    let start = index * FeliCaMemory.blockSize
                    let end = min(start + FeliCaMemory.blockSize, ndef.count)
                    let chunk = start < end ? Data(ndef[start ..< end]) : Data()
                    blocks.append(.init(number: index + 1, data: chunk))
                }

                ndefAttributeInfo = attributeInfo
                ndefMessage = ndef
            } catch where !isSessionTerminating(error) {
                // Malformed or unreadable Type 3 area: keep the rest of the dump.
            }
        }

        try Task.checkCancellation()

        let extraServiceSnapshots = try await commands.readPlainServices(
            serviceProbes,
            maxBlocksPerService: 4,
            excluding: Set([FeliCaType3Reader.readServiceCode, FeliCaType3Reader.writeServiceCode])
        )
        try Task.checkCancellation()
        let files = extraServiceSnapshots.map { snapshot in
            MemoryDump.FileData(
                identifier: snapshot.serviceCode,
                data: snapshot.payload,
                name: "\(snapshot.label) (\(snapshot.blocks.count) blocks)"
            )
        }

        if let attributeInfo = ndefAttributeInfo {
            facts.append(contentsOf: feliCaNDEFFacts(attributeInfo))
            capabilities.insert(.readable)
            if attributeInfo.rwFlag == 0x01 {
                capabilities.insert(.writable)
            }
        }

        if !extraServiceSnapshots.isEmpty {
            facts.append(.init(key: "Plain Service Snapshots", value: "\(extraServiceSnapshots.count)"))
            capabilities.insert(.readable)
        }

        return MemoryDump(
            cardInfo: info,
            blocks: blocks,
            files: files,
            ndefMessage: ndefMessage,
            facts: facts,
            capabilities: CardCapability.allCases.filter(capabilities.contains)
        )
    }

    /// Dump a FeliCa Lite or Lite-S block by block.
    ///
    /// These chips have no services to list and stay silent on Request Service (FeliCa
    /// Lite-S User's Manual 1.4, Table 2-3), so every block is read through the read-only
    /// service. A block that needs authentication (MC_SP_REG_R_RESTR) is refused with a
    /// status error; it is left out and the dump marked
    /// ``CardCapability/partiallyReadable``.
    static func dumpFeliCaLite(
        info: CardInfo,
        transport: any FeliCaTagTransporting
    ) async throws -> MemoryDump {
        let blockNumbers = CardInfoRefiner.FeliCaLiteConstants.dumpBlocks(for: info.type)
        var blocks: [MemoryDump.Block] = []
        for number in blockNumbers {
            try Task.checkCancellation()
            do {
                let data = try await transport.readWithoutEncryption(
                    serviceCode: CardInfoRefiner.FeliCaLiteConstants.readOnlyServiceCode,
                    blockList: [FeliCaFrame.blockListElement(blockNumber: number)]
                )
                blocks.append(contentsOf: data.map { .init(number: Int(number), data: $0) })
            } catch NFCError.felicaBlockReadFailed {}
        }

        var facts: [MemoryDump.Fact] = [
            .init(key: "System Code", value: (info.systemCode ?? transport.systemCode).hexString, monospaced: true),
        ]
        var capabilities: [CardCapability] = [.readable]
        if blocks.count < blockNumbers.count {
            facts.append(.init(
                key: "Blocks Read",
                value: "\(blocks.count) of \(blockNumbers.count) (the others need authentication)"
            ))
            capabilities = [.authenticationRequired, .partiallyReadable]
        }

        var ndefMessage: Data?
        if let block = blocks.first, block.number == 0, let attributeInfo = try? FeliCaAttributeInfo(data: block.data) {
            do {
                ndefMessage = try await FeliCaType3Reader(transport: transport).readNDEF()
                facts.append(contentsOf: feliCaNDEFFacts(attributeInfo))
                if attributeInfo.rwFlag == 0x01 {
                    capabilities.append(.writable)
                }
            } catch where !isSessionTerminating(error) {
                // No NDEF in block 0, or part of it needs authentication: keep the blocks.
            }
        }

        return MemoryDump(
            cardInfo: info,
            blocks: blocks,
            ndefMessage: ndefMessage,
            facts: facts,
            capabilities: CardCapability.allCases.filter(capabilities.contains)
        )
    }

    static func feliCaNDEFFacts(_ attributeInfo: FeliCaAttributeInfo) -> [MemoryDump.Fact] {
        [
            .init(key: "NDEF Bytes", value: "\(attributeInfo.ndefLength)"),
            .init(key: "Max Read Blocks", value: "\(attributeInfo.nbr)"),
            .init(key: "Max Write Blocks", value: "\(attributeInfo.nbw)"),
            .init(key: "Read / Write", value: attributeInfo.rwFlag == 0x01 ? "Read-write" : "Read-only"),
        ]
    }

    static func dumpISO15693(
        info: CardInfo,
        transport: any NFCTagTransport
    ) async throws -> MemoryDump {
        guard let iso15693Transport = transport as? any ISO15693TagTransporting else {
            throw NFCError.unsupportedOperation("ISO 15693 dump requires an ISO 15693 transport")
        }
        // Blocks above 255 are read with the extended commands; a tag that rejects them
        // is dumped up to block 255. Missing blocks are recorded as a fact.
        return try await ISO15693Reader(transport: iso15693Transport).readAllBlocks(info: info)
    }

    static func summarizeFeliCaServices(_ services: [FeliCaCommands.ServiceProbe]) -> String {
        let preview = services.prefix(4).map { "\($0.label) [\($0.serviceCode.hexString)]" }
        if services.count > 4 {
            return preview.joined(separator: ", ") + ", +\(services.count - 4) more"
        }
        return preview.joined(separator: ", ")
    }
}
