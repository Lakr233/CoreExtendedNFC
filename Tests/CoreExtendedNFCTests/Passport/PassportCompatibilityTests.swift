// Deviations from ICAO 9303 seen on issued documents, outside the EF.SOD.
//
// ## References
// - ICAO Doc 9303 Part 10, §3.6.1.1 (SELECT MF), §4.7.11 (EF.DG11) and §4.7.12 (EF.DG12)
// - ICAO Doc 9303 Part 11, §6.1 (Active Authentication)
// - ISO/IEC 15444-1, Annex I (JP2 boxes)
@testable import CoreExtendedNFC
import CryptoKit
import Foundation
import Testing

struct PassportCompatibilityTests {
    private static let mrzKey = "L898902C<369080619406236"

    // MARK: - SELECT MF

    @Test
    func `EF.CardAccess is read although the chip refuses SELECT MF`() async throws {
        let cardAccess = vectorHex("3114" + "3012" + "060A04007F00070202040202" + "020102" + "02010C")
        let transport = MockTransport()
        transport.apduResponses = [
            ResponseAPDU(data: Data(), sw1: 0x6A, sw2: 0x81), // SELECT MF, 3F00
            ResponseAPDU(data: Data(), sw1: 0x69, sw2: 0x85), // SELECT MF, no data
            ResponseAPDU(data: Data(), sw1: 0x90, sw2: 0x00), // SELECT EF.CardAccess
            ResponseAPDU(data: Data(cardAccess.prefix(4)), sw1: 0x90, sw2: 0x00),
            ResponseAPDU(data: cardAccess, sw1: 0x90, sw2: 0x00),
        ]

        #expect(try await PassportReader(transport: transport).readCardAccess(transport: transport) == cardAccess)
        #expect(transport.sentAPDUs.prefix(3).map(\.bytes) == [
            vectorHex("00A4000C023F00"), vectorHex("00A4000C"), vectorHex("00A4020C02011C"),
        ])
    }

    @Test
    func `SELECT MF is sent once when the chip accepts it`() async throws {
        let transport = MockTransport()
        transport.apduResponses = [
            ResponseAPDU(data: Data(), sw1: 0x90, sw2: 0x00), // SELECT MF, 3F00
            ResponseAPDU(data: Data(), sw1: 0x6A, sw2: 0x82), // SELECT EF.CardAccess
        ]

        await #expect(throws: NFCError.self) {
            _ = try await PassportReader(transport: transport).readCardAccess(transport: transport)
        }
        #expect(transport.sentAPDUs == [.selectMasterFile(), .selectEF(id: CardAccessParser.fileID)])
    }

    // MARK: - Active Authentication

    /// A chip that signs the challenge with `key` and answers with `status`.
    private static func makeSigningChip(
        key: P256.Signing.PrivateKey,
        status: UInt16 = 0x9000,
        signature: @escaping @Sendable (P256.Signing.ECDSASignature) -> Data = \.rawRepresentation
    ) -> SimulatedBACChip {
        // ActiveAuthenticationInfo { id-AA, version 1, ecdsa-plain-SHA256 }
        let algorithm = vectorTLV(
            0x30, vectorHex("0606678108010105" + "020101" + "060A04007F00070101040103")
        )
        let chip = SimulatedBACChip(files: [
            DataGroupId.com.fileID: vectorTLV(0x60, vectorTLV(0x5C, Data([0x61, 0x6E, 0x6F]))),
            DataGroupId.dg1.fileID: SODFixtures.dg1,
            DataGroupId.dg14.fileID: vectorTLV(0x6E, vectorTLV(0x31, algorithm)),
            DataGroupId.dg15.fileID: vectorTLV(0x6F, key.publicKey.derRepresentation),
        ])
        chip.internalAuthenticate = { try (signature(key.signature(for: $0)), status) }
        return chip
    }

    @Test
    func `DG14 is read for the algorithm of an ECDSA key`() async throws {
        let chip = Self.makeSigningChip(key: P256.Signing.PrivateKey())

        let model = try await PassportReader(transport: chip).readPassport(mrzKey: Self.mrzKey, dataGroups: [.com, .dg1])

        #expect(model.rawDataGroups[.dg14] != nil)
        #expect(model.activeAuthResult?.status == .verifiedUnauthenticatedKey)
    }

    @Test
    func `DG14 is not read when Active Authentication is not requested`() async throws {
        let chip = Self.makeSigningChip(key: P256.Signing.PrivateKey())

        _ = try await PassportReader(transport: chip).readPassport(
            mrzKey: Self.mrzKey, dataGroups: [.com, .dg1], performActiveAuth: false
        )

        #expect(!chip.selectedFileIDs.contains(DataGroupId.dg14.fileID))
    }

    @Test
    func `An Active Authentication signature returned with 6282 is verified`() async throws {
        let dataGroups: [DataGroupId] = [.com, .dg1, .dg14, .dg15]
        let chip = Self.makeSigningChip(key: P256.Signing.PrivateKey(), status: 0x6282)
        let model = try await PassportReader(transport: chip).readPassport(mrzKey: Self.mrzKey, dataGroups: dataGroups)
        #expect(model.activeAuthResult?.status == .verifiedUnauthenticatedKey)

        // Same status word, altered signature.
        let clone = Self.makeSigningChip(key: P256.Signing.PrivateKey(), status: 0x6282) { signature in
            var raw = signature.rawRepresentation
            raw[raw.startIndex + 40] ^= 0x01
            return raw
        }
        let cloned = try await PassportReader(transport: clone).readPassport(mrzKey: Self.mrzKey, dataGroups: dataGroups)
        #expect(cloned.activeAuthResult?.status == .failed)

        // No signature at all.
        let empty = Self.makeSigningChip(key: P256.Signing.PrivateKey(), status: 0x6282) { _ in Data() }
        let refused = try await PassportReader(transport: empty).readPassport(mrzKey: Self.mrzKey, dataGroups: dataGroups)
        #expect(refused.activeAuthResult?.status == .commandFailed)
    }

    @Test
    func `A DER-encoded ECDSA Active Authentication signature is verified`() throws {
        let key = P256.Signing.PrivateKey()
        let challenge = vectorHex("0123456789ABCDEF")
        let signature = try key.signature(for: challenge).derRepresentation

        func status(_ signature: Data, challenge: Data = challenge, key: P256.Signing.PrivateKey = key) -> ActiveAuthenticationStatus {
            ActiveAuthenticationVerifier.verify(
                challenge: challenge,
                signature: signature,
                publicKey: .ecdsa(curveOID: "1.2.840.10045.3.1.7", publicPoint: key.publicKey.x963Representation),
                securityInfos: SecurityInfos(
                    paceInfos: [],
                    chipAuthInfos: [],
                    chipAuthPublicKeyInfos: [],
                    activeAuthInfos: [ActiveAuthenticationInfo(
                        protocolOID: SecurityProtocol.aaRSA.rawValue,
                        securityProtocol: .aaRSA,
                        version: 1,
                        signatureAlgorithmOID: "0.4.0.127.0.7.1.1.4.1.3"
                    )]
                )
            ).status
        }

        #expect(status(signature) == .verified)
        #expect(status(signature, challenge: vectorHex("0123456789ABCDEE")) == .failed)
        #expect(status(signature, key: P256.Signing.PrivateKey()) == .failed)
        #expect(status(signature + Data([0x00])) == .failed, "trailing bytes")
        for offset in signature.indices {
            var changed = signature
            changed[offset] ^= 0x01
            #expect(status(changed) == .failed, "offset \(offset)")
        }
    }

    // MARK: - Document number

    @Test(arguments: ["AB-12345", "AB 12345", "ab.123/45", "AB12345\n", "AB\u{2013}12345", "AB12345<<"])
    func `Characters that cannot be in the MRZ are left out of the document number`(_ typed: String) {
        let key = MRZKeyGenerator.computeMRZKey(documentNumber: typed, dateOfBirth: "690806", dateOfExpiry: "940623")
        #expect(key == MRZKeyGenerator.computeMRZKey(documentNumber: "AB12345", dateOfBirth: "690806", dateOfExpiry: "940623"))
    }

    // MARK: - DG11 / DG12

    @Test
    func `DG11 other names are read inside A0 and directly`() throws {
        // Two names in A0 (ICAO 9303-10 Table 71).
        let nested = try DataGroupParser.parseDG11(vectorHex(
            "6B245C025F0FA01E0201025F0F0B534D4954483C3C4A4F484E5F0F0A4A4F484E3C534D495448"
        ))
        #expect(nested["otherNames"] == "SMITH<<JOHN\nJOHN<SMITH")

        // China: 5F0F next to 5F0E.
        let direct = try DataGroupParser.parseDG11(vectorHex("6B1B5C045F0E5F0F5F0E06E8B5B5E5BDAC5F0F095A48414F3C3C42494E"))
        #expect(direct["fullName"] == "赵彬")
        #expect(direct["otherNames"] == "ZHAO<<BIN")
    }

    @Test
    func `DG11 and DG12 dates are read as text and as BCD`() throws {
        func birth(_ value: Data) throws -> String? {
            try DataGroupParser.parseDG11(vectorTLV(0x6B, vectorTLV(0x5F2B, value)))["dateOfBirth"]
        }
        #expect(try birth(vectorHex("19690806")) == "19690806")
        #expect(try birth(Data("19690806".utf8)) == "19690806")
        // Not decimal digits: kept as text, as before.
        #expect(try birth(vectorHex("4A4B4C4D")) == "JKLM")

        let document = try DataGroupParser.parseDG12(vectorTLV(
            0x6C, vectorTLV(0x5F26, vectorHex("20200415")) + vectorTLV(0x5F55, vectorHex("20200415093015"))
        ))
        #expect(document["dateOfIssue"] == "20200415")
        #expect(document["dateOfPersonalization"] == "20200415093015")
    }

    // MARK: - DG2

    /// 8 × 8 JP2 file made with OpenJPEG.
    private static let jp2 = Data(base64Encoded: """
    AAAADGpQICANCocKAAAAFGZ0eXBqcDIgAAAAAGpwMiAAAAAtanAyaAAAABZpaGRyAAAACAAAAAgAAwcHAAAAAAAPY29scgEAAAAAABAAAADJanAyY/9P/1EALwAAAAAACAAA
    AAgAAAAAAAAAAAAAAAgAAAAIAAAAAAAAAAAAAwcBAQcBAQcBAf9SAAwAAAABAAMEBAAB/1wADUBASEhQSEhQSEhQ/2QAJQABQ3JlYXRlZCBieSBPcGVuSlBFRyB2ZXJzaW9u
    IDIuNS4w/5AACgAAAAAASAAB/5PH1AQJj8fUBAmPwfIBB8/ACAR/p+AEBH+Ax9oIAA0C/3+j7QMACz4BgMHzhAAiGIB3oPnCAAN+aSeA/9k=
    """, options: .ignoreUnknownCharacters)!

    @Test
    func `Padding after a JPEG 2000 image is cut off`() {
        let header = Data("FAC\0".utf8) + Data(repeating: 0x11, count: 42)
        #expect(DG2Parser.extractImage(from: header + Self.jp2) == Self.jp2)
        #expect(DG2Parser.extractImage(from: header + Self.jp2 + Data(repeating: 0x00, count: 500)) == Self.jp2)
        #expect(DG2Parser.extractImage(from: header + Self.jp2 + Data(repeating: 0xFF, count: 3)) == Self.jp2)
    }

    @Test
    func `A JPEG 2000 image whose boxes do not add up is kept whole`() throws {
        // The codestream box runs to the end of the data (length 0), or past it.
        let codestreamBox = try #require(Self.jp2.range(of: Data("jp2c".utf8))).lowerBound - 4
        for length in [Data([0x00, 0x00, 0x00, 0x00]), Data([0x00, 0x00, 0x10, 0x00])] {
            var image = Self.jp2
            image.replaceSubrange(codestreamBox ..< codestreamBox + 4, with: length)
            image += Data(repeating: 0x00, count: 20)
            #expect(DG2Parser.extractImage(from: image) == image)
        }
        // No codestream box yet.
        let truncated = Data(Self.jp2.prefix(codestreamBox + 6))
        #expect(DG2Parser.extractImage(from: truncated) == truncated)
    }
}
