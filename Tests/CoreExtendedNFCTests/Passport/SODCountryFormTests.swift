// EF.SOD encodings used by individual countries, and forgeries of each.
//
// ## References
// - ICAO Doc 9303 Part 10, §4.6.2 (EF.SOD) and Part 11, §5.1 (Passive Authentication)
// - RFC 5652 §5.3 (SignerIdentifier) and §11.1 (content-type attribute)
// - ITU-T X.690 §8.1.3.6 (indefinite length)
@testable import CoreExtendedNFC
import Foundation
import OpenSSL
import Security
import Testing

struct SODCountryFormTests {
    // MARK: - Public samples

    /// Result of the EF.SOD signature check before and after the encodings of China, New
    /// Zealand and Malaysia were accepted.
    struct CountryResult: Sendable, CustomTestStringConvertible {
        let country: String
        let before: PassiveAuthenticationStatus
        let after: PassiveAuthenticationStatus

        var testDescription: String {
            country
        }
    }

    static let countryResults = [
        CountryResult(country: "AT", before: .signatureVerified, after: .signatureVerified),
        CountryResult(country: "AU", before: .signatureVerified, after: .signatureVerified),
        CountryResult(country: "CN", before: .sodParseFailed, after: .signatureVerified),
        CountryResult(country: "DE", before: .signatureVerified, after: .signatureVerified),
        CountryResult(country: "FI", before: .signatureVerified, after: .signatureVerified),
        CountryResult(country: "FR", before: .signatureVerified, after: .signatureVerified),
        CountryResult(country: "GB", before: .signatureVerified, after: .signatureVerified),
        CountryResult(country: "MY", before: .signatureInvalid, after: .signatureVerified),
        CountryResult(country: "NZ", before: .sodParseFailed, after: .signatureVerified),
        CountryResult(country: "PH", before: .signatureVerified, after: .signatureVerified),
        CountryResult(country: "RU", before: .signatureVerified, after: .signatureVerified),
        CountryResult(country: "SG", before: .signatureVerified, after: .signatureVerified),
        CountryResult(country: "US", before: .signatureVerified, after: .signatureVerified),
    ]

    @Test(arguments: countryResults)
    func `Public EF.SOD samples verify`(_ expected: CountryResult) throws {
        let sod = try #require(PublicSODSamples.all[expected.country])

        #expect(Self.signatureStatus(of: sod) == expected.after)

        let content = try SODParser.parse(sod)
        #expect(content.dataGroupHashes[.dg1] != nil)
        #expect(content.dataGroupHashes[.dg2] != nil)
    }

    @Test
    func `Only China, Malaysia and New Zealand changed`() {
        #expect(Set(Self.countryResults.map(\.country)) == Set(PublicSODSamples.all.keys))
        #expect(Self.countryResults.filter { $0.before != $0.after }.map(\.country) == ["CN", "MY", "NZ"])
    }

    @Test(arguments: ["CN", "MY", "NZ"])
    func `Changing any byte of the hash list, signature or signer key of a sample fails`(_ country: String) throws {
        let sod = try #require(PublicSODSamples.all[country])
        let content = try SODParser.parse(sod)

        for part in try [
            #require(content.encapsulatedContent),
            #require(content.signature),
            Self.publicKey(of: #require(content.documentSignerCertificate)),
        ] {
            #expect(try Self.changesNotRejected(of: part, in: sod, status: Self.signatureStatus(of:)).isEmpty)
        }
    }

    @Test(arguments: ["CN", "MY", "NZ"])
    func `A sample with another hash list, or signed with another key, fails`(_ country: String) throws {
        let sod = try #require(PublicSODSamples.all[country])
        let content = try SODParser.parse(sod)

        // The hash of an altered DG1 in place of the original one.
        let alteredDG1 = Data("altered".utf8)
        let forged = try Self.replacing(#require(content.dataGroupHashes[.dg1]), with: HashUtils.sha256(alteredDG1), in: sod)
        #expect(Self.status(of: forged, dataGroups: [.dg1: alteredDG1]) == .signatureInvalid)
        #expect(Self.status(of: sod, dataGroups: [.dg1: alteredDG1]) == .hashMismatch)

        // The signed attributes signed with a key that is not the one in the certificate.
        let algorithm: SecKeyAlgorithm = country == "MY" ? .rsaSignatureMessagePSSSHA256 : .rsaSignatureMessagePKCS1v15SHA256
        let signedAttributes = try #require(content.signedAttributes)
        let rogueKey = try Self.makeRSAKey()
        let signature = try #require(SecKeyCreateSignature(rogueKey, algorithm, signedAttributes as CFData, nil) as Data?)
        let resigned = try Self.replacing(#require(content.signature), with: signature, in: sod)
        #expect(Self.signatureStatus(of: resigned) == .signatureInvalid)
    }

    // MARK: - Accepted encodings, against a test CSCA

    /// One SOD over ``SODFixtures/dg1`` per accepted encoding, and the CSCA of its signer.
    enum Encoding: CaseIterable {
        /// China: eContentType and signed contentType are id-data.
        case idData
        /// New Zealand: indefinite lengths from ContentInfo down to the content.
        case indefiniteLength
        /// Malaysia: the SignerInfo names the issuer with its attributes in another order.
        case reorderedIssuer

        var sod: Data {
            get throws {
                switch self {
                case .idData: SODCountryFormTests.idDataSOD
                case .indefiniteLength: try SODCountryFormTests.indefiniteLengthForm(of: SODFixtures.genuineSOD)
                case .reorderedIssuer: try SODCountryFormTests.reorderingSignerIssuer(in: SODFixtures.genuineSOD)
                }
            }
        }

        /// ``SODCountryFormTests/rogueSOD`` in this encoding.
        var rogueSOD: Data {
            get throws {
                switch self {
                case .idData: SODCountryFormTests.rogueSOD
                case .indefiniteLength: try SODCountryFormTests.indefiniteLengthForm(of: SODCountryFormTests.rogueSOD)
                case .reorderedIssuer: try SODCountryFormTests.reorderingSignerIssuer(in: SODCountryFormTests.rogueSOD)
                }
            }
        }

        var cscaDER: Data {
            self == .idData ? SODCountryFormTests.cscaDER : SODFixtures.cscaDER
        }
    }

    @Test(arguments: Encoding.allCases)
    func `Accepted encodings verify up to the CSCA`(_ encoding: Encoding) throws {
        #expect(try Self.status(of: encoding.sod, dataGroups: [.dg1: SODFixtures.dg1], anchors: [encoding.cscaDER]) == .fullyVerified)
    }

    @Test(arguments: Encoding.allCases)
    func `Changing any byte of a data group fails`(_ encoding: Encoding) throws {
        let sod = try encoding.sod
        for offset in SODFixtures.dg1.indices {
            var dg1 = SODFixtures.dg1
            dg1[offset] ^= 0x01
            #expect(Self.status(of: sod, dataGroups: [.dg1: dg1], anchors: [encoding.cscaDER]) == .hashMismatch)
        }
    }

    @Test(arguments: Encoding.allCases)
    func `Changing any byte of the hash list, signature or certificate fails`(_ encoding: Encoding) throws {
        let sod = try encoding.sod
        let content = try SODParser.parse(sod)
        let certificate = try #require(content.documentSignerCertificate)
        let headerLength = 4

        for part in try [
            #require(content.encapsulatedContent),
            #require(content.signature),
            Data(certificate.dropFirst(headerLength)),
        ] {
            let accepted = try Self.changesNotRejected(of: part, in: sod) {
                Self.status(of: $0, dataGroups: [.dg1: SODFixtures.dg1], anchors: [encoding.cscaDER])
            }
            #expect(accepted.isEmpty)
        }

        // Without its tag and length no certificate is found, which is not verified in any EF.SOD.
        let start = try #require(sod.range(of: certificate)).lowerBound
        for offset in start ..< start + headerLength {
            var changed = sod
            changed[offset] ^= 0x01
            let status = Self.status(of: changed, dataGroups: [.dg1: SODFixtures.dg1], anchors: [encoding.cscaDER])
            #expect(status == .signatureNotVerified)
        }
    }

    @Test(arguments: Encoding.allCases)
    func `A SOD signed with a key the CSCA did not certify fails`(_ encoding: Encoding) throws {
        let status = try Self.status(
            of: encoding.rogueSOD, dataGroups: [.dg1: SODFixtures.dg1], anchors: [Self.cscaDER, SODFixtures.cscaDER]
        )
        #expect(status == .trustChainInvalid)
    }

    // MARK: - Limits of each encoding

    @Test
    func `eContentType and signed contentType must be the same`() throws {
        let ldsOID = vectorTLV(0x06, ChipAuthenticationHandler.encodeOID(SODParser.ldsSecurityObjectOID))
        let idDataOID = vectorTLV(0x06, ChipAuthenticationHandler.encodeOID("1.2.840.113549.1.7.1"))

        // eContentType is not covered by the signature; the signed attribute is.
        let ldsOverIDData = try Self.replacing(Self.eContentTypePath, in: Self.idDataSOD, with: ldsOID)
        let idDataOverLDS = try Self.replacing(Self.eContentTypePath, in: SODFixtures.genuineSOD, with: idDataOID)
        for sod in [ldsOverIDData, idDataOverLDS] {
            #expect(Self.status(of: sod, dataGroups: [.dg1: SODFixtures.dg1]) == .signatureInvalid)
        }
    }

    @Test
    func `Signer certificate with another serial number or issuer is not used`() throws {
        let sod = try Self.reorderingSignerIssuer(in: SODFixtures.genuineSOD)
        let signerIdentifier = try Self.element(at: Self.signerIdentifierPath, in: sod)
        for offset in signerIdentifier.value.indices.dropFirst(2) {
            var changed = signerIdentifier.value
            changed[offset] ^= 0x01
            let forged = try Self.replacing(Self.signerIdentifierPath, in: sod, with: vectorTLV(0x30, changed))
            #expect(Self.rejected.contains(Self.status(of: forged, dataGroups: [.dg1: SODFixtures.dg1])), "offset \(offset)")
        }
    }

    @Test
    func `Issuer in another order is refused when several certificates are embedded`() throws {
        let sod = try Self.reorderingSignerIssuer(in: SODFixtures.forgedSOD)
        #expect(Self.status(of: sod, dataGroups: [.dg1: SODFixtures.dg1]) == .signatureInvalid)
    }

    @Test
    func `Malformed indefinite lengths are rejected`() throws {
        let contentInfo = try Self.element(at: [0], in: Self.indefiniteLengthForm(of: SODFixtures.genuineSOD)).value
        #expect(Self.signatureStatus(of: vectorTLV(0x77, contentInfo)) == .signatureVerified)
        for malformed in [
            Data(contentInfo.dropLast()), // end-of-contents octets missing
            Data(contentInfo.dropLast(2)),
            Data(contentInfo.dropLast(4)),
            contentInfo + vectorHex("0500"), // more data after them
            Data([0x04, 0x80, 0x00, 0x00]), // primitive tag
            Data((0 ..< 100_000).flatMap { _ in [0x30, 0x80] as [UInt8] }), // nested deeper than any SOD
        ] {
            #expect(Self.signatureStatus(of: vectorTLV(0x77, malformed)) == .sodParseFailed)
        }
    }

    // MARK: - Helpers

    /// Every status shown as a failed check.
    private static let rejected: Set<PassiveAuthenticationStatus> = [
        .sodParseFailed, .unsupportedHashAlgorithm, .hashMismatch, .signatureInvalid, .trustChainInvalid,
    ]

    /// Passive Authentication status, ``PassiveAuthenticationStatus/sodParseFailed`` when `sod` does not parse.
    private static func status(
        of sod: Data,
        dataGroups: [DataGroupId: Data],
        anchors: [Data] = []
    ) -> PassiveAuthenticationStatus {
        guard let content = try? SODParser.parse(sod) else { return .sodParseFailed }
        return SODParser.verifyPassiveAuthentication(
            sodContent: content, rawDataGroups: dataGroups, trustAnchorsDER: anchors
        ).status
    }

    /// Status of the signature check alone: the data groups of the public samples are not published.
    private static func signatureStatus(of sod: Data) -> PassiveAuthenticationStatus {
        guard let content = try? SODParser.parse(sod) else { return .sodParseFailed }
        return switch SODParser.verifyCMSSignature(sodContent: content) {
        case .verified: .signatureVerified
        case .invalid: .signatureInvalid
        case .unavailable: .signatureNotVerified
        }
    }

    /// Offsets in `part`, a byte string inside `sod`, where flipping a bit is not rejected.
    private static func changesNotRejected(
        of part: Data,
        in sod: Data,
        status: (Data) -> PassiveAuthenticationStatus
    ) throws -> [Int] {
        let range = try #require(sod.range(of: part))
        return range.filter { offset in
            var changed = sod
            changed[offset] ^= 0x01
            return !rejected.contains(status(changed))
        }.map { $0 - range.lowerBound }
    }

    private static func replacing(_ part: Data, with replacement: Data, in sod: Data) throws -> Data {
        #expect(part.count == replacement.count)
        var changed = sod
        try changed.replaceSubrange(#require(sod.range(of: part)), with: replacement)
        return changed
    }

    private static func publicKey(of certificateDER: Data) throws -> Data {
        let certificate = try #require(certificateDER.withUnsafeBytes { buffer in
            var cursor = buffer.bindMemory(to: UInt8.self).baseAddress
            return d2i_X509(nil, &cursor, buffer.count)
        })
        defer { X509_free(certificate) }
        let bits = try #require(X509_get0_pubkey_bitstr(certificate))
        return try Data(bytes: #require(ASN1_STRING_get0_data(bits)), count: ASN1_STRING_get_length(bits))
    }

    private static func makeRSAKey() throws -> SecKey {
        try #require(SecKeyCreateRandomKey(
            [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048] as CFDictionary, nil
        ))
    }

    // Child indexes from the ContentInfo of a SOD with certificates and without CRLs.
    private static let encapsulatedContentPath = [0, 1, 0, 2]
    private static let eContentTypePath = [0, 1, 0, 2, 0]
    private static let signerIdentifierPath = [0, 1, 0, 4, 0, 1]

    private static func element(at path: [Int], in data: Data) throws -> TLVNode {
        let node = try ASN1Parser.parseTLV(data)[path[0]]
        return path.count == 1 ? node : try element(at: Array(path.dropFirst()), in: node.value)
    }

    /// `data` with the element at `path` replaced and the lengths around it updated.
    private static func replacing(_ path: [Int], in data: Data, with replacement: Data) throws -> Data {
        var result = Data()
        for (index, node) in try ASN1Parser.parseTLV(data).enumerated() {
            if index != path[0] {
                result.append(vectorTLV(node.tag, node.value))
            } else if path.count == 1 {
                result.append(replacement)
            } else {
                try result.append(vectorTLV(node.tag, replacing(Array(path.dropFirst()), in: node.value, with: replacement)))
            }
        }
        return result
    }

    /// The SignerInfo's issuer with its attributes in reverse order. The SignerIdentifier is
    /// not covered by the signature.
    private static func reorderingSignerIssuer(in sod: Data) throws -> Data {
        let path = signerIdentifierPath + [0]
        let attributes = try element(at: path, in: sod).children().reversed()
        return try replacing(path, in: sod, with: vectorTLV(0x30, attributes.reduce(Data()) { $0 + vectorTLV($1.tag, $1.value) }))
    }

    /// EF.SOD with `sod` in indefinite lengths where New Zealand uses them: ContentInfo, its
    /// content, SignedData, EncapsulatedContentInfo and its content.
    private static func indefiniteLengthForm(of sod: Data) throws -> Data {
        func indefinite(_ data: Data, path: [Int]) throws -> Data {
            var result = Data()
            for (index, node) in try ASN1Parser.parseTLV(data).enumerated() {
                if index == path.first {
                    try result.append(Data([UInt8(node.tag), 0x80]) + indefinite(node.value, path: Array(path.dropFirst())) + Data([0x00, 0x00]))
                } else {
                    result.append(vectorTLV(node.tag, node.value))
                }
            }
            return result
        }
        return try vectorTLV(0x77, indefinite(sod, path: encapsulatedContentPath + [1]))
    }

    // MARK: - Fixtures

    // Generated once with the OpenSSL command line (P-256 keys, 100-year validity), like `SODFixtures`:
    // `openssl cms -sign -econtent_type 1.2.840.113549.1.7.1 -nodetach -nosmimecap -md sha256`.

    private static func decode(_ base64: String) -> Data {
        Data(base64Encoded: base64, options: .ignoreUnknownCharacters)!
    }

    /// Self-signed CA "C=UT, CN=Test CSCA".
    private static let cscaDER = decode("""
    MIIBiTCCAS6gAwIBAgIUY0FWAyE1n1X1NmacOuePgL6Niw4wCgYIKoZIzj0EAwIwITELMAkGA1UEBhMCVVQxEjAQBgNVBAMMCVRlc3QgQ1NDQTAgFw0yNjEy
    MjkwNTIxMzRaGA8yMTI2MTIwNTA1MjEzNFowITELMAkGA1UEBhMCVVQxEjAQBgNVBAMMCVRlc3QgQ1NDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDS/
    ngDT65V48gkwyu2Hrn0Xr0nXoBC9rvyunAUPTQYM0NINBaYDNASmbRBS2mbOo0HQjEANI2DaCPWRW6lz91WjQjBAMB0GA1UdDgQWBBTmlCsdIFcFM0JSyebW
    hAXUYUQgtDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNJADBGAiEAoBYa6txo0sduHH58mipNPQNm5PyN9Rylc2A3jd8K
    EmUCIQDLGDgfT5hbRVzQ27Uqon+rAu0IfaSqemVUjN6ZZ7Q48w==
    """)

    /// `SODFixtures.dg1` signed by a DSC that `cscaDER` issued, content type id-data.
    private static let idDataSOD = decode("""
    MIIC+wYJKoZIhvcNAQcCoIIC7DCCAugCAQExDTALBglghkgBZQMEAgEwSgYJKoZIhvcNAQcBoD0EOzA5AgEAMAsGCWCGSAFlAwQCATAnMCUCAQEEIEMrwH0c
    Y3eT9Nd+C3VoZfeuw3VvmNbsbrdn7aNxkEZRoIIBiTCCAYUwggEqoAMCAQICAVEwCgYIKoZIzj0EAwIwITELMAkGA1UEBhMCVVQxEjAQBgNVBAMMCVRlc3Qg
    Q1NDQTAgFw0yNjEyMjkwNTIxMzRaGA8yMTI2MTIwNTA1MjEzNFowIDELMAkGA1UEBhMCVVQxETAPBgNVBAMMCFRlc3QgRFNDMFkwEwYHKoZIzj0CAQYIKoZI
    zj0DAQcDQgAEqlgsmyhOL9U2tTZDv+7sVMcv9vbsrfSZnbHbp1aHtDdWB+uGDyyiXRfAqSCVo+uu0fFd7WCJQPe1s0G3K/XH9qNSMFAwDgYDVR0PAQH/BAQD
    AgeAMB0GA1UdDgQWBBT0FHMaxhjUl+02PWgfiZIeAPf53TAfBgNVHSMEGDAWgBTmlCsdIFcFM0JSyebWhAXUYUQgtDAKBggqhkjOPQQDAgNJADBGAiEAyA+H
    0IjrSaVDPILN6CKtjmxXkq/T2+fRC4w+2EgIxuECIQCh/1bmvbzBB7QusCXwnDU5m6GMoAJeRhOJBqTc1mR26jGB+jCB9wIBATAmMCExCzAJBgNVBAYTAlVU
    MRIwEAYDVQQDDAlUZXN0IENTQ0ECAVEwCwYJYIZIAWUDBAIBoGkwGAYJKoZIhvcNAQkDMQsGCSqGSIb3DQEHATAcBgkqhkiG9w0BCQUxDxcNMjYxMjI5MDUy
    MTM0WjAvBgkqhkiG9w0BCQQxIgQgmKX7bc3/i+z2gl4vIeWg/qaFmDR/iMG8e6I8uJE3Sc8wCgYIKoZIzj0EAwIERjBEAiB1ZqrDb4AG7KrDHxOO0ydGqLdp
    FDQsSQ2NyhQpzc1MNQIgYrgDsRSUurNcziFBhUHuSZtKPe/Hv7f6Fe2HxiSWeWU=
    """)

    /// The same content signed with another key. The certificate copies issuer, serial number
    /// and subject of the DSC, but the CSCA did not sign it.
    private static let rogueSOD = decode("""
    MIICugYJKoZIhvcNAQcCoIICqzCCAqcCAQExDTALBglghkgBZQMEAgEwSgYJKoZIhvcNAQcBoD0EOzA5AgEAMAsGCWCGSAFlAwQCATAnMCUCAQEEIEMrwH0c
    Y3eT9Nd+C3VoZfeuw3VvmNbsbrdn7aNxkEZRoIIBRjCCAUIwgeqgAwIBAgIBUTAKBggqhkjOPQQDAjAhMQswCQYDVQQGEwJVVDESMBAGA1UEAwwJVGVzdCBD
    U0NBMCAXDTI2MTIyOTA1MjIxMFoYDzIxMjYxMjA1MDUyMjEwWjAgMQswCQYDVQQGEwJVVDERMA8GA1UEAwwIVGVzdCBEU0MwWTATBgcqhkjOPQIBBggqhkjO
    PQMBBwNCAASwQQFf/C0f4RmffvipYLcDrgS/nRdrv9H61xVbgUV/VTN41tAsT+YapeUlrlbB9JfKOTCCmNTLlRhajX3OpyzQoxIwEDAOBgNVHQ8BAf8EBAMC
    B4AwCgYIKoZIzj0EAwIDRwAwRAIgRZWgsdzF8f02+iUsTWEc+UgA15ZZwtM/js/OaKEpxT4CIE0LIXOC37EMdz+WAvj1pSefaSNCedx3k96ZeN8zD4PUMYH8
    MIH5AgEBMCYwITELMAkGA1UEBhMCVVQxEjAQBgNVBAMMCVRlc3QgQ1NDQQIBUTALBglghkgBZQMEAgGgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwG
    CSqGSIb3DQEJBTEPFw0yNjEyMjkwNTIyMTBaMC8GCSqGSIb3DQEJBDEiBCCYpfttzf+L7PaCXi8h5aD+poWYNH+Iwbx7ojy4kTdJzzAKBggqhkjOPQQDAgRI
    MEYCIQCYHCVj+5mEC5rDrTk+3o2zXwMJW0NhysOALL3kDBwRyQIhAOr4bBUA+qcfxbdevpv/8K1C4guSeTmgcHBrY6Y+EaZz
    """)
}
