// Signing key check tests: known weaknesses of the RSA key that signed an EF.SOD.
//
// ## References
// - Published weak passport certificates: https://github.com/hannob/passportcerts
// - ROCA fingerprint: Nemec et al., "The Return of Coppersmith's Attack", ACM CCS 2017
// - RFC 5280 §4.1 (Certificate), RFC 8017 A.1.1 (RSAPublicKey)
@testable import CoreExtendedNFC
import Foundation
import OpenSSL
import Testing

struct SigningKeyCheckerTests {
    private let sods = SODParserTests()

    // MARK: - Published keys

    @Test
    func `All 58 published Chinese keys are caught by an algorithm, not only by the list`() throws {
        #expect(SigningKeyFixtures.closePrimeModuli.count == 20)
        #expect(SigningKeyFixtures.sharedPrimeModuli.count == 38)
        #expect(Set(SigningKeyFixtures.closePrimeModuli + SigningKeyFixtures.sharedPrimeModuli).count == 58)
        for modulus in SigningKeyFixtures.closePrimeModuli {
            #expect(try weaknesses(modulus) == [.closePrimes])
        }
        for modulus in SigningKeyFixtures.sharedPrimeModuli {
            #expect(try weaknesses(modulus) == [.sharedPrime])
        }
        #expect(PublishedWeakCertificates.revokedFingerprints.count == 58)
        #expect(PublishedWeakCertificates.revokedFingerprints.allSatisfy { Data(hexString: $0)?.count == 32 })
    }

    @Test
    func `The published North Korean key is caught by its ROCA fingerprint and is not listed as revoked`() throws {
        #expect(try weaknesses(SigningKeyFixtures.rocaModulus) == [.roca])
        #expect(!PublishedWeakCertificates.revokedFingerprints.contains(PublishedWeakCertificates.rocaFingerprint))
    }

    @Test
    func `Another key that shares a prime with a published one is caught`() throws {
        let other = try product(#require(SigningKeyFixtures.sharedPrimeModuli.first), randomPrime(bits: 1024))
        #expect(try weaknesses(other) == [.sharedPrime])
    }

    @Test
    func `Real keys of 24 issuers are not flagged`() throws {
        #expect(Set(SigningKeyFixtures.normalModuli.map(\.issuer)).count == 24)
        for key in SigningKeyFixtures.normalModuli {
            #expect(try weaknesses(key.modulus).isEmpty, "\(key.issuer) \(key.fingerprint)")
        }
    }

    // MARK: - Certificates

    @Test
    func `A generated certificate with close primes is weak and a normal one is not`() throws {
        let weak = try certificateDER(privateKey: closePrimeKey())
        #expect(SigningKeyChecker.check(certificateDER: weak) == .weak(reasons: [.closePrimes], isRevoked: false))
        let normal = try certificateDER(privateKey: sods.makeRSAKey(bits: 2048))
        #expect(SigningKeyChecker.check(certificateDER: normal) == .noKnownWeakness)
    }

    @Test
    func `Only a certificate on the revoked list is reported as revoked`() throws {
        let weak = try certificateDER(privateKey: closePrimeKey())
        let fingerprint = HashUtils.sha256(weak).hexString
        #expect(SigningKeyChecker.check(certificateDER: weak, revokedFingerprints: [fingerprint])
            == .weak(reasons: [.listedCertificate, .closePrimes], isRevoked: true))
        // The list alone is enough, whatever the key looks like.
        let normal = try certificateDER(privateKey: sods.makeRSAKey(bits: 2048))
        #expect(SigningKeyChecker.check(
            certificateDER: normal,
            revokedFingerprints: [HashUtils.sha256(normal).hexString]
        ) == .weak(reasons: [.listedCertificate], isRevoked: true))
    }

    @Test
    func `An elliptic-curve certificate is not applicable, even with parameters OpenSSL cannot load`() {
        #expect(SigningKeyChecker.check(certificateDER: SODFixtures.dscDER) == .notApplicable)
        let explicitParameters = sequence(
            sequence(oid(DG15Parser.ecPublicKeyOID) + sequence(tlv(0x02, Data([1])))) + tlv(0x03, Data([0, 4, 1, 2]))
        )
        #expect(SigningKeyChecker.check(certificateDER: certificateDER(keyInfo: explicitParameters)) == .notApplicable)
    }

    @Test
    func `An RSASSA-PSS key is checked like any RSA key`() {
        for (modulus, expected) in [
            (SigningKeyFixtures.normalModuli[0].modulus, SigningKeyCheckResult.noKnownWeakness),
            (SigningKeyFixtures.closePrimeModuli[0], .weak(reasons: [.closePrimes], isRevoked: false)),
        ] {
            let keyInfo = rsaKeyInfo(modulus: Data([0]) + modulus, algorithmOID: "1.2.840.113549.1.1.10")
            #expect(SigningKeyChecker.check(certificateDER: certificateDER(keyInfo: keyInfo)) == expected)
        }
    }

    // MARK: - EF.SOD

    @Test
    func `The signer key of an EF.SOD is checked without changing Passive Authentication`() throws {
        let dg1 = SODFixtures.dg1
        let (weakSOD, _) = try sods.makeSignedSOD(rawDataGroups: [.dg1: dg1], privateKey: closePrimeKey())
        let weak = PassportModel(rawDataGroups: [.dg1: dg1, .sod: weakSOD])
        #expect(weak.checkSigningKey() == .weak(reasons: [.closePrimes], isRevoked: false))
        #expect(weak.passiveAuthResult?.status == .signatureVerified)

        let (normalSOD, _) = try sods.makeSignedSOD(rawDataGroups: [.dg1: dg1])
        #expect(PassportModel(rawDataGroups: [.dg1: dg1, .sod: normalSOD]).checkSigningKey() == .noKnownWeakness)

        #expect(PassportModel(rawDataGroups: [.dg1: dg1, .sod: SODFixtures.genuineSOD]).checkSigningKey() == .notApplicable)
    }

    @Test
    func `Another weak certificate embedded in the EF.SOD is found`() throws {
        let (other, otherKey) = try sods.makeSelfSignedCertificate(privateKey: closePrimeKey())
        defer {
            X509_free(other)
            EVP_PKEY_free(otherKey)
        }
        let (sod, signer) = try sods.makeSignedSOD(rawDataGroups: [.dg1: SODFixtures.dg1], otherCertificate: other)
        #expect(SigningKeyChecker.check(certificateDER: signer) == .noKnownWeakness)
        // Also in the indefinite lengths of New Zealand passports.
        let contentInfo = try ASN1Parser.parseTLV(sod)[0].value
        for form in try [sod, SODCountryFormTests.indefiniteLengthForm(of: contentInfo)] {
            #expect(try SigningKeyChecker.check(sodContent: SODParser.parse(form)) == .weak(reasons: [.closePrimes], isRevoked: false))
        }
    }

    /// Countries of ``PublicSODSamples`` whose passports are signed with an RSA key; the others use elliptic curves.
    private static let rsaCountries: Set = ["AU", "CN", "FR", "MY", "NZ", "PH", "SG", "US"]

    @Test(arguments: PublicSODSamples.all.keys.sorted())
    func `The key of a public EF.SOD sample can be checked and is not flagged`(country: String) throws {
        let passport = try PassportModel(rawDataGroups: [.sod: #require(PublicSODSamples.all[country])])
        #expect(passport.checkSigningKey() == (Self.rsaCountries.contains(country) ? .noKnownWeakness : .notApplicable))
    }

    // MARK: - Read from a chip

    /// Reads a passport with `sod` from a simulated chip, as the app does.
    private func read(sod: Data, photoBreaksOff: Bool = false) async throws -> PassportModel {
        let files = Self.dataGroups.merging([
            .com: PassportReaderSessionTests.makeCOM(tags: [0x61, 0x75]),
            .sod: sod,
        ]) { $1 }
        let transport = BreakingTransport(SimulatedBACChip(files: Dictionary(uniqueKeysWithValues: files.map { ($0.fileID, $1) })))
        transport.failure = { photoBreaksOff && $0.file == DataGroupId.dg2.fileID ? .connectionLost : nil }
        let model = try await CoreExtendedNFC.readPassport(transport: transport, mrzKey: "L898902C<369080619406236")
        #expect(model.rawDataGroups == files.filter { !photoBreaksOff || $0.key != .dg2 })
        return model
    }

    private static let dataGroups: [DataGroupId: Data] = [
        .dg1: PassportReaderSessionTests.makeDG1(),
        .dg2: ASN1Parser.encodeTLV(tag: 0x75, value: Data(repeating: 0x01, count: 600)),
    ]

    /// Chinese passports sign with id-data as eContentType.
    @Test
    func `A Chinese-style passport signed with a weak key is weak once read, with and without its photo`() async throws {
        let (sod, _) = try sods.makeSignedSOD(
            rawDataGroups: Self.dataGroups, eContentTypeOID: SODParser.idDataOID, privateKey: closePrimeKey()
        )
        for photoBreaksOff in [false, true] {
            let model = try await read(sod: sod, photoBreaksOff: photoBreaksOff)
            // The signature is valid, which is why Passive Authentication does not notice.
            #expect(model.passiveAuthResult?.status == .signatureVerified)
            #expect(model.checkSigningKey() == .weak(reasons: [.closePrimes], isRevoked: false))
        }
    }

    /// Without the private key the published moduli cannot sign, so the signature here is not valid.
    @Test(arguments: [
        (SigningKeyFixtures.closePrimeModuli[0], SigningKeyWeakness.closePrimes),
        (SigningKeyFixtures.sharedPrimeModuli[0], .sharedPrime),
        (SigningKeyFixtures.rocaModulus, .roca),
    ])
    func `A Chinese-style passport that names a published key is weak once read`(
        modulus: Data, weakness: SigningKeyWeakness
    ) async throws {
        var (sod, signer) = try sods.makeSignedSOD(
            rawDataGroups: Self.dataGroups,
            eContentTypeOID: SODParser.idDataOID,
            privateKey: sods.makeRSAKey(bits: Int32(modulus.count * 8))
        )
        #expect(try await read(sod: sod).checkSigningKey() == .noKnownWeakness)

        let ownModulus = try SigningKeyChecker.rsaModulus(certificateDER: signer) ?? Data()
        let position = try #require(sod.range(of: ownModulus.suffix(modulus.count)))
        sod.replaceSubrange(position, with: modulus)
        let model = try await read(sod: sod)
        #expect(model.passiveAuthResult?.status == .signatureInvalid)
        #expect(model.checkSigningKey() == .weak(reasons: [weakness], isRevoked: false))
    }

    @Test
    func `The public Chinese sample gets an answer once read`() async throws {
        let model = try await read(sod: #require(PublicSODSamples.all["CN"]))
        #expect(model.checkSigningKey() == .noKnownWeakness)
    }

    @Test
    func `Without a parseable EF.SOD or certificate the key cannot be checked`() throws {
        #expect(PassportModel(rawDataGroups: [.dg1: SODFixtures.dg1]).checkSigningKey() == .unableToCheck)
        for sod in [Data(), Data([0x77]), Data([0x77, 0x02, 0x30, 0x00]), Data(repeating: 0xFF, count: 64), SODFixtures.genuineSOD.prefix(200)] {
            #expect(PassportModel(rawDataGroups: [.sod: Data(sod)]).checkSigningKey() == .unableToCheck)
        }
        let parsed = try SODParser.parse(SODFixtures.genuineSOD)
        let withoutCertificate = SODContent(
            hashAlgorithmOID: parsed.hashAlgorithmOID, hashAlgorithm: parsed.hashAlgorithm,
            dataGroupHashes: parsed.dataGroupHashes, ldsVersion: nil, unicodeVersion: nil,
            documentSignerCertificate: nil, signedAttributes: nil, signature: nil,
            signatureAlgorithmOID: nil, encapsulatedContent: nil
        )
        #expect(SigningKeyChecker.check(sodContent: withoutCertificate) == .unableToCheck)
    }

    // MARK: - Broken input

    @Test
    func `Truncated certificates cannot be checked and flipped bytes never crash or flag a normal key`() throws {
        let der = try certificateDER(privateKey: sods.makeRSAKey(bits: 1024))
        for length in 0 ..< der.count {
            #expect(SigningKeyChecker.check(certificateDER: der.prefix(length)) == .unableToCheck)
        }
        for index in der.indices {
            var damaged = der
            damaged[index] ^= 0xFF
            if case .weak = SigningKeyChecker.check(certificateDER: damaged) {
                Issue.record("Byte \(index) flipped: a normal key was flagged")
            }
        }
        for garbage in [Data(repeating: 0x30, count: 500), Data(repeating: 0, count: 500), der + der] {
            #expect(SigningKeyChecker.check(certificateDER: garbage) == .unableToCheck)
        }
    }

    @Test
    func `Unusable moduli cannot be checked`() {
        let modulus = SigningKeyFixtures.normalModuli[0].modulus
        let positive = Data([0]) + modulus
        var even = positive
        even[even.count - 1] &= 0xFE
        let unusable: [(String, Data)] = [
            ("empty", Data()),
            ("zero", Data([0])),
            ("one", Data([1])),
            ("negative", modulus),
            ("even", even),
            ("512 bits", Data([0]) + modulus.suffix(64)),
            ("16 392 bits", Data([0x7F]) + Data(repeating: 0xFF, count: 2048)),
            ("8 million bits", Data([0x7F]) + Data(repeating: 0xFF, count: 1_000_000)),
        ]
        for (name, value) in unusable {
            let der = certificateDER(keyInfo: rsaKeyInfo(modulus: value))
            #expect(SigningKeyChecker.check(certificateDER: der) == .unableToCheck, "\(name)")
        }
        #expect(SigningKeyChecker.check(certificateDER: certificateDER(keyInfo: rsaKeyInfo(modulus: positive))) == .noKnownWeakness)
        #expect(SigningKeyChecker.check(certificateDER: certificateDER(keyInfo: Data())) == .unableToCheck)
    }

    @Test
    func `The largest modulus and the square of a prime are handled`() throws {
        let largest = Data([0]) + Data(repeating: 0xA5, count: 2048)
        #expect(try SigningKeyChecker.weaknesses(modulus: largest).isEmpty)
        let prime = try randomPrime(bits: 1024)
        #expect(try weaknesses(product(prime, prime)) == [.closePrimes])
    }

    // MARK: - Helpers

    /// The weaknesses of a modulus without a sign octet.
    private func weaknesses(_ modulus: Data) throws -> Set<SigningKeyWeakness> {
        try SigningKeyChecker.weaknesses(modulus: Data([0]) + modulus)
    }

    private func certificateDER(privateKey: OpaquePointer) throws -> Data {
        let (certificate, privateKey) = try sods.makeSelfSignedCertificate(privateKey: privateKey)
        defer {
            X509_free(certificate)
            EVP_PKEY_free(privateKey)
        }
        return try sods.exportCertificateDER(certificate)
    }

    /// A 2048-bit RSA key whose primes are neighbours.
    private func closePrimeKey() throws -> OpaquePointer {
        let context = try #require(BN_CTX_new())
        BN_CTX_start(context)
        defer {
            BN_CTX_end(context)
            BN_CTX_free(context)
        }
        let p = try #require(BN_CTX_get(context))
        let q = try #require(BN_CTX_get(context))
        let n = try #require(BN_CTX_get(context))
        let e = try #require(BN_CTX_get(context))
        let phi = try #require(BN_CTX_get(context))
        let d = try #require(BN_CTX_get(context))
        try #require(BN_set_word(e, 65537) == 1)
        repeat {
            try #require(BN_generate_prime_ex(p, 1024, 0, nil, nil, nil) == 1 && BN_copy(q, p) != nil)
            repeat {
                try #require(BN_add_word(q, 2) == 1)
            } while BN_check_prime(q, context, nil) != 1
            try #require(BN_mul(n, p, q, context) == 1)
            // phi = (p - 1)(q - 1) = n - p - q + 1
            try #require(BN_sub(phi, n, p) == 1 && BN_sub(phi, phi, q) == 1 && BN_add_word(phi, 1) == 1)
        } while BN_mod_inverse(d, e, phi, context) == nil

        let builder = try #require(OSSL_PARAM_BLD_new())
        defer { OSSL_PARAM_BLD_free(builder) }
        // The builder keeps the name pointers, so they must be static strings.
        let numbers: [(StaticString, OpaquePointer)] = [("n", n), ("e", e), ("d", d)]
        for (name, value) in numbers {
            try #require(name.withUTF8Buffer { OSSL_PARAM_BLD_push_BN(
                builder, UnsafeRawPointer($0.baseAddress!).assumingMemoryBound(to: CChar.self), value
            ) } == 1)
        }
        let parameters = try #require(OSSL_PARAM_BLD_to_param(builder))
        defer { OSSL_PARAM_free(parameters) }
        let keyContext = try #require(EVP_PKEY_CTX_new_from_name(nil, "RSA", nil))
        defer { EVP_PKEY_CTX_free(keyContext) }
        var key: OpaquePointer?
        try #require(EVP_PKEY_fromdata_init(keyContext) == 1)
        // 0x87 is EVP_PKEY_KEYPAIR, a macro Swift does not import.
        try #require(EVP_PKEY_fromdata(keyContext, &key, 0x87, parameters) == 1)
        return try #require(key)
    }

    private func randomPrime(bits: Int32) throws -> Data {
        let prime = try #require(BN_new())
        defer { BN_free(prime) }
        try #require(BN_generate_prime_ex(prime, bits, 0, nil, nil, nil) == 1)
        return bigEndian(prime)
    }

    private func product(_ a: Data, _ b: Data) throws -> Data {
        let context = try #require(BN_CTX_new())
        defer { BN_CTX_free(context) }
        let factors = try [a, b].map { bytes in
            try #require(bytes.withUnsafeBytes { BN_bin2bn($0.bindMemory(to: UInt8.self).baseAddress, Int32(bytes.count), nil) })
        }
        defer { factors.forEach { BN_free($0) } }
        let result = try #require(BN_new())
        defer { BN_free(result) }
        try #require(BN_mul(result, factors[0], factors[1], context) == 1)
        return bigEndian(result)
    }

    private func bigEndian(_ number: OpaquePointer) -> Data {
        var bytes = [UInt8](repeating: 0, count: (Int(BN_num_bits(number)) + 7) / 8)
        BN_bn2bin(number, &bytes)
        return Data(bytes)
    }

    // MARK: DER by hand, for keys OpenSSL would not put into a certificate

    private func tlv(_ tag: UInt, _ value: Data) -> Data {
        ASN1Parser.encodeTLV(tag: tag, value: value)
    }

    private func sequence(_ value: Data) -> Data {
        tlv(0x30, value)
    }

    private func oid(_ oid: String) -> Data {
        tlv(0x06, ChipAuthenticationHandler.encodeOID(oid))
    }

    /// `modulus` is the content of the INTEGER, sign octet included.
    private func rsaKeyInfo(modulus: Data, algorithmOID: String = DG15Parser.rsaOID) -> Data {
        let key = sequence(tlv(0x02, modulus) + tlv(0x02, Data([1, 0, 1])))
        return sequence(sequence(oid(algorithmOID) + tlv(0x05, Data())) + tlv(0x03, Data([0]) + key))
    }

    private func certificateDER(keyInfo: Data) -> Data {
        let algorithm = sequence(oid("1.2.840.113549.1.1.11"))
        let validity = sequence(tlv(0x17, Data("260101000000Z".utf8)) + tlv(0x17, Data("360101000000Z".utf8)))
        let version = tlv(0xA0, tlv(0x02, Data([2])))
        let toBeSigned = sequence(version + tlv(0x02, Data([1])) + algorithm + sequence(Data()) + validity + sequence(Data()) + keyInfo)
        return sequence(toBeSigned + algorithm + tlv(0x03, Data([0, 1])))
    }
}
