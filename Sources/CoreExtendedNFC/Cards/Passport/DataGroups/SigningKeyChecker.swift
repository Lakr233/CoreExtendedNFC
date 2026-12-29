import Foundation
import OpenSSL

/// Looks for known weaknesses in the RSA keys of the certificates embedded in an EF.SOD.
///
/// All checks use only public data and run offline. They answer whether a key is weak;
/// factors found on the way are not returned, stored or logged.
///
/// - The certificate is one of the published ones with a broken key.
/// - Close primes: Fermat factorization, limited to ``fermatSteps`` steps.
/// - Shared prime: greatest common divisor with the product of the published moduli
///   that share primes with each other.
/// - ROCA (CVE-2017-15361): the fingerprint of the affected key generator, from
///   Nemec et al., "The Return of Coppersmith's Attack" (ACM CCS 2017), section 3.
///
/// The work is bounded, also for hostile input, but it is big-integer arithmetic: call it
/// off the main thread.
public enum SigningKeyChecker {
    /// RSA modulus sizes that are checked, in bits. A shorter key can be factored anyway;
    /// OpenSSL does not use a longer one.
    public static let modulusBits = ActiveAuthenticationVerifier.minimumRSAModulusBits ... 16384

    /// Fermat steps tried. The published keys with close primes need one.
    public static let fermatSteps = 100

    /// Most certificates examined in one EF.SOD; ICAO 9303-10 §4.6.2 expects one.
    public static let maximumCertificates = 16

    /// id-RSASSA-PSS (RFC 4055) next to rsaEncryption.
    private static let rsaOIDs = [DG15Parser.rsaOID, "1.2.840.113549.1.1.10"]

    // MARK: - Checks

    /// Check the Document Signer certificate and every other certificate in the EF.SOD.
    ///
    /// The Document Signer certificate decides the result, unless only another embedded
    /// certificate is weak. `isRevoked` always refers to the Document Signer certificate.
    public static func check(sodContent: SODContent) -> SigningKeyCheckResult {
        guard let signer = sodContent.documentSignerCertificate else { return .unableToCheck }
        let signerResult = check(certificateDER: signer)
        var reasons: Set<SigningKeyWeakness> = []
        var isRevoked = false
        if case let .weak(signerReasons, revoked) = signerResult {
            reasons = signerReasons
            isRevoked = revoked
        }
        let others = embeddedCertificates(cmsDER: sodContent.rawCMSData ?? Data()).filter { $0 != signer }
        for certificate in others.prefix(maximumCertificates - 1) {
            if case let .weak(otherReasons, _) = check(certificateDER: certificate) {
                reasons.formUnion(otherReasons)
            }
        }
        return reasons.isEmpty ? signerResult : .weak(reasons: reasons, isRevoked: isRevoked)
    }

    /// Check one DER-encoded X.509 certificate.
    public static func check(certificateDER: Data) -> SigningKeyCheckResult {
        check(certificateDER: certificateDER, revokedFingerprints: PublishedWeakCertificates.revokedFingerprints)
    }

    static func check(certificateDER: Data, revokedFingerprints: Set<String>) -> SigningKeyCheckResult {
        let fingerprint = HashUtils.sha256(certificateDER).hexString
        let isRevoked = revokedFingerprints.contains(fingerprint)
        let isListed = isRevoked || fingerprint == PublishedWeakCertificates.rocaFingerprint
        var reasons: Set<SigningKeyWeakness> = isListed ? [.listedCertificate] : []
        do {
            guard let modulus = try rsaModulus(certificateDER: certificateDER) else { return .notApplicable }
            try reasons.formUnion(weaknesses(modulus: modulus))
        } catch where !isListed {
            return .unableToCheck
        } catch {}
        return reasons.isEmpty ? .noKnownWeakness : .weak(reasons: reasons, isRevoked: isRevoked)
    }

    /// The weaknesses of an RSA modulus given as the content octets of its ASN.1 INTEGER.
    ///
    /// - Throws: `NFCError.cryptoError` when it cannot be an RSA modulus or its size is
    ///   outside ``modulusBits``.
    static func weaknesses(modulus bytes: Data) throws -> Set<SigningKeyWeakness> {
        let magnitude = Data(bytes.drop(while: { $0 == 0 }))
        guard let sign = bytes.first, sign & 0x80 == 0,
              let last = magnitude.last, last & 1 == 1,
              magnitude.count <= modulusBits.upperBound / 8
        else {
            throw NFCError.cryptoError("Not a usable RSA modulus")
        }
        guard let context = BN_CTX_new() else { throw NFCError.cryptoError("BN_CTX_new failed") }
        BN_CTX_start(context)
        defer {
            BN_CTX_end(context)
            BN_CTX_free(context)
        }
        let modulus = try number(magnitude, context)
        guard modulusBits.contains(Int(BN_num_bits(modulus))) else {
            throw NFCError.cryptoError("RSA modulus size is out of range")
        }

        var weaknesses: Set<SigningKeyWeakness> = []
        if try hasClosePrimes(modulus, context) { weaknesses.insert(.closePrimes) }
        if try sharesPublishedPrime(modulus, context) { weaknesses.insert(.sharedPrime) }
        if hasROCAFingerprint(modulus) { weaknesses.insert(.roca) }
        return weaknesses
    }

    // MARK: - Certificates

    /// The certificates field of a CMS SignedData (RFC 5652 §5.1).
    private static func embeddedCertificates(cmsDER: Data) -> [Data] {
        guard let contentInfo = try? ASN1Parser.parseTLV(ASN1Parser.replacingIndefiniteLengths(in: cmsDER))
              .first(where: { $0.tag == 0x30 }),
              let content = try? contentInfo.children().first(where: { $0.tag == 0xA0 }),
              let signedData = try? content.children().first(where: { $0.tag == 0x30 }),
              let certificates = try? signedData.children().first(where: { $0.tag == 0xA0 })?.children()
        else { return [] }
        return certificates.filter { $0.tag == 0x30 }.map { ASN1Parser.encodeTLV(tag: 0x30, value: $0.value) }
    }

    /// The modulus INTEGER content of an RSA certificate, or `nil` for another key type.
    ///
    /// Reads the SubjectPublicKeyInfo (RFC 5280 §4.1) without decoding the key, because
    /// OpenSSL does not load every elliptic-curve key found in passports (explicit parameters).
    static func rsaModulus(certificateDER: Data) throws -> Data? {
        let malformed = NFCError.dataGroupParseFailed("Malformed X.509 certificate")
        let certificate = try ASN1Parser.parseTLV(certificateDER)
        guard certificate.count == 1, certificate[0].tag == 0x30 else { throw malformed }
        // tbsCertificate, signatureAlgorithm, signatureValue
        let parts = try certificate[0].children()
        guard parts.map(\.tag) == [0x30, 0x30, 0x03] else { throw malformed }
        // [version], serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ...
        let fields = try parts[0].children().drop(while: { $0.tag == 0xA0 }).prefix(6)
        guard fields.map(\.tag) == [0x02, 0x30, 0x30, 0x30, 0x30, 0x30], let keyInfo = try fields.last?.children(),
              keyInfo.map(\.tag) == [0x30, 0x03],
              let algorithm = try keyInfo[0].children().first, algorithm.tag == 0x06
        else { throw malformed }
        let algorithmOID = DG14Parser.decodeOID(algorithm.value)
        guard !algorithmOID.isEmpty else { throw malformed }
        guard rsaOIDs.contains(algorithmOID) else { return nil }
        // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }, after the unused-bits octet
        let key = try ASN1Parser.parseTLV(Data(keyInfo[1].value.dropFirst()))
        guard keyInfo[1].value.first == 0, key.count == 1, key[0].tag == 0x30 else { throw malformed }
        let integers = try key[0].children()
        guard integers.map(\.tag) == [0x02, 0x02] else { throw malformed }
        return integers[0].value
    }

    // MARK: - Weaknesses

    /// Whether n = a² − b² for an `a` within ``fermatSteps`` of √n.
    private static func hasClosePrimes(_ modulus: OpaquePointer, _ context: OpaquePointer) throws -> Bool {
        let a = try squareRoot(modulus, context)
        let difference = try number(context)
        let square = try number(context)
        for _ in 0 ... fermatSteps {
            try succeed(BN_sqr(square, a, context), BN_sub(difference, square, modulus))
            // The first `a` is ⌊√n⌋, so the difference is negative unless n itself is a square.
            if BN_is_negative(difference) == 0 {
                BN_CTX_start(context)
                defer { BN_CTX_end(context) }
                let b = try squareRoot(difference, context)
                try succeed(BN_sqr(square, b, context))
                if BN_cmp(square, difference) == 0 { return true }
            }
            try succeed(BN_add_word(a, 1))
        }
        return false
    }

    /// Whether the modulus has a prime in common with the published moduli.
    private static func sharesPublishedPrime(_ modulus: OpaquePointer, _ context: OpaquePointer) throws -> Bool {
        let product = try number(PublishedWeakCertificates.sharedPrimeModuliProduct, context)
        let divisor = try number(context)
        try succeed(BN_div(nil, divisor, product, modulus, context), BN_gcd(divisor, divisor, modulus, context))
        return BN_is_one(divisor) == 0
    }

    /// Whether the modulus is a power of 65537 modulo every prime up to 167, with one exponent for all.
    ///
    /// Affected keys of every size are; of other keys about one in 2^155 is, because
    /// the powers are that rare among the residues of the product of these primes.
    private static func hasROCAFingerprint(_ modulus: OpaquePointer) -> Bool {
        let primes = [
            3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
            101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167,
        ]
        var known: [(exponent: Int, order: Int)] = []
        for prime in primes {
            let residue = Int(BN_mod_word(modulus, BN_ULONG(prime)))
            var exponent: Int?
            var order = 0
            var power = 1
            repeat {
                if power == residue { exponent = order }
                power = power * 65537 % prime
                order += 1
            } while power != 1
            // Exponents modulo their orders belong to one number if each pair agrees modulo the common divisor.
            guard let exponent, known.allSatisfy({
                (exponent - $0.exponent).isMultiple(of: greatestCommonDivisor(order, $0.order))
            }) else { return false }
            known.append((exponent, order))
        }
        return true
    }

    // MARK: - Integers

    private static func greatestCommonDivisor(_ a: Int, _ b: Int) -> Int {
        b == 0 ? a : greatestCommonDivisor(b, a % b)
    }

    /// ⌊√value⌋ by Newton's method, for a value that is not negative.
    private static func squareRoot(_ value: OpaquePointer, _ context: OpaquePointer) throws -> OpaquePointer {
        var root = try number(context)
        var next = try number(context)
        guard BN_is_zero(value) == 0 else { return root }
        // A power of two that is not below the root; from there the steps only go down.
        try succeed(BN_set_bit(root, (BN_num_bits(value) + 1) / 2))
        while true {
            try succeed(BN_div(next, nil, value, root, context), BN_add(next, next, root), BN_rshift1(next, next))
            guard BN_cmp(next, root) < 0 else { return root }
            swap(&root, &next)
        }
    }

    /// A zero owned by `context` until its current frame ends.
    private static func number(_ context: OpaquePointer) throws -> OpaquePointer {
        guard let number = BN_CTX_get(context) else { throw NFCError.cryptoError("BN_CTX_get failed") }
        return number
    }

    private static func number(_ bigEndian: Data, _ context: OpaquePointer) throws -> OpaquePointer {
        let result = try number(context)
        let converted = bigEndian.withUnsafeBytes {
            BN_bin2bn($0.baseAddress?.assumingMemoryBound(to: UInt8.self), Int32(bigEndian.count), result)
        }
        guard converted != nil else { throw NFCError.cryptoError("BN_bin2bn failed") }
        return result
    }

    private static func succeed(_ results: Int32...) throws {
        guard results.allSatisfy({ $0 == 1 }) else { throw NFCError.cryptoError("OpenSSL big integer operation failed") }
    }
}

public extension PassportModel {
    /// Look for known weaknesses in the key that signed this model's EF.SOD.
    ///
    /// Works on any model that carries the EF.SOD bytes (`sodRaw`, else
    /// `rawDataGroups[.sod]`), without NFC. The result is not part of ``securityReport``
    /// and does not change Passive Authentication. Call it off the main thread.
    func checkSigningKey() -> SigningKeyCheckResult {
        guard let sodData = sodRaw ?? rawDataGroups[.sod],
              let sodContent = try? SODParser.parse(sodData)
        else {
            return .unableToCheck
        }
        return SigningKeyChecker.check(sodContent: sodContent)
    }
}
