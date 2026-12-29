import Foundation

/// Outcome of the search for known weaknesses in the RSA key that signed an EF.SOD
/// (see ``SigningKeyChecker``).
///
/// It says nothing about whether the EF.SOD signature is valid; that is Passive
/// Authentication (``PassiveAuthenticationResult``), whose status it does not change.
public enum SigningKeyCheckResult: Sendable, Equatable {
    /// An RSA key with none of the weaknesses checked for. Not a proof that the key is secure.
    case noKnownWeakness
    /// The private key can be computed from the public one, so a signature alone no
    /// longer proves who made it. `isRevoked` is `true` only when the issuing state is
    /// known to have revoked this very Document Signer certificate.
    case weak(reasons: Set<SigningKeyWeakness>, isRevoked: Bool)
    /// The key is not an RSA key (for example an elliptic-curve key).
    case notApplicable
    /// There is no certificate, it cannot be parsed, or its RSA modulus is not usable
    /// (zero, negative, even, or outside ``SigningKeyChecker/modulusBits``).
    case unableToCheck
}

/// Why an RSA signing key counts as weak.
public enum SigningKeyWeakness: String, Sendable, CaseIterable {
    /// The certificate is one of the 59 published certificates with a broken key.
    case listedCertificate
    /// The two primes are so close that Fermat's method factors the modulus at once.
    case closePrimes
    /// The modulus shares a prime with one of the published certificates.
    case sharedPrime
    /// The modulus has the fingerprint of the ROCA key generator (CVE-2017-15361).
    case roca
}
