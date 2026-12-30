import Foundation

/// Constants for Hong Kong Octopus FeliCa transit cards.
///
/// References:
/// - TRETJapanNFCReader OctopusCardItemType / OctopusCardData
/// - Metrodroid OctopusData and FareBot OctopusData for raw value layout
/// - System code 0x8008, balance service 0x0117
public enum OctopusConstants {
    /// Octopus FeliCa system code.
    public static let systemCode = Data([0x80, 0x08])

    /// Balance service code 0x0117, encoded little-endian for CoreNFC.
    public static let balanceServiceCode = Data([0x17, 0x01])

    /// Offset in the raw value of service 0x0117, in units of HK$0.10.
    ///
    /// Octopus raised it from 350 to 500 on 2017-10-01, when the negative-balance limit
    /// changed (Metrodroid and FareBot `OctopusData`). With the old offset a balance reads
    /// HK$15 too high.
    public static let defaultBalanceRawOffset = 500

    /// Offset used before 2017-10-01. Pass it as `balanceOffset` to `OctopusReader` to
    /// decode a block captured before that date.
    public static let legacyBalanceRawOffset = 350
}
