import CoreNFC
import UIKit

/// What this device can do, decided once at launch.
///
/// Two separate switches; keep them apart:
/// - ``canReadNFC`` hides every entry point that needs a card (scanning, dumps,
///   NDEF writing, passport reading, card tools), swaps the lists' scan button
///   for Import from File, and picks the empty-state text and welcome rows.
///   It comes from Core NFC, never from the device model: an iPad, a Mac or an
///   iPhone without NFC all answer `false`.
/// - ``usesPadLayout`` turns on the iPad sidebar and the whole-window drop target.
///
/// The iPhone Duo is an iPhone that reads NFC, so neither switch changes it.
enum AppCapabilities {
    /// Whether this device can read NFC tags.
    ///
    /// Tests may set it to check both layouts; set it back afterwards.
    static var canReadNFC = resolveCanReadNFC(
        systemAvailable: NFCReaderSession.readingAvailable,
        override: nfcOverride(
            environment: ProcessInfo.processInfo.environment,
            defaults: .standard
        )
    )

    /// Whether the window gets the iPad layout (sidebar, whole-window drop).
    static var usesPadLayout: Bool {
        UIDevice.current.userInterfaceIdiom == .pad
    }

    // MARK: - Override (Simulator and debug builds)

    /// Launch argument that forces ``canReadNFC``: `-CENFCForceNFCAvailable YES` or `NO`.
    static let nfcOverrideArgument = "CENFCForceNFCAvailable"
    /// Environment variable with the same effect: `CENFC_FORCE_NFC_AVAILABLE=1` or `0`.
    static let nfcOverrideEnvironmentKey = "CENFC_FORCE_NFC_AVAILABLE"

    /// The system answer unless an override is set.
    static func resolveCanReadNFC(systemAvailable: Bool, override: Bool?) -> Bool {
        override ?? systemAvailable
    }

    /// The override from the environment or the launch arguments, if any.
    ///
    /// The Simulator never reads NFC, so without this an iPhone Simulator shows
    /// the viewer layout. Only debug builds and Simulator builds read it; a
    /// release build for a device always asks Core NFC.
    static func nfcOverride(environment: [String: String], defaults: UserDefaults) -> Bool? {
        #if DEBUG || targetEnvironment(simulator)
            if let value = environment[nfcOverrideEnvironmentKey], let flag = parseFlag(value) {
                return flag
            }
            if let value = defaults.object(forKey: nfcOverrideArgument) {
                if let flag = value as? Bool { return flag }
                if let string = value as? String { return parseFlag(string) }
            }
            return nil
        #else
            return nil
        #endif
    }

    static func parseFlag(_ value: String) -> Bool? {
        switch value.trimmingCharacters(in: .whitespaces).lowercased() {
        case "1", "yes", "true": true
        case "0", "no", "false": false
        default: nil
        }
    }
}
