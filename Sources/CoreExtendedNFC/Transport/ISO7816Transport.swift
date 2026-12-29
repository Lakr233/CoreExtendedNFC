import CoreNFC
import Foundation

/// Transport adapter wrapping `NFCISO7816Tag`.
///
/// Subclasses must preserve thread safety: any added mutable state must be lock-protected or immutable.
open class ISO7816Transport: ISO7816TagTransporting, ReconnectableTransport, @unchecked Sendable {
    private let currentTag: LockedValue<NFCISO7816Tag>
    private let findTagAgain = LockedValue<(@Sendable () async throws -> ISO7816Transport)?>(nil)

    /// The connected tag. ``reconnect()`` replaces it.
    public var tag: NFCISO7816Tag {
        currentTag.withLock { $0 }
    }

    /// Set by `NFCSessionManager`: once the user cancels the session, failures are
    /// reported as `NFCError.userCanceled`.
    public let terminationMonitor: SessionTerminationMonitor?

    open var identifier: Data {
        tag.identifier
    }

    open var initialAID: String {
        tag.initialSelectedAID
    }

    public init(tag: NFCISO7816Tag, terminationMonitor: SessionTerminationMonitor? = nil) {
        currentTag = LockedValue(tag)
        self.terminationMonitor = terminationMonitor
    }

    /// How ``reconnect()`` finds the tag again. `NFCSessionManager` sets this for the tags it
    /// connects.
    func setReconnection(_ find: @escaping @Sendable () async throws -> ISO7816Transport) {
        findTagAgain.withLock { $0 = find }
    }

    /// Find the tag again in the same reader session and use it from now on.
    ///
    /// - Throws: ``NFCError/unsupportedOperation(_:)`` when this transport does not come from
    ///   an `NFCSessionManager` scan.
    open func reconnect() async throws {
        guard let find = findTagAgain.withLock({ $0 }) else {
            throw NFCError.unsupportedOperation("This transport cannot connect to its tag again")
        }
        let found = try await find().tag
        currentTag.withLock { $0 = found }
    }

    open func send(_: Data) async throws -> Data {
        throw NFCError.unsupportedOperation("Use sendAPDU for ISO 7816 tags")
    }

    open func sendAPDU(_ apdu: CommandAPDU) async throws -> ResponseAPDU {
        NFCLog.apduCommand(apdu, source: "ISO7816")
        let nfcAPDU = NFCISO7816APDU(
            instructionClass: apdu.cla,
            instructionCode: apdu.ins,
            p1Parameter: apdu.p1,
            p2Parameter: apdu.p2,
            data: apdu.data ?? Data(),
            expectedResponseLength: apdu.nfcExpectedResponseLength
        )
        let (data, sw1, sw2) = try await withNFCErrorMapping(terminationMonitor) {
            do {
                return try await tag.sendCommand(apdu: nfcAPDU)
            } catch {
                // The mapped error no longer tells the CoreNFC codes apart.
                let code = (error as NSError).code
                NFCLog.error("CoreNFC error \(code) on INS \(String(format: "%02X", apdu.ins))", source: "ISO7816")
                throw error
            }
        }
        NFCLog.apduResponse(data: data, sw1: sw1, sw2: sw2, for: apdu, source: "ISO7816")
        return ResponseAPDU(data: data, sw1: sw1, sw2: sw2)
    }

    /// Send an APDU and resolve `61xx` (GET RESPONSE) and `6Cxx` (wrong Le) statuses.
    /// The number of follow-up frames is bounded by ``APDUExchange``.
    open func sendAPDUWithChaining(_ apdu: CommandAPDU) async throws -> ResponseAPDU {
        try await APDUExchange.transmit(apdu) { try await self.sendAPDU($0) }
    }
}
