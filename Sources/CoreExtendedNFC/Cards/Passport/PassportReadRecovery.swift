import Foundation

/// Reads the files of one `PassportReader.readPassport` and goes on after the chip or the link
/// to it failed in the middle of one.
///
/// Any failed exchange ends secure messaging, and so does a chip that answers 6987/6988. When
/// the transport is a ``ReconnectableTransport``, the tag is then connected again, PACE or BAC
/// is repeated, the chip is checked to be the same one, and the file goes on at the offset
/// where it stopped, in smaller pieces. An ended reader session is not retried, but what was
/// read so far is kept. A cancel ends the whole read.
struct PassportReadRecovery {
    /// Reconnections for one file. After that the file is given up and the next one is read.
    static let maxPerFile = 2
    /// Reconnections for the whole passport: two for a photo that cannot be read, two for what
    /// comes after it.
    static let maxPerPassport = 4

    let reader: PassportReader
    let mrzKey: String
    /// The PACE parameters that worked the first time; `nil` when BAC was used.
    let paceInfo: PACEInfo?
    let startedAt: TimeInterval
    let onProgress: (@Sendable (String) -> Void)?
    private(set) var remaining = maxPerPassport
    private(set) var hasJustFailed = false
    /// Why the chip can no longer be reached: the tag or the reader session was lost, the chip
    /// itself refused nothing. `nil` again once the tag is connected.
    private(set) var loss: (any Error)?

    /// Read `dgId` into `session`, connecting again when it stops partway.
    ///
    /// - Throws: a cancel, a lost tag or reader session when the transport is not a
    ///   ``ReconnectableTransport``, or the error of a DG1 that keeps breaking off.
    mutating func read(
        _ dgId: DataGroupId,
        message: String,
        into session: inout DataGroupReadSession
    ) async throws {
        let progress = LockedValue(FileReadProgress(dataGroup: dgId))
        var attempts = 0
        while true {
            onProgress?(message)
            let failure: any Error
            do {
                let transport = session.transport
                let data = try await FileReadProgress.$current.withValue(progress) {
                    try await reader.readDataGroup(dgId, transport: transport)
                }
                try await session.read(dgId) { data }
                logSuccess(dgId, data: data, commands: progress.withLock { $0.commandCount })
                return
            } catch {
                failure = error
            }

            logFailure(dgId, failure, progress: progress.withLock { $0 })
            guard await isRecoverable(failure, progress: progress, session: session) else {
                if isSessionTerminating(failure) {
                    try stop(after: failure, in: &session)
                    await session.recordFailure(failure, for: dgId, endsSecureMessaging: true)
                } else {
                    try await session.read(dgId) { throw failure }
                }
                return
            }

            // The same command would break at the same place. A long `B0` only failed because the
            // refused `B1` before it had ended the session, so it gets its first real try.
            progress.withLock { if $0.totalLength != nil, !$0.usesLongB0 { _ = $0.changeReadCommand() } }
            var isConnected = false
            while !isConnected, attempts < Self.maxPerFile, remaining > 0 {
                attempts += 1
                isConnected = try await reconnect(&session, progress: progress)
            }
            guard isConnected else {
                if dgId == .dg1 { throw failure }
                NFCLog.error("\(dgId.name): given up after \(attempts) reconnections", source: "Passport")
                if loss == nil, isLoss(failure) { loss = failure }
                await session.recordFailure(failure, for: dgId, endsSecureMessaging: true)
                return
            }
        }
    }

    /// Connect again when an earlier file or command ended secure messaging, so that what comes
    /// next still has a chance.
    mutating func reconnectIfEnded(_ session: inout DataGroupReadSession) async throws {
        guard session.secureMessagingEnded != nil else { return }
        _ = try await reconnect(&session, progress: nil)
    }

    /// Whether `error` means that the tag or the reader session was lost, or that the read was
    /// cancelled, and not that the chip refused something.
    func isLoss(_ error: any Error) -> Bool {
        // CoreNFC 102 is mapped to `invalidResponse`.
        if reader.transport is any ReconnectableTransport, case NFCError.invalidResponse = error { return true }
        return isSessionTerminating(error)
    }

    /// Send nothing more after `error`, a loss, and keep what was read so far.
    ///
    /// - Throws: `error` when it is a cancel or the transport is not a ``ReconnectableTransport``.
    mutating func stop(after error: any Error, in session: inout DataGroupReadSession) throws {
        guard reader.transport is any ReconnectableTransport, !error.isNFCCancellation else { throw error }
        NFCLog.error("Reading ended early: \(error.localizedDescription), \(elapsed)", source: "Passport")
        loss = error
        remaining = 0
        session.markSecureMessagingEnded(error.localizedDescription)
    }

    /// Whether `failure` ended secure messaging or lost the tag while the reader session may
    /// still be alive.
    private func isRecoverable(
        _ failure: any Error,
        progress: LockedValue<FileReadProgress>,
        session: DataGroupReadSession
    ) async -> Bool {
        guard reader.transport is any ReconnectableTransport else { return false }
        if isMissingTagResponse(failure) { return true }
        if isSessionTerminating(failure) { return false }
        // An unprotected status word in the middle of a file that was readable until then:
        // the chip has dropped its keys (ICAO 9303-11 §9.8).
        if case NFCError.unexpectedStatusWord = failure, progress.withLock({ $0.totalLength != nil }) { return true }
        return await session.transport.isSessionEnded
    }

    /// Connect to the tag again and put a new secure messaging session into `session`.
    /// Returns `false` when that did not work.
    private mutating func reconnect(
        _ session: inout DataGroupReadSession,
        progress: LockedValue<FileReadProgress>?
    ) async throws -> Bool {
        guard remaining > 0, let transport = reader.transport as? any ReconnectableTransport else { return false }
        remaining -= 1
        NFCLog.info("Connecting to the chip again, \(remaining) more possible, \(elapsed)", source: "Passport")
        onProgress?(
            hasJustFailed
                ? String(localized: "Hold your iPhone near the same passport to continue.", bundle: .module)
                : String(localized: "Reconnecting. Keep your iPhone still.", bundle: .module)
        )
        hasJustFailed = true
        do {
            try await transport.reconnect()
            let secured = try await reader.repeatChipAccess(mrzKey: mrzKey, paceInfo: paceInfo)
            if let known = [.sod, .dg1, .com].first(where: { session.rawDataGroups[$0] != nil }) {
                guard try await reader.readDataGroup(known, transport: secured) == session.rawDataGroups[known] else {
                    throw NFCError.secureMessagingError("another chip answered after reconnecting")
                }
            } else {
                // Nothing to compare the chip with, so nothing read before may be kept.
                progress?.withLock { $0.data = Data(); $0.totalLength = nil }
            }
            session.continueReading(over: secured)
            hasJustFailed = false
            loss = nil
            NFCLog.info("Connected to the same chip again, \(elapsed)", source: "Passport")
            return true
        } catch {
            if error.isNFCCancellation { throw error }
            NFCLog.error("Connecting again failed: \(error.localizedDescription), \(elapsed)", source: "Passport")
            if isLoss(error) { loss = error }
            // The reader session is over; what was read so far is kept.
            if isSessionTerminating(error), !isMissingTagResponse(error) { remaining = 0 }
            return false
        }
    }

    // MARK: - Log

    private var elapsed: String {
        String(format: "%.1f s after start", ProcessInfo.processInfo.systemUptime - startedAt)
    }

    private func logSuccess(_ dgId: DataGroupId, data: Data, commands: Int) {
        NFCLog.info("\(dgId.name): \(data.count) bytes, \(commands) READ BINARY, \(elapsed)", source: "Passport")
        guard dgId == .dg2 else { return }
        if let image = try? DG2Parser.parse(data), let format = DG2Parser.formatName(of: image) {
            NFCLog.info("DG2 image: \(format), \(image.count) bytes", source: "Passport")
        } else {
            NFCLog.error("DG2 image: no known image format in \(data.count) bytes", source: "Passport")
        }
    }

    private func logFailure(_ dgId: DataGroupId, _ failure: any Error, progress: FileReadProgress) {
        if case NFCError.dataGroupNotAvailable = failure {
            NFCLog.info("\(dgId.name): \(failure.localizedDescription), \(elapsed)", source: "Passport")
            return
        }
        NFCLog.error(
            "\(dgId.name): stopped at offset \(progress.data.count) of \(progress.totalLength.map(String.init) ?? "?"), "
                + "\(progress.pieceSize)-byte pieces, \(progress.commandCount) READ BINARY, \(elapsed): "
                + failure.localizedDescription,
            source: "Passport"
        )
    }
}
