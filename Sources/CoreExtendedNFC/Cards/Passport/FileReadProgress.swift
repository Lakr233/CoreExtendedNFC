import Foundation

/// How far one data group was read, so that reading can go on where it stopped after the
/// chip was connected again.
struct FileReadProgress: Sendable {
    /// Bytes asked for with one READ BINARY: the normal size, then smaller ones.
    ///
    /// The same chip tends to break at the same place, so repeating the same command does not
    /// help. With secure messaging the replies are 188, 123 and 91 bytes long (3DES) or 196,
    /// 131 and 99 bytes (AES), so the smaller sizes need about half the field time or less.
    static let pieceSizes = [PassportConstants.maxReadLength, 96, 64]

    /// Largest offset READ BINARY `B0` can address (15 bits, ISO/IEC 7816-4 §11.2.3).
    static let maxShortOffset = 0x7FFF

    /// The progress of the data group `PassportReader.readPassport` is reading. A task local,
    /// so that the signatures of the overridable read methods stay as they are.
    @TaskLocal static var current: LockedValue<FileReadProgress>?

    let dataGroup: DataGroupId?
    /// The bytes read so far, without gaps from offset 0.
    var data = Data()
    /// Size of the file according to its TLV header, once that was read.
    var totalLength: Int?
    var pieceSize = pieceSizes[0]
    var commandCount = 0
    /// The chip refused `B1`, so the bytes past 32 KB are read with one long `B0`.
    var usesLongB0 = false
    private var hasTriedLongB0 = false
    /// Set by `readDataGroup` right before it reads the file, so that no other file that a
    /// subclass reads on the way is mixed with this one.
    var isSelected = false

    init(dataGroup: DataGroupId? = nil) {
        self.dataGroup = dataGroup
    }

    /// The progress to continue: the current data group's when it was just selected, else a new one.
    static func take() -> LockedValue<FileReadProgress> {
        let isSelected = current?.withLock { progress in
            defer { progress.isSelected = false }
            return progress.isSelected
        }
        guard isSelected == true, let current else { return LockedValue(FileReadProgress()) }
        return current
    }

    /// Bytes to ask for next. A read that starts below 32 KB also ends there: some chips
    /// refuse a `B0` that runs past the largest offset it can address.
    func nextPieceLength(remaining: Int) -> Int {
        let length = min(pieceSize, remaining)
        return data.count > Self.maxShortOffset ? length : min(length, Self.maxShortOffset + 1 - data.count)
    }

    /// Change how the bytes at the current offset are asked for, because the last command
    /// failed there. `false` when there is no other way left.
    ///
    /// That is a smaller piece. Only the first `B1` of a file, which the chip may not know at
    /// all, is replaced by one `B0` with a long Le before smaller `B1` reads are tried.
    mutating func changeReadCommand() -> Bool {
        if data.count == Self.maxShortOffset + 1, !hasTriedLongB0 {
            hasTriedLongB0 = true
            usesLongB0 = true
            return true
        }
        usesLongB0 = false
        guard let smaller = Self.pieceSizes.first(where: { $0 < pieceSize }) else { return false }
        pieceSize = smaller
        return true
    }
}
