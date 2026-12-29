import CoreExtendedNFC
import Foundation

/// The three fields of a machine-readable zone (MRZ) that unlock a chip.
nonisolated struct MRZFields: Equatable {
    /// As printed, without trailing fillers. A filler inside the number stays `<`.
    let documentNumber: String
    let dateOfBirth: Date
    let dateOfExpiry: Date
}

/// Finds the MRZ of a passport or ID card in recognised text.
///
/// Strict on purpose, because a wrong field is worse than none: every line of the
/// zone must be there at its exact length, every character must suit its position,
/// all check digits must be right, and the text must hold only one such document.
///
/// Letters and digits that look alike (O and 0) are corrected where a position takes
/// only one kind. The document number takes both, so it is never corrected: its one
/// check digit shows that something is wrong but not what, and one in ten wrong guesses
/// passes it. For a few pairs it never changes (G and 6, L and 1), so callers should
/// also wait until two frames agree.
///
/// Reference: ICAO Doc 9303 Parts 4 (TD3), 5 (TD1) and 6 (TD2), §4.2.2
nonisolated enum MRZTextParser {
    /// One MRZ size. Offsets count from the start of the first line.
    private struct Layout {
        /// What each position takes: `A` letter or filler, `N` digit, `C` digit or
        /// filler, `X` any of them.
        let lines: [String]
        /// The first characters of the document codes that carry these check digits.
        let documentCodes: String
        let number, optionalData, birth, expiry: Int
        /// What the composite check digit at the end of the second line covers.
        let composite: [Range<Int>]
    }

    private static let layouts = [
        // TD3: passports
        Layout(
            lines: [
                String(repeating: "A", count: 44),
                "XXXXXXXXXNAAANNNNNNNANNNNNNNXXXXXXXXXXXXXXCN",
            ],
            documentCodes: "P",
            number: 44, optionalData: 72, birth: 57, expiry: 65,
            composite: [44 ..< 54, 57 ..< 64, 65 ..< 87]
        ),
        // TD1: ID cards
        Layout(
            lines: [
                "AAAAAXXXXXXXXXCXXXXXXXXXXXXXXX",
                "NNNNNNNANNNNNNNAAAXXXXXXXXXXXN",
                String(repeating: "A", count: 30),
            ],
            documentCodes: "ACI",
            number: 5, optionalData: 15, birth: 30, expiry: 38,
            composite: [5 ..< 37, 38 ..< 45, 48 ..< 59]
        ),
        // TD2: ID cards
        Layout(
            lines: [
                String(repeating: "A", count: 36),
                "XXXXXXXXXCAAANNNNNNNANNNNNNNXXXXXXXN",
            ],
            documentCodes: "ACI",
            number: 36, optionalData: 64, birth: 49, expiry: 57,
            composite: [36 ..< 46, 49 ..< 56, 57 ..< 71]
        ),
    ]

    /// The fields of the only MRZ in `lines`, or `nil`. The lines may come in any
    /// order and among other text.
    ///
    /// The dates are at noon in `timeZone`, the one a date picker shows them in.
    static func fields(in lines: [String], today: Date = Date(), timeZone: TimeZone = .current) -> MRZFields? {
        let lines = lines.map(normalized)
        var found: [MRZFields] = []
        for layout in layouts {
            // Every way to take one recognised line for each line of the layout.
            var picks: [[(index: Int, text: String)]] = [[]]
            for template in layout.lines {
                let matches = lines.enumerated().compactMap { index, line in
                    fitted(line, to: template).map { (index: index, text: $0) }
                }
                picks = picks.flatMap { pick in
                    matches.filter { match in !pick.contains { $0.index == match.index } }.map { pick + [$0] }
                }
            }
            found += picks.compactMap {
                fields(in: $0.map(\.text).joined(), layout: layout, today: today, timeZone: timeZone)
            }
        }
        guard let first = found.first, found.allSatisfy({ $0 == first }) else { return nil }
        return first
    }

    // MARK: - Characters

    /// Removes spaces and writes everything recognition returns for the filler as `<`.
    private static func normalized(_ line: String) -> String {
        line.filter { !$0.isWhitespace }
            .replacingOccurrences(of: "[«≪]", with: "<<", options: .regularExpression)
            .replacingOccurrences(of: "[‹＜〈]", with: "<", options: .regularExpression)
            // A letter counts as a filler only between fillers, or after one at the end.
            .replacingOccurrences(of: "(?<=<[KkCc]{0,44})[KkCc](?=[KkCc]*(<|$))", with: "<", options: .regularExpression)
    }

    /// `line` with every character corrected to what its position takes, or `nil` when
    /// the length differs or a character does not suit its position.
    private static func fitted(_ line: String, to template: String) -> String? {
        var line = line
        // Recognition often loses count in the long run of fillers that ends a line of
        // names. Three in a row only occur there, so the rest of the line is known.
        if template.allSatisfy({ $0 == "A" }), let run = line.range(of: "<<<"), run.lowerBound > line.startIndex {
            line = line[..<run.lowerBound].padding(toLength: template.count, withPad: "<", startingAt: 0)
        }
        guard line.count == template.count else { return nil }
        var result = ""
        for (character, kind) in zip(line, template) {
            guard let fitted = fitted(character, to: kind) else { return nil }
            result.append(fitted)
        }
        return result
    }

    private static func fitted(_ character: Character, to kind: Character) -> Character? {
        guard character.isASCII else { return nil }
        // The MRZ has no lowercase, so a lowercase letter is a misread character. It
        // will do only where the position settles which one.
        let uppercase = Character(character.uppercased())
        let fitted = switch kind {
        case "A": lettersForDigits[uppercase] ?? uppercase
        case "N": digitsForLetters[uppercase] ?? uppercase
        case "C": "KC".contains(uppercase) ? "<" : digitsForLetters[uppercase] ?? uppercase
        default: character
        }
        let suits = switch fitted {
        case "<": kind != "N"
        case "0" ... "9": kind != "A"
        case "A" ... "Z": kind == "A" || kind == "X"
        default: false
        }
        return suits ? fitted : nil
    }

    private static let lettersForDigits: [Character: Character] = [
        "0": "O", "1": "I", "2": "Z", "5": "S", "6": "G", "8": "B",
    ]
    private static let digitsForLetters: [Character: Character] = [
        "O": "0", "Q": "0", "D": "0", "I": "1", "L": "1", "Z": "2", "S": "5", "G": "6", "B": "8",
    ]

    // MARK: - Check digits

    /// The fields of a zone whose characters all suit `layout`, when its check digits
    /// are right and its dates exist.
    private static func fields(in zone: String, layout: Layout, today: Date, timeZone: TimeZone) -> MRZFields? {
        guard let mrz = try? MRZData(mrzString: zone) else { return nil }
        let characters = Array(zone)
        // MRZData shows a filler inside the number as a space.
        let number = mrz.documentNumber.replacingOccurrences(of: " ", with: "<")
        guard !number.isEmpty, layout.documentCodes.contains(characters[0]) else { return nil }

        // The check digit follows the number: after its nine positions, or after the
        // rest of a longer number at the start of the optional data.
        let numberEnd = layout.number + 9
        let checked = number.count > 9
            ? characters[layout.number ..< numberEnd] + characters[layout.optionalData...].prefix(number.count - 8)
            : characters[layout.number ... numberEnd]
        // Comparing the whole key checks all three digits, and that the fields unlock
        // the chip with the characters printed in the document.
        let printedKey = checked + characters[layout.birth...].prefix(7) + characters[layout.expiry...].prefix(7)
        let key = MRZKeyGenerator.computeMRZKey(
            documentNumber: number,
            dateOfBirth: mrz.dateOfBirth,
            dateOfExpiry: mrz.dateOfExpiry
        )
        let composite = String(layout.composite.flatMap { characters[$0] })
        let compositeCheckDigit = characters[layout.lines[0].count + layout.lines[1].count - 1]
        guard key == String(printedKey),
              MRZKeyGenerator.checkDigit(composite) == compositeCheckDigit,
              isUnambiguous(number)
        else { return nil }

        // Only a passport's optional data has its own check digit. It may be a filler
        // when there is no data.
        if mrz.format == .td3 {
            let optionalData = String(characters[72 ..< 86])
            let isEmpty = optionalData.allSatisfy { $0 == "<" }
            guard characters[86] == MRZKeyGenerator.checkDigit(optionalData) || (isEmpty && characters[86] == "<") else { return nil }
        }

        guard let dateOfBirth = date(mrz.dateOfBirth, centuries: [2000, 1900], latest: today, timeZone: timeZone),
              let dateOfExpiry = date(mrz.dateOfExpiry, centuries: [2000], latest: .distantFuture, timeZone: timeZone)
        else { return nil }
        return MRZFields(documentNumber: number, dateOfBirth: dateOfBirth, dateOfExpiry: dateOfExpiry)
    }

    /// Whether no other likely reading of `number` has the same check digit.
    ///
    /// Digits do get read as letters, usually all alike in one number, and two such
    /// mistakes can cancel out: X0T0 and XOTO have the same check digit. A last K may be
    /// a filler, which never changes it.
    private static func isUnambiguous(_ number: String) -> Bool {
        var readings = [""]
        for (index, character) in number.enumerated() {
            var options = String(character)
            // G and L would always be ambiguous.
            if let digit = digitsForLetters[character], !"GL".contains(character) {
                options.append(digit)
            } else if character == "K", index == number.count - 1 {
                options.append("<")
            }
            readings = readings.flatMap { reading in options.map { reading + String($0) } }
            // More than nine doubtful letters always include some that cancel out.
            guard readings.count <= 512 else { return false }
        }
        let checkDigit = MRZKeyGenerator.checkDigit(number)
        return readings.count { MRZKeyGenerator.checkDigit($0) == checkDigit } == 1
    }

    /// Noon on the day `field` (`YYMMDD`) names in the first of `centuries` where it
    /// exists and is not after `latest`.
    ///
    /// Always Gregorian. Noon, because some time zones have days without a midnight.
    private static func date(_ field: String, centuries: [Int], latest: Date, timeZone: TimeZone) -> Date? {
        guard let value = Int(field) else { return nil }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = timeZone
        for century in centuries {
            let day = DateComponents(year: century + value / 10000, month: value / 100 % 100, day: value % 100, hour: 12)
            // Foundation moves days that do not exist, such as February 30, to another one.
            if let date = calendar.date(from: day),
               calendar.component(.month, from: date) == day.month,
               calendar.component(.day, from: date) == day.day,
               calendar.startOfDay(for: date) <= latest
            {
                return date
            }
        }
        return nil
    }
}
