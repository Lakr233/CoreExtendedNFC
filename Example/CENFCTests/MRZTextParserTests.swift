@testable import CENFC
import CoreExtendedNFC
import Foundation
import Testing

/// Finding a machine-readable zone in recognised text.
///
/// ## References
/// - ICAO Doc 9303 Parts 4 (TD3), 5 (TD1) and 6 (TD2): the specimens
struct MRZTextParserTests {
    private static let passport = [
        "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
        "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
    ]

    // MARK: - Documents

    @Test(arguments: [
        (passport, "L898902C3"),
        (["I<UTOD231458907<<<<<<<<<<<<<<<", "7408122F1204159UTO<<<<<<<<<<<6", "ERIKSSON<<ANNA<MARIA<<<<<<<<<<"], "D23145890"),
        (["I<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<", "D231458907UTO7408122F1204159<<<<<<<6"], "D23145890"),
        // A number of more than nine characters goes on in the optional data.
        (["I<UTOD23145890<7349<XYZ<<<<<<<", "7408122F1204159UTO<<<<<<<<<<<4", "ERIKSSON<<ANNA<MARIA<<<<<<<<<<"], "D23145890734"),
    ])
    func `The ICAO specimens are read`(lines: [String], number: String) throws {
        let fields = try #require(MRZTextParser.fields(in: lines))
        #expect(describe(fields) == "\(number) 740812 120415")
    }

    @Test
    func `Line order and other text on the page do not matter`() {
        let page = ["PASSPORT", "Passport No. L898902C3", Self.passport[1], "12 AUG 1974", "", Self.passport[0], "<<<<<<"]
        #expect(read(page) == "L898902C3 740812 120415")
    }

    @Test
    func `One line alone is not enough`() {
        #expect(read([Self.passport[0]]) == nil)
        #expect(read([Self.passport[1]]) == nil)
        #expect(read(["ANNA MARIA ERIKSSON", Self.passport[1]]) == nil)
    }

    @Test
    func `Two different documents in one picture give nothing`() {
        #expect(read(Self.passport + makePassport(number: "123456789")) == nil)
        #expect(read(Self.passport + Self.passport) == "L898902C3 740812 120415")
    }

    // MARK: - Misread characters

    @Test
    func `Any digit misread as another digit is refused`() {
        let line = Array(Self.passport[1])
        for (index, character) in line.enumerated() where character.isNumber {
            for digit in "0123456789" where digit != character {
                var misread = line
                misread[index] = digit
                #expect(read([Self.passport[0], String(misread)]) == nil, "\(String(misread))")
            }
        }
    }

    @Test
    func `A line of the wrong length is refused`() {
        let line = Self.passport[1]
        #expect(read([Self.passport[0], String(line.dropLast())]) == nil)
        #expect(read([Self.passport[0], line + "0"]) == nil)
        #expect(read([Self.passport[0], line.replacingOccurrences(of: "<<<<<", with: "<<<<")]) == nil)
    }

    @Test
    func `Look-alikes are corrected where only a digit or only a letter fits`() {
        #expect(read([
            "P<UT0ER1KSS0N<<ANNA<MAR1A<<<<<<<<<<<<<<<<<<<",
            "L898902C36UT0740BI22F12O4IS9ZE184226B<<<<<1o",
        ]) == "L898902C3 740812 120415")
    }

    @Test
    func `Look-alikes in the document number are refused, not corrected`() {
        #expect(read([Self.passport[0], "L8989O2C36UTO7408122F1204159ZE184226B<<<<<10"]) == nil)
        #expect(read([Self.passport[0], "l898902C36UTO7408122F1204159ZE184226B<<<<<10"]) == nil)
    }

    /// Zeros get read as the letter O, and here two of them leave the check digit right.
    @Test
    func `A document number with a second likely reading is refused`() {
        #expect(MRZKeyGenerator.checkDigit("X0T0N1R5Z") == MRZKeyGenerator.checkDigit("XOTON1R5Z"))
        #expect(read(makePassport(number: "XOTON1R5Z")) == nil)
        #expect(read(makePassport(number: "X0T0N1R5Z")) == "X0T0N1R5Z 740812 320415")
        // The K may be a filler, which counts the same.
        #expect(read(makePassport(number: "AB123456K")) == nil)
    }

    @Test
    func `Fillers are recognised whatever they look like`() {
        #expect(read([
            "P<UTOERIKSSON<<ANNA<MARIA<<<KK<<<<<<c<<<<<<<",
            "L898902C36UTO7408122F1204159ZE184226B≪<K<10",
        ]) == "L898902C3 740812 120415")
        #expect(read([
            "P<UTOERIKSSON«ANNA<MARIA‹‹‹‹‹‹‹‹‹‹‹‹‹‹‹‹‹‹‹",
            "L898902C3 6UTO 7408122F 1204159 ZE184226B <<<<< 10",
        ]) == "L898902C3 740812 120415")
    }

    /// Recognition loses count of them, and names are not used.
    @Test
    func `The fillers after a name need not be complete`() {
        for line in ["P<UTOERIKSSON<<ANNA<MARIA<<<<<<", "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<<<<<<<"] {
            #expect(read([line, Self.passport[1]]) == "L898902C3 740812 120415")
        }
    }

    @Test(arguments: ["AB1234567", "1234567", "AB<12345", "C01X00T47"])
    func `The fields unlock the chip with the characters printed in the document`(number: String) throws {
        let lines = makePassport(number: number)
        let fields = try #require(MRZTextParser.fields(in: lines))
        #expect(fields.documentNumber == number)

        let line = Array(lines[1])
        let key = MRZKeyGenerator.computeMRZKey(
            documentNumber: PassportMRZInputViewController.mrzDocumentNumber(fields.documentNumber),
            dateOfBirth: PassportMRZInputViewController.mrzDate(fields.dateOfBirth),
            dateOfExpiry: PassportMRZInputViewController.mrzDate(fields.dateOfExpiry)
        )
        #expect(key == String(line[0 ..< 10] + line[13 ..< 20] + line[21 ..< 28]))
    }

    @Test
    func `The check digit of empty optional data may be a filler`() {
        #expect(read(makePassport(optionalCheckDigit: "0")) != nil)
        #expect(read(makePassport(optionalCheckDigit: "<")) != nil)
        #expect(read(makePassport(optionalCheckDigit: "1")) == nil)
        #expect(read(makePassport(optionalData: "ZE184226B", optionalCheckDigit: "<")) == nil)
    }

    // MARK: - Dates

    @Test
    func `A birth is never in the future and an expiry always in this century`() throws {
        let zone = try #require(TimeZone(identifier: "UTC"))
        let today = Date(timeIntervalSince1970: 1_798_502_400) // December 29, 2026
        func years(birth: String, expiry: String) throws -> [Int] {
            let lines = makePassport(dateOfBirth: birth, dateOfExpiry: expiry)
            let fields = try #require(MRZTextParser.fields(in: lines, today: today, timeZone: zone))
            var calendar = Calendar(identifier: .gregorian)
            calendar.timeZone = zone
            return [fields.dateOfBirth, fields.dateOfExpiry].map { calendar.component(.year, from: $0) }
        }
        #expect(try years(birth: "261229", expiry: "361228") == [2026, 2036])
        #expect(try years(birth: "261230", expiry: "991231") == [1926, 2099])
        #expect(try years(birth: "000229", expiry: "280229") == [2000, 2028])
    }

    @Test(arguments: ["750229", "740832", "741312", "740012"])
    func `A day that does not exist is refused`(date: String) {
        #expect(read(makePassport(dateOfBirth: date)) == nil)
        #expect(read(makePassport(dateOfExpiry: date)) == nil)
    }

    /// Cairo and São Paulo have had days without a midnight, and Apia one that never was.
    @Test(arguments: ["Pacific/Apia", "Asia/Shanghai", "UTC", "Africa/Cairo", "America/Sao_Paulo", "America/Los_Angeles"])
    func `Every day comes back as printed in any time zone`(identifier: String) throws {
        let zone = try #require(TimeZone(identifier: identifier))
        for month in 1 ... 12 {
            for day in 1 ... 28 {
                let birth = String(format: "17%02d%02d", month, day)
                let expiry = String(format: "35%02d%02d", month, day)
                let lines = makePassport(dateOfBirth: birth, dateOfExpiry: expiry)
                let fields = try #require(MRZTextParser.fields(in: lines, timeZone: zone))
                #expect(PassportMRZInputViewController.mrzDate(fields.dateOfBirth, timeZone: zone) == birth)
                #expect(PassportMRZInputViewController.mrzDate(fields.dateOfExpiry, timeZone: zone) == expiry)
            }
        }
    }

    // MARK: - Helpers

    private func describe(_ fields: MRZFields) -> String {
        [
            fields.documentNumber,
            PassportMRZInputViewController.mrzDate(fields.dateOfBirth),
            PassportMRZInputViewController.mrzDate(fields.dateOfExpiry),
        ].joined(separator: " ")
    }

    private func read(_ lines: [String]) -> String? {
        MRZTextParser.fields(in: lines).map(describe)
    }
}

/// The two lines of a TD3 passport with the right check digits.
func makePassport(
    number: String = "L898902C3",
    dateOfBirth: String = "740812",
    dateOfExpiry: String = "320415",
    optionalData: String = "",
    optionalCheckDigit: Character? = nil
) -> [String] {
    func checked(_ field: String) -> String {
        field + String(MRZKeyGenerator.checkDigit(field))
    }
    let number = checked(number.padding(toLength: 9, withPad: "<", startingAt: 0))
    let birth = checked(dateOfBirth), expiry = checked(dateOfExpiry)
    let paddedData = optionalData.padding(toLength: 14, withPad: "<", startingAt: 0)
    let data = optionalCheckDigit.map { paddedData + String($0) } ?? checked(paddedData)
    let composite = MRZKeyGenerator.checkDigit(number + birth + expiry + data)
    return [
        "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
        "\(number)UTO\(birth)F\(expiry)\(data)\(composite)",
    ]
}
