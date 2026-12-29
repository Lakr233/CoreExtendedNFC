import Foundation

/// Parser for DG2 (Face Image).
///
/// TLV wrapper tag: 0x75
/// Contains facial biometric data per ISO/IEC 19794-5 or ISO/IEC 39794-5.
///
/// Structure (simplified):
/// ```
/// 75 <len>
///   7F61 <len>                          Biometric Info Group Template
///     02 <len> <count>                  Number of instances
///     7F60 <len>                        Biometric Info Template
///       A1 <len>                        Biometric Header Template
///         ...                           Header fields
///       5F2E or 7F2E <len> <image>      Biometric data (JPEG/JPEG2000)
/// ```
///
/// `7F2E` is constructed: it holds another `5F2E`, or the ISO/IEC 39794-5 face image data
/// block (`A1`) with the image in an OCTET STRING several levels down.
public enum DG2Parser {
    /// Extract the face image data (JPEG or JPEG2000 bytes) from DG2.
    ///
    /// The TLV levels are walked as slices of `data`, so nesting does not copy the
    /// (possibly multi-megabyte) payload once per level; only the extracted image is
    /// copied.
    public static func parse(_ data: Data) throws -> Data {
        let headers = try ASN1Parser.parseTLVHeaders(data)

        // Find outermost DG2 wrapper (0x75)
        guard let dg2Header = headers.first(where: { $0.tag == 0x75 }) else {
            throw NFCError.dataGroupParseFailed("DG2: missing 0x75 wrapper tag")
        }

        // Find biometric data within the hierarchy
        // Search recursively for tag 0x5F2E (primitive) or 0x7F2E (constructed). When a TLV
        // level cannot be parsed, an image that can be recognized is still taken.
        let content = data[dg2Header.valueRange]
        if let imageData = findBiometricData(in: content, depth: 0) ?? knownImage(in: content) {
            guard !imageData.isEmpty else {
                throw NFCError.dataGroupParseFailed("DG2: biometric data object is empty")
            }
            return imageData
        }

        throw NFCError.dataGroupParseFailed("DG2: could not find biometric image data (0x5F2E/0x7F2E)")
    }

    /// Maximum TLV nesting depth searched for biometric data, counted from the content
    /// of the `75` wrapper. ICAO 9303-10 §4.7.2 nests the biometric data block three
    /// levels deep (`7F61` → `7F60` → `5F2E`/`7F2E`, depth 2); the cap leaves room for
    /// wrappers such as ISO/IEC 39794-5 data and bounds work on hostile chip data.
    public static let maxSearchDepth = 8

    /// Recursively search for biometric image data in DG2 TLV structure.
    ///
    /// Returns the first image in a known format. A DG2 can hold several faces, and a biometric
    /// data object without a known image is only returned when no other one has one.
    /// `data` may be a slice; nested levels are searched as slices of it.
    public static func findBiometricData(in data: Data, depth: Int) -> Data? {
        let objects = biometricDataObjects(in: data, depth: depth)
        for object in objects {
            let value = data[object.valueRange]
            if object.isConstructed, let image = innermostImage(in: value, depth: 0) { return image }
            if let image = knownImage(in: value) { return image }
        }
        return (objects.first { $0.length > 0 } ?? objects.first).map { extractImage(from: data[$0.valueRange]) }
    }

    /// The biometric data objects (`5F2E`, `7F2E`) in `data`, in file order.
    private static func biometricDataObjects(in data: Data, depth: Int) -> [TLVHeader] {
        guard depth < maxSearchDepth, let headers = try? ASN1Parser.parseTLVHeaders(data) else { return [] }
        return headers.flatMap { header in
            if header.tag == PassportConstants.DG2Tags.biometricData
                || header.tag == PassportConstants.DG2Tags.biometricDataConstructed
            {
                return [header]
            }
            return header.isConstructed ? biometricDataObjects(in: data[header.valueRange], depth: depth + 1) : []
        }
    }

    /// The image inside a constructed biometric data object, without the fields that follow it.
    private static func innermostImage(in data: Data, depth: Int) -> Data? {
        guard depth < maxSearchDepth, let headers = try? ASN1Parser.parseTLVHeaders(data) else { return nil }
        for header in headers {
            let value = data[header.valueRange]
            if let image = header.isConstructed ? innermostImage(in: value, depth: depth + 1) : knownImage(in: value) {
                return image
            }
        }
        return nil
    }

    /// Extract actual image bytes from biometric data.
    ///
    /// The biometric data begins with an ISO 19794-5 facial record header. The image starts at
    /// the first complete signature of a JPEG, a JP2 file or a raw JPEG 2000 codestream. Without
    /// one, everything from the first `FFD8` is returned, or all of `input`.
    ///
    /// `input` may be a slice; the result is a copy indexed from zero.
    public static func extractImage(from input: Data) -> Data {
        if let image = knownImage(in: input) { return image }
        return Data(input[(input.range(of: Data([0xFF, 0xD8]))?.lowerBound ?? input.startIndex)...])
    }

    /// Image formats ICAO 9303-10 §4.7.2 allows for the face, with the bytes they start with.
    /// The first four bytes of a JP2 file alone (`0000000C`) can also be part of a header.
    private static let signatures: [(name: String, bytes: Data)] = [
        ("JPEG", Data([0xFF, 0xD8, 0xFF])),
        ("JPEG 2000 (JP2)", Data([0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A, 0x87, 0x0A])),
        ("JPEG 2000 (codestream)", Data([0xFF, 0x4F, 0xFF, 0x51])),
    ]

    /// Name of the format `image` starts with, or `nil` for an unknown one.
    static func formatName(of image: Data) -> String? {
        signatures.first { image.starts(with: $0.bytes) }?.name
    }

    /// The image from the first complete signature on, or `nil` when `data` has none.
    private static func knownImage(in data: Data) -> Data? {
        let start = signatures.compactMap { data.range(of: $0.bytes)?.lowerBound }.min()
        return start.map { trimmingJP2(Data(data[$0...])) }
    }

    /// Cut off what follows the codestream box (`jp2c`) of a JP2 file, such as padding, which
    /// can keep the image from being decoded.
    ///
    /// The boxes before it are walked by their lengths (ISO/IEC 15444-1 Annex I.4). `image` is
    /// returned unchanged when they do not add up or the codestream box has no length.
    private static func trimmingJP2(_ image: Data) -> Data {
        var offset = 0
        while offset + 8 <= image.count {
            let length = image[offset ..< offset + 4].reduce(0) { $0 << 8 | Int($1) }
            guard length >= 8, length <= image.count - offset else { break }
            if image[offset + 4 ..< offset + 8] == Data("jp2c".utf8) {
                return Data(image[..<(offset + length)])
            }
            offset += length
        }
        return image
    }
}
