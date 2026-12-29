import Vision

/// Image in, lines of text out. Works on the device and keeps nothing.
nonisolated enum MRZTextRecognizer {
    static let wholeImage = CGRect(x: 0, y: 0, width: 1, height: 1)

    /// The lines of text in `region`, in Vision's normalised coordinates, of an upright image.
    static func lines(
        in image: VNImageRequestHandler,
        level: VNRequestTextRecognitionLevel,
        region: CGRect = wholeImage
    ) -> [String] {
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = level
        request.recognitionLanguages = ["en-US"]
        // Correction looks for words; an MRZ has none, and it shortens runs of fillers.
        request.usesLanguageCorrection = false
        request.regionOfInterest = region
        // A frame that fails is a frame without text. The next one follows.
        try? image.perform([request])
        return (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }
    }

    /// The part of an image that a view of `viewSize` filled with it shows.
    static func visibleRegion(of imageSize: CGSize, in viewSize: CGSize) -> CGRect {
        guard imageSize.width > 0, imageSize.height > 0, viewSize.width > 0, viewSize.height > 0 else { return wholeImage }
        let scale = max(viewSize.width / imageSize.width, viewSize.height / imageSize.height)
        let width = min(1, viewSize.width / (imageSize.width * scale))
        let height = min(1, viewSize.height / (imageSize.height * scale))
        return CGRect(x: (1 - width) / 2, y: (1 - height) / 2, width: width, height: height)
    }
}

/// Reads frame after frame until two readings in a row agree.
///
/// Frames alternate between Vision's two recognisers. The fast one counts fillers best
/// and tells O from 0; the accurate one copes with blur, glare and text on its side. One
/// of the two readings must be accurate: the fast one alone may repeat a mistake that
/// check digits cannot show (6 for G).
nonisolated struct MRZFrameReader {
    private var level = VNRequestTextRecognitionLevel.fast
    private var previous: (fields: MRZFields, level: VNRequestTextRecognitionLevel)?

    /// The fields once they are certain. Frames without a complete MRZ do not count.
    mutating func read(_ image: VNImageRequestHandler, region: CGRect = MRZTextRecognizer.wholeImage) -> MRZFields? {
        let level = level
        self.level = level == .fast ? .accurate : .fast
        guard let fields = MRZTextParser.fields(in: MRZTextRecognizer.lines(in: image, level: level, region: region)) else { return nil }
        defer { previous = (fields, level) }
        guard let previous, previous.fields == fields else { return nil }
        return level == .accurate || previous.level == .accurate ? fields : nil
    }
}
