import Foundation

struct StoredTemplate: Sendable {
    static let slot = "\u{1}"
    private let pieces: [String]

    init(_ text: String) { pieces = text.components(separatedBy: Self.slot) }

    func callAsFunction(_ values: String...) -> String {
        pieces.enumerated().reduce(into: "") { text, piece in
            text += piece.element
            if piece.offset < values.count, piece.offset < pieces.count - 1 { text += values[piece.offset] }
        }
    }
}
