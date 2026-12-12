import CoreGraphics

public enum GraphLabels {
    public static let offset: CGFloat = 9
    private static let maxLength = 26
    private static let characterWidth: CGFloat = 5.8
    private static let height: CGFloat = 13

    public static func truncated(_ text: String) -> String {
        text.count > maxLength ? String(text.prefix(maxLength - 2)) + "…" : text
    }

    public static func box(_ text: String, below point: CGPoint) -> CGRect {
        let width = CGFloat(text.count) * characterWidth
        return CGRect(x: point.x - width / 2, y: point.y + offset - height / 2, width: width, height: height)
    }

    public static func fitting(_ labels: [(id: String, box: CGRect)]) -> Set<String> {
        var taken: [CGRect] = []
        var kept: Set<String> = []
        for label in labels where !taken.contains(where: { $0.intersects(label.box) }) {
            taken.append(label.box)
            kept.insert(label.id)
        }
        return kept
    }
}
