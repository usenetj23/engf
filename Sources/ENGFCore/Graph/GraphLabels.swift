public enum GraphLabels {
    public static func truncated(_ text: String, to length: Int = 26) -> String {
        text.count > length ? String(text.prefix(max(1, length - 2))) + "…" : text
    }
}
