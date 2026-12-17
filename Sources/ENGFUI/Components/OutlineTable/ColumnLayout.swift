import SwiftUI

nonisolated struct ColumnLayout: Codable, Equatable {
    var order: [String] = []
    var widths: [String: Double] = [:]
    var shown: [String: Bool] = [:]

    init() {}

    init?(stored data: Data) {
        guard !data.isEmpty, let layout = try? JSONDecoder().decode(Self.self, from: data) else { return nil }
        self = layout
    }

    var stored: Data { (try? JSONEncoder().encode(self)) ?? Data() }

    init(swiftUI data: Data) {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return }
        func id(_ value: Any) -> String? {
            (((value as? [String: Any])?["base"] as? [String: Any])?["explicit"] as? [String: Any])?["_0"] as? String
        }
        order = (root["columnOrder"] as? [Any] ?? []).compactMap(id)
        let states = root["perColumnState"] as? [Any] ?? []
        for index in stride(from: 0, to: states.count - 1, by: 2) {
            guard let column = id(states[index]), let state = states[index + 1] as? [String: Any] else { continue }
            if let width = state["currentWidth"] as? Double, width > 0 { widths[column] = width }
            if let visibility = state["visibility"] as? [String: Any] {
                if visibility["visible"] != nil { shown[column] = true }
                if visibility["hidden"] != nil { shown[column] = false }
            }
        }
    }

    func arranged(_ columns: [String]) -> [String] {
        var result = order.filter(columns.contains)
        for (index, column) in columns.enumerated() where !result.contains(column) {
            let after = columns[..<index].last.flatMap { result.firstIndex(of: $0) }.map { $0 + 1 } ?? 0
            result.insert(column, at: after)
        }
        return result
    }
}

extension Binding where Value == Data {
    func columnLayout(former: String? = nil) -> Binding<ColumnLayout> {
        Binding<ColumnLayout>(get: {
            ColumnLayout(stored: wrappedValue) ?? former.flatMap(UserDefaults.standard.data(forKey:)).map(ColumnLayout.init(swiftUI:)) ?? ColumnLayout()
        }, set: { wrappedValue = $0.stored })
    }
}
