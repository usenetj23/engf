import SwiftUI
import ENGFCore

public struct KeyValueRow<Value: View>: View {
    let key: String
    let value: Value

    public init(_ key: String, @ViewBuilder value: () -> Value) {
        self.key = key
        self.value = value()
    }

    public var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.m) {
            Text(key).foregroundStyle(.secondary)
            Spacer(minLength: Theme.Spacing.m)
            value.tabularNumbers().multilineTextAlignment(.trailing)
        }
        .font(.callout)
        .accessibilityElement(children: .combine)
    }
}

public extension KeyValueRow where Value == Text {
    init(_ key: String, _ value: String, mono: Bool = false) {
        self.init(key) { Text(value).font(mono ? .egMonoSmall : nil) }
    }
}

public struct PillSegmented<Value: Hashable>: View {
    @Binding var selection: Value
    let options: [(value: Value, label: String)]
    let accessibilityLabel: String

    public init(selection: Binding<Value>, options: [(Value, String)], accessibilityLabel: String) {
        _selection = selection
        self.options = options.map { (value: $0, label: $1) }
        self.accessibilityLabel = accessibilityLabel
    }

    public var body: some View {
        Picker(accessibilityLabel, selection: $selection) {
            ForEach(options, id: \.value) { option in Text(option.label).tag(option.value) }
        }
        .labelsHidden()
        .pickerStyle(.segmented)
        .fixedSize()
        .accessibilityLabel(accessibilityLabel)
    }
}

public struct EmptyState: View {
    let title: String
    let systemImage: String
    let message: String?

    public init(_ title: String, systemImage: String, message: String? = nil) {
        (self.title, self.systemImage, self.message) = (title, systemImage, message)
    }

    public var body: some View {
        ContentUnavailableView {
            Label(title, systemImage: systemImage)
        } description: {
            message.map { Text($0) }
        }
    }
}

public struct TagLabel: View {
    public enum Tone: Sendable { case neutral, warning, danger, success, info }

    let text: String
    let tone: Tone

    public init(_ text: String, tone: Tone = .neutral) {
        self.text = text
        self.tone = tone
    }

    var color: Color {
        switch tone {
        case .neutral: .secondary
        case .success: Theme.allowed
        case .info: Theme.information
        case .warning: Theme.attention
        case .danger: Theme.problem
        }
    }

    public var body: some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(color)
            .padding(.horizontal, Theme.Spacing.tagX)
            .padding(.vertical, Theme.Spacing.xxs)
            .background(color.opacity(0.14), in: Capsule())
    }
}

public struct CountryTag: View {
    @Environment(AppModel.self) private var model
    let code: String

    public init(_ code: String) { self.code = code }

    public var body: some View {
        flagOrCode
            .help(code)
            .accessibilityElement()
            .accessibilityLabel(tr("Country \(code)"))
    }

    @ViewBuilder private var flagOrCode: some View {
        if CountryFlagImage.exists(code, in: model) {
            CountryFlagImage(code: code, width: 20)
        } else {
            Text(code)
                .font(.caption2.weight(.semibold).monospaced())
                .padding(.horizontal, Theme.Spacing.badgeX)
                .padding(.vertical, Theme.Spacing.badgeY)
                .background(.quaternary, in: Capsule())
                .foregroundStyle(.secondary)
        }
    }
}

struct SecondaryActions<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        HStack(spacing: Theme.Spacing.l) { content }
            .controlSize(.small)
            .buttonStyle(.borderless)
    }
}
