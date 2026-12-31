import SwiftUI
import ENGFCore

struct MCPHintsSection: View {
    let hints: [MCPHint]

    var body: some View {
        if !hints.isEmpty {
            Section(tr("Worth Knowing")) {
                ForEach(hints) { hint in
                    Label(shown(hint.text), systemImage: Self.symbol(hint.kind)).textSelection(.enabled)
                }
            }
        }
    }

    static func symbol(_ kind: MCPHint.Kind) -> String {
        switch kind {
        case .package, .image: "shippingbox"
        case .plainHTTP, .plainHTTPLocal: "lock.open"
        case .keyInEnvironment, .keyInHeader, .keyInArgument, .keyInArgumentAt, .keyInAddress, .keyInField: "key"
        case .wholeDisk: "internaldrive"
        case .wholeHome: "house"
        }
    }
}
