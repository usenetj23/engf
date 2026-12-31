import SwiftUI
import ENGFCore

struct MCPProblemsBar: View {
    let problems: [MCPSettingsProblem]
    private static let mostShown = 4

    var body: some View {
        if !problems.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                Divider()
                Group {
                    ForEach(problems.prefix(Self.mostShown)) { problem in
                        Label(problem.text, systemImage: "exclamationmark.triangle").lineLimit(2).textSelection(.enabled)
                    }
                    if problems.count > Self.mostShown { Text(tr("\(problems.count - Self.mostShown) more")) }
                }
                .padding(.horizontal, Theme.Spacing.m)
            }
            .padding(.bottom, Theme.Spacing.s)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.bar)
        }
    }
}
