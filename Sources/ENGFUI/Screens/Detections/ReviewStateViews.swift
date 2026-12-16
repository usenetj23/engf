import SwiftUI
import ENGFCore

struct ReviewStatePicker: View {
    @Environment(AppModel.self) private var model
    private let finding: SecurityAlert?
    private let incident: Incident?

    init(finding: SecurityAlert) { self.finding = finding; incident = nil }
    init(incident: Incident) { finding = nil; self.incident = incident }

    var body: some View {
        Picker("State", selection: selection) {
            ForEach(ReviewState.allCases) { state in
                Text(state == .reviewed && recurred ? "Reviewed, recurred" : state.title).tag(state)
            }
        }
        .pickerStyle(.menu)
        .fixedSize()
        .help("Open, Reviewed or Resolved. A resolved finding that happens again is open again; a reviewed one stays reviewed and shows that it recurred")
    }

    private var recurred: Bool {
        if let finding { return model.findingReviews.hasRecurred(finding) }
        if let incident { return model.findingReviews.hasRecurred(incident) }
        return false
    }

    private var selection: Binding<ReviewState> {
        Binding(get: {
            if let finding { return model.reviewState(of: finding) }
            if let incident { return model.reviewState(of: incident) }
            return .open
        }, set: { state in
            if let finding { model.setReviewState(state, for: [finding]) }
            if let incident { model.setReviewState(state, for: [incident]) }
        })
    }
}

struct ReviewStateMenu: View {
    let set: (ReviewState) -> Void

    var body: some View {
        Menu("State") {
            ForEach(ReviewState.allCases) { state in
                Button(state.title) { set(state) }
            }
        }
    }
}
