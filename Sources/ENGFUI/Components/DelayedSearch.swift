import SwiftUI

struct DelayedSearch: ViewModifier {
    let text: String
    @Binding var search: String
    private static let pause = Duration.milliseconds(200)

    func body(content: Content) -> some View {
        content
            .onAppear { search = text }
            .task(id: text) {
                guard text != search else { return }
                try? await Task.sleep(for: Self.pause)
                if !Task.isCancelled { search = text }
            }
    }
}
