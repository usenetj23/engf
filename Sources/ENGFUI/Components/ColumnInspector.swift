import SwiftUI

public struct InspectorWidth: Sendable {
    let min: CGFloat, ideal: CGFloat, max: CGFloat
    public init(min: CGFloat = 280, ideal: CGFloat = 300, max: CGFloat = 420) { self.min = min; self.ideal = ideal; self.max = max }
}

enum InspectorLayout {
    static func needsOwnSplit(_ version: OperatingSystemVersion) -> Bool { version.majorVersion == 27 && version.minorVersion == 0 }

    static var usesOwnSplit = needsOwnSplit(ProcessInfo.processInfo.operatingSystemVersion)
}

public extension View {
    func fixedColumnMinimum() -> some View {
        frame(minWidth: 0, maxWidth: .infinity, minHeight: 0, maxHeight: .infinity)
    }

    @ViewBuilder
    func columnInspector<Content: View>(isPresented: Binding<Bool>, width: InspectorWidth = InspectorWidth(),
                                        @ViewBuilder content: () -> Content) -> some View {
        if InspectorLayout.usesOwnSplit {
            HSplitView {
                fixedColumnMinimum().layoutPriority(1)
                if isPresented.wrappedValue {
                    content().frame(minWidth: width.min, idealWidth: width.ideal, maxWidth: width.max, minHeight: 0, maxHeight: .infinity)
                }
            }
        } else {
            fixedColumnMinimum()
                .inspector(isPresented: isPresented) {
                    content().fixedColumnMinimum().inspectorColumnWidth(min: width.min, ideal: width.ideal, max: width.max)
                }
        }
    }
}
