import SwiftUI

public extension Theme {
    enum Popover {
        static let maxHeight: CGFloat = 460
    }

    enum Sheet {
        public static let compact: CGFloat = 440
        public static let medium: CGFloat = 560
        public static let wide: CGFloat = 640
        public static let extraWide: CGFloat = 780
        static let maxHeight: CGFloat = 640
        static let listMinHeight: CGFloat = 320
    }
}

extension View {
    func sheetFrame(width: CGFloat) -> some View {
        heightOfContent(width: width, maxHeight: Theme.Sheet.maxHeight)
    }

    private func heightOfContent(width: CGFloat, maxHeight: CGFloat) -> some View {
        frame(width: width).frame(maxHeight: maxHeight).fixedSize(horizontal: false, vertical: true)
    }

    func popoverFrame(width: CGFloat, maxHeight: CGFloat = Theme.Popover.maxHeight) -> some View {
        heightOfContent(width: width, maxHeight: maxHeight)
    }

    func listSheetFrame(width: CGFloat, idealHeight: CGFloat) -> some View {
        frame(minWidth: width, idealWidth: width, minHeight: Theme.Sheet.listMinHeight, idealHeight: idealHeight)
    }
}
