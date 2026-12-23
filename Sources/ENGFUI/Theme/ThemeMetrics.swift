import CoreGraphics

public extension Theme {
    enum Spacing {
        private static let grid: CGFloat = 4

        public static let xxs: CGFloat = grid / 2
        public static let xs: CGFloat = grid
        public static let s: CGFloat = grid * 2
        public static let m: CGFloat = grid * 3
        public static let l: CGFloat = grid * 4
        public static let xl: CGFloat = grid * 6
        public static let xxl: CGFloat = grid * 8
        public static let screen: CGFloat = l
        public static let row: CGFloat = 6
        public static let line: CGFloat = 1
        public static let listRow: CGFloat = 3
        public static let chipY: CGFloat = 3
        public static let tagX: CGFloat = 6
        public static let badgeX: CGFloat = 5
        public static let badgeY: CGFloat = 1
        public static let mark: CGFloat = 5
        public static let panel: CGFloat = 10
        public static let floating: CGFloat = 10
        public static let sheet: CGFloat = 20
    }

    enum Radius {
        public static let small: CGFloat = 8
        public static let stat: CGFloat = 10
        public static let control: CGFloat = 10
        public static let inset: CGFloat = 12
        public static let card: CGFloat = 14
        public static let panel: CGFloat = 16
        public static let floating: CGFloat = 22
        public static let tile: CGFloat = 0.24
    }
}
