public enum FileAct: Sendable {
    case read, copy, link, move
}

public struct FileEvent<File> {
    public var act: FileAct
    public var file: File
    public var replaced: File?

    public init(_ act: FileAct, _ file: File, replaced: File? = nil) { self.act = act; self.file = file; self.replaced = replaced }

    public func map<Other>(_ transform: (File) -> Other) -> FileEvent<Other> { .init(act, transform(file), replaced: replaced.map(transform)) }
}
