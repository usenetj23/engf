import Foundation

public enum ModelReply {
    public static func json(in text: String) -> Any? {
        ForeignAnswer.writtenJSON.read(Data(text.utf8)) { $0.text() }.flatMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) }
    }
}
