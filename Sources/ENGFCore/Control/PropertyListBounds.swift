import Foundation

struct PropertyListBounds {
    var values: Int
    var bytes: Int
    var depth: Int

    func after(_ value: Any) -> PropertyListBounds? {
        var left = self
        return left.take(value, depth: 0) ? left : nil
    }

    private mutating func take(_ value: Any, depth level: Int) -> Bool {
        values -= 1
        guard values >= 0, level <= depth else { return false }
        switch value {
        case let text as NSString: return count(text)
        case let data as NSData: return spend(data.length)
        case let list as NSArray:
            guard list.count <= values else { return false }
            for item in list where !take(item, depth: level + 1) { return false }
        case let dictionary as NSDictionary:
            guard dictionary.count <= values else { return false }
            for (name, item) in dictionary {
                guard let name = name as? NSString, count(name), take(item, depth: level + 1) else { return false }
            }
        default: break
        }
        return true
    }

    private mutating func count(_ text: NSString) -> Bool {
        text.length <= bytes && spend(text.lengthOfBytes(using: String.Encoding.utf8.rawValue))
    }

    private mutating func spend(_ more: Int) -> Bool {
        bytes -= more
        return bytes >= 0
    }
}
