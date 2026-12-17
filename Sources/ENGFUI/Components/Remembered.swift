final class Remembered<Key: Equatable, Value> {
    private var last: (key: Key, value: Value)?
    private(set) var builds = 0

    func value(for key: Key, _ make: () -> Value) -> Value {
        if let last, last.key == key { return last.value }
        let value = make()
        last = (key, value)
        builds += 1
        return value
    }
}
