public enum ICMPEcho {
    public static func request(identifier: UInt16, sequence: UInt16, isMarked: Bool = true) -> [UInt8] {
        Tool.echoRequest.bytes { $0.number(identifier); $0.number(sequence); $0.flag(isMarked) }
    }

    public static func replySequence(in datagram: [UInt8], identifier: UInt16) -> UInt16? {
        Tool.echoSequence.read({ $0.raw(datagram); $0.number(identifier) }, { $0.number() })
    }
}
