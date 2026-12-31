import ENGFRust
import Foundation

enum Tool: UInt8 {
    case npmPlace, npmOwners, npmPackage, version, capture, neighbours, socketAddress, scanPlan, hosts, hostParts
    case findingLine, auditLine, ecs, yaraL, echoRequest, echoSequence
    case sigma, customRule, operators
    case macCheckup = 32, wiFiPort, wiFi, macSetting, exposureSockets, exposureRows, macBenchmark
    case savedRead, savedWrite, customRulesRead, customRulesWrite

    func bytes(room: Int = 1024, _ write: (inout RuleWire) -> Void) -> [UInt8] {
        RuleWire.written(write).read { block, count in WireReader.filled(room: room) { engf_tool(rawValue, block, count, $0, $1) } }
    }

    func read<T>(room: Int = 1024, _ write: (inout RuleWire) -> Void, _ make: (inout WireReader) -> T?) -> T? {
        var reader = WireReader(bytes(room: room, write))
        return make(&reader)
    }
}
