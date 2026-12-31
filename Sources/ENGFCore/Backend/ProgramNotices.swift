import Foundation

public struct ProgramNotices: Sendable, Equatable {
    public var opens: [CaptureAccessEvent]
    public var reports: [EndpointReports]

    public init(opens: [CaptureAccessEvent] = [], reports: [EndpointReports] = []) { self.opens = opens; self.reports = reports }

    public var isEmpty: Bool { opens.isEmpty && reports.allSatisfy(\.isEmpty) }

    public static func + (first: ProgramNotices, second: ProgramNotices) -> ProgramNotices {
        ProgramNotices(opens: first.opens + second.opens, reports: first.reports + second.reports)
    }

    public var withoutPaused: ProgramNotices {
        ProgramNotices(opens: opens, reports: reports.map { var report = $0; report.encryptions.removeAll(where: \.isPaused); return report })
    }

    func parted(known: (_ hash: String) -> Bool?) -> (ready: ProgramNotices, unchecked: ProgramNotices) {
        let opens = Self.part(opens, known), reports = reports.map { $0.parted { Self.settle(&$0, known) } }
        return (ProgramNotices(opens: opens.0, reports: reports.map(\.0)), ProgramNotices(opens: opens.1, reports: reports.map(\.1)))
    }

    public func prove(within nanoseconds: UInt64, by reads: SignatureReads = .shared, proof: SignatureProof = .shared, _ deliver: @escaping @Sendable (ProgramNotices) -> Void) {
        let (ready, unchecked) = parted { proof.known(hash: $0) }
        if !ready.isEmpty { deliver(ready) }
        guard !unchecked.isEmpty else { return }
        let found = Found(), group = DispatchGroup()
        var paths: [String: String] = [:]
        unchecked.forEachProcess { process in process.codeHash.map { paths[$0] = process.path } }
        for (hash, path) in paths {
            group.enter()
            reads.prove(path: path, hash: hash, isNotice: true, within: nanoseconds) { answer in
                if answer.isRead { found.lock.withLock { found.isProven[hash] = answer == .proven } }
                group.leave()
            }
        }
        group.notify(queue: .global(qos: .userInitiated)) {
            let isProven = found.lock.withLock { found.isProven }
            let (ready, unknown) = unchecked.parted { isProven[$0] }
            deliver(ready + unknown.withoutHashes)
        }
    }

    private final class Found: @unchecked Sendable {
        let lock = NSLock()
        var isProven: [String: Bool] = [:]
    }

    private func forEachProcess(_ body: @escaping (CaptureProcess) -> Void) {
        _ = mapped { body($0) }
    }

    private var withoutHashes: ProgramNotices { mapped { $0.codeHash = nil } }

    private func mapped(_ change: (inout CaptureProcess) -> Void) -> ProgramNotices {
        ProgramNotices(opens: opens.map { var open = $0; change(&open.process); return open },
                       reports: reports.map { $0.parted { change(&$0); return true }.0 })
    }

    fileprivate static func part<Notice: ProgramNotice>(_ notices: [Notice], _ settle: (inout CaptureProcess) -> Bool) -> ([Notice], [Notice]) {
        var ready: [Notice] = [], others: [Notice] = []
        for var notice in notices {
            if settle(&notice.process) { ready.append(notice) } else { others.append(notice) }
        }
        return (ready, others)
    }

    private static func part(_ notices: [CaptureAccessEvent], _ known: (String) -> Bool?) -> ([CaptureAccessEvent], [CaptureAccessEvent]) {
        part(notices) { settle(&$0, known) }
    }

    static func settle(_ process: inout CaptureProcess, _ known: (String) -> Bool?) -> Bool {
        guard process.isNameProven == nil, let hash = process.codeHash else { return true }
        guard let isProven = known(hash) else { return false }
        (process.isNameProven, process.codeHash) = (isProven, nil)
        return true
    }
}

extension CaptureProcess {
    public func settled(by proof: SignatureProof = .shared) -> CaptureProcess {
        var process = self
        _ = ProgramNotices.settle(&process) { proof.known(hash: $0) }
        process.codeHash = nil
        return process
    }
}

private protocol ProgramNotice { var process: CaptureProcess { get set } }
extension CaptureAccessEvent: ProgramNotice {}
extension FileProtectionEvent: ProgramNotice {}
extension SecretReadEvent: ProgramNotice {}
extension CanaryEvent: ProgramNotice {}
extension AutostartEvent: ProgramNotice {}
extension EncryptionEvent: ProgramNotice {}

private extension EndpointReports {
    func parted(_ settle: (inout CaptureProcess) -> Bool) -> (EndpointReports, EndpointReports) {
        let changes = ProgramNotices.part(fileChanges, settle), reads = ProgramNotices.part(secretReads, settle), canaries = ProgramNotices.part(canaryChanges, settle)
        let starts = ProgramNotices.part(autostartChanges, settle), encrypted = ProgramNotices.part(encryptions, settle)
        var ready = self
        (ready.fileChanges, ready.secretReads, ready.canaryChanges, ready.autostartChanges, ready.encryptions) = (changes.0, reads.0, canaries.0, starts.0, encrypted.0)
        return (ready, EndpointReports(fileChanges: changes.1, secretReads: reads.1, canaryChanges: canaries.1, autostartChanges: starts.1, encryptions: encrypted.1))
    }
}
