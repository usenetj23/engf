import Foundation

enum MacBenchmarkQuestion: UInt8 {
    case command, text, preference, homes, programs, audit, policy, minimumLength, volumes, combined, score
}

enum MacBenchmarkText: UInt8 {
    case job, powerSettingOff, sleepOnBattery, screenLockDelay, passwordHints, rootDisabled, fileIntegrity, systemVolume, timeServer, installLog
}

enum MacBenchmarkDetail: UInt8 {
    case nothing, timedOut, noAnswer, printed, on, off, onFor, noBattery, sleep, immediately, never, seconds, hints, disabled, enabled, bootArgument
    case sealed, notSealed, noTimeServer, timeServer, retention, running, notLoaded, noSettings, noFolder, folderOpen, settingsOpen, settingsProtected
    case open, policy
}

struct MacBenchmarkAnswer {
    private(set) var state = MacBenchmarkState.notReadable
    private(set) var detail = MacBenchmarkDetail.nothing
    private(set) var numbers: [Int] = []
    private var texts: [String] = []

    init(_ question: MacBenchmarkQuestion, _ write: (inout RuleWire) -> Void) {
        var reader = WireReader(Tool.macBenchmark.bytes { $0.byte(question.rawValue); write(&$0) })
        guard let state = reader.number(UInt8.self), Int(state) < MacBenchmarkState.allCases.count,
              let detail = reader.number(UInt8.self).flatMap(MacBenchmarkDetail.init),
              let numbers = reader.list({ $0.number(Int64.self).map { Int($0) } }), let texts = reader.list({ $0.text() }) else { return }
        (self.state, self.detail, self.numbers, self.texts) = (MacBenchmarkState.allCases[Int(state)], detail, numbers, texts)
    }

    init(_ text: MacBenchmarkText, _ printed: String, exitCode: Int32 = 0, argument: String = "", limit: Int = 0) {
        self.init(.text) {
            $0.byte(text.rawValue)
            $0.exactText(argument)
            $0.number(Int64(limit))
            $0.number(exitCode)
            $0.exactText(printed)
        }
    }

    var outcome: MacBenchmarkOutcome { MacBenchmarkOutcome(state, sentence) }

    func outcome(_ shown: (Int, Int) -> String) -> MacBenchmarkOutcome {
        detail == .open && numbers.count == 2 ? MacBenchmarkOutcome(state, shown(numbers[0], numbers[1])) : outcome
    }

    private var sentence: String? {
        let first = numbers.first ?? 0, last = numbers.last ?? 0
        return switch detail {
        case .nothing, .open, .policy: nil
        case .timedOut: tr("The tool did not answer in time")
        case .noAnswer: tr("The tool gave no answer")
        case .printed: texts.joined(separator: ", ")
        case .on: tr("On")
        case .off: tr("Off")
        case .onFor: tr("On for \(texts.joined(separator: ", "))")
        case .noBattery: tr("No battery")
        case .sleep: last == 0 ? tr("Display sleeps after \(first) min, Mac after never") : tr("Display sleeps after \(first) min, Mac after \(last) min")
        case .immediately: tr("Immediately")
        case .never: tr("Never##choice")
        case .seconds: tr("After \(first) seconds")
        case .hints: first == 0 ? tr("No hints") : tr("\(first) accounts have a hint")
        case .disabled: tr("Disabled")
        case .enabled: tr("Enabled")
        case .bootArgument: tr("Turned off by a boot argument")
        case .sealed: tr("Sealed")
        case .notSealed: tr("Not sealed")
        case .noTimeServer: tr("No time server set")
        case .timeServer: tr("Time server \(texts.first ?? "")")
        case .retention: retention(numbers.dropFirst().first, isCapped: first != 0)
        case .running: tr("Running")
        case .notLoaded: tr("Not loaded")
        case .noSettings: tr("No audit settings")
        case .noFolder: tr("No audit folder")
        case .folderOpen: tr("Audit folder open to others")
        case .settingsOpen: tr("Audit settings open to others")
        case .settingsProtected: tr("Settings and folder protected")
        }
    }

    private func retention(_ days: Int?, isCapped: Bool) -> String {
        guard let days else { return isCapped ? tr("No retention time, size limit for all files") : tr("No retention time") }
        return isCapped ? tr("Kept \(days) days, size limit for all files") : tr("Kept \(days) days")
    }
}

extension MacBenchmarkState {
    var place: UInt8 { UInt8(Self.allCases.firstIndex(of: self) ?? 0) }
}

extension MacBenchmarkContext {
    func text(atPath path: String) -> String? {
        if case .data(let data) = sources.file(atPath: path) { String(decoding: data, as: UTF8.self) } else { nil }
    }
}

extension RuleWire {
    mutating func value(_ value: MacPreferenceValue) {
        switch value {
        case .bool(let flag): byte(0); self.flag(flag)
        case .number(let number): byte(1); self.number(Int64(number))
        case .string(let text): byte(2); self.text(text)
        case .other: byte(3)
        }
    }

    mutating func test(_ test: MacBenchmarkTest) {
        switch test {
        case .equals(.bool(let flag)): byte(0); value(.bool(flag))
        case .equals(.int(let number)): byte(0); value(.number(number))
        case .equals(.string(let text)): byte(0); value(.string(text))
        case .atMost(let limit): byte(1); number(Int64(limit))
        case .atLeast(let limit): byte(2); number(Int64(limit))
        case .nonEmpty: byte(3)
        case .absent: byte(4)
        }
    }

    mutating func rights(_ file: MacFileAttributes) {
        number(Int64(file.owner))
        number(Int64(file.group))
        number(UInt32(truncatingIfNeeded: file.permissions))
        flag(file.hasAccessList)
    }
}
