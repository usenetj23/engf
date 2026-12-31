import ENGFRust
import Foundation
import Testing
@testable import ENGFCore

struct SavedForm: Sendable, CustomTestStringConvertible {
    let number: UInt8
    let name: String
    let random: @Sendable (RandomSetup, JSONEncoder) throws -> Data
    let swift: @Sendable (Data, Dates) -> Data?
    var testDescription: String { name }

    init<T: Codable & Equatable & SendableMetatype>(_ number: UInt8, _ type: T.Type) {
        self.number = number
        name = "\(type)"
        random = { try $1.encode($0.item(type)) }
        swift = { data, dates in (try? dates.decoder.decode(type, from: data)).flatMap { try? dates.encoder.encode($0) } }
    }

    init<T: Codable & SendableMetatype>(many number: UInt8, _ type: T.Type) {
        self.number = number
        name = "\(type)"
        random = { setup, encoder in
            let data = try encoder.encode(setup.item(whole: type))
            let decoder = encoder.dateEncodingStrategy.isSince1970 ? Dates.since1970.decoder : Dates.since2001.decoder
            let again = try encoder.encode(decoder.decode(type, from: data))
            guard try SavedFormTests.inOrder(again) == SavedFormTests.inOrder(data) else { throw RandomSetup.Unknown(what: "\(type) is not saved as a whole") }
            return data
        }
        swift = { data, dates in (try? dates.decoder.decode(type, from: data)).flatMap { try? dates.encoder.encode($0) } }
    }

    var isNamed: Bool { number == 14 }

    var isMany: Bool { number == 9 || number == 10 }

    func seeds(_ count: Int) -> Range<Int> { 0..<(isMany ? count / 8 : name == "AppSettings" ? count / 5 : count) }

    static let all = [SavedForm(0, Rule.self), SavedForm(1, RuleGroup.self), SavedForm(2, AppGroup.self), SavedForm(3, HostGroup.self),
                      SavedForm(4, PortGroup.self), SavedForm(5, Schedule.self), SavedForm(6, Profile.self), SavedForm(7, Blocklist.self),
                      SavedForm(8, AppSettings.self), SavedForm(many: 9, FilterConfiguration.self), SavedForm(many: 10, ConfigurationUpdate.self), SavedForm(11, ReferenceOffenses.self),
                      SavedForm(12, ReferenceFeedback.self), SavedForm(13, ReferenceReviews.self), SavedForm(14, [String: DetectionPolicy].self),
                      SavedForm(15, ReferenceLanBaseline.self), SavedForm(16, ReferenceVolumes.self), SavedForm(17, ReferenceLaunchItems.self)]

    enum Dates: CaseIterable, Sendable {
        case since1970, since2001

        var encoder: JSONEncoder {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            encoder.dateEncodingStrategy = self == .since1970 ? .secondsSince1970 : .deferredToDate
            return encoder
        }

        var decoder: JSONDecoder {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = self == .since1970 ? .secondsSince1970 : .deferredToDate
            return decoder
        }
    }

    func rust(_ new: Data, before: Data = Data(), _ dates: Dates, now: Double = 5) -> Data? {
        let written = [UInt8](before).withUnsafeBufferPointer { before in
            [UInt8](new).withUnsafeBufferPointer { new in
                WireReader.filled(room: 4096) {
                    engf_saved(number, dates == .since1970, now, before.baseAddress, before.count, new.baseAddress, new.count, $0, $1)
                }
            }
        }
        return written.isEmpty ? nil : Data(written)
    }
}

private extension JSONEncoder.DateEncodingStrategy {
    var isSince1970: Bool { if case .secondsSince1970 = self { true } else { false } }
}
