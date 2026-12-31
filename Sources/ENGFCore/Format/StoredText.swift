import ENGFRust
import Foundation
import Synchronization

public struct StoredText: Sendable {
    private final class Texts: @unchecked Sendable {
        let handle: OpaquePointer
        init(_ files: [Data]) {
            handle = RuleWire.written { $0.list(files) { $0.raw($1) } }.read(engf_stored_texts_new)
        }
        deinit { engf_stored_texts_free(handle) }
    }

    private let texts: Texts
    private let bundles: [Bundle]
    private let locale: Locale

    init(modules: [(texts: Data, strings: Bundle)], locale: Locale) {
        texts = Texts(modules.map(\.texts))
        bundles = modules.map(\.strings)
        self.locale = locale
    }

    func shown(_ text: String) -> String {
        guard let answer = read(text, byLines: true) else { return text }
        return answer == text ? read(text, byLines: false) ?? text : answer
    }

    private func read(_ text: String, byLines: Bool) -> String? {
        var text = text
        let bytes = text.withUTF8 { text in
            WireReader.filled(room: max(1_024, text.count * 4)) { engf_stored_texts_shown(texts.handle, text.baseAddress, text.count, byLines, $0, $1) }
        }
        var reader = WireReader(bytes)
        return part(&reader) as? String
    }

    private func part(_ reader: inout WireReader) -> (any CVarArg)? {
        switch reader.number(UInt8.self) {
        case 0: return reader.text()
        case 1: return reader.text().map { CountryCatalog.shownNames($0) ?? $0 }
        case 2: return reader.number(Int.self)
        case 3:
            guard let module = reader.number(UInt8.self), bundles.indices.contains(Int(module)), let key = reader.text(),
                  let arguments = reader.list({ part(&$0) }) else { return nil }
            return String(format: bundles[Int(module)].localizedString(forKey: key, value: nil, table: nil), locale: locale, arguments: arguments)
        case 4: return parts(&reader, separator: "\n")
        case 5: return parts(&reader, separator: ". ")
        case 6:
            guard let sentence = part(&reader) as? String else { return nil }
            return sentence.hasSuffix(".") ? String(sentence.dropLast()) : sentence
        default: return nil
        }
    }

    private func parts(_ reader: inout WireReader, separator: String) -> String? {
        reader.list { part(&$0) as? String }?.joined(separator: separator)
    }
}

private struct ShownTexts {
    var language = ""
    var matcher: StoredText?
    var answers: [String: String] = [:]
}
private let shownTexts = Mutex(ShownTexts())
private let maximumAnswers = 5_000
private final class StoredAnchor {}

public func shown(_ text: String) -> String {
    let language = Localization.language
    guard !language.hasPrefix("en"), !text.isEmpty else { return text }
    if let known = shownTexts.withLock({ $0.language == language ? $0.answers[text] : nil }) { return known }
    let matcher: StoredText = shownTexts.withLock { state in
        if state.language == language, let matcher = state.matcher { return matcher }
        let modules = ["eNGF_ENGFCore", "eNGF_ENGFUI"].compactMap { name -> (texts: Data, strings: Bundle)? in
            guard let bundle = Localization.resourceBundle(named: name, near: StoredAnchor.self), let strings = Localization.lookup(in: bundle),
                  let file = bundle.url(forResource: "StoredTexts", withExtension: "json"), let texts = try? Data(contentsOf: file) else { return nil }
            return (texts, strings)
        }
        let matcher = StoredText(modules: modules, locale: Localization.locale)
        state = ShownTexts(language: language, matcher: matcher)
        return matcher
    }
    let answer = matcher.shown(text)
    shownTexts.withLock { state in
        guard state.language == language else { return }
        if state.answers.count >= maximumAnswers { state.answers = [:] }
        state.answers[text] = answer
    }
    return answer
}
