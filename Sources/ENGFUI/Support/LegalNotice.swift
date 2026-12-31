import Foundation

enum LegalNotice {
    static var title: String { tr("Legal Notice") }

    static var paragraphs: [String] { [
        tr("eNGF is provided as is, without warranty of any kind, express or implied."),
        tr("Using eNGF does not guarantee that your Mac, your data or your network are protected. It can miss connections, allow what you meant to block, block what you meant to allow, or stop working, for example after a macOS update, a crash or a wrong rule."),
        tr("You decide which connections are allowed, and you are responsible for your rules, your decisions and how you use this software. Do not rely on eNGF as your only protection."),
        tr("To the extent the law allows, the author and contributors are not liable for any loss or damage that comes from using eNGF or from being unable to use it. This does not take away any right you have by law that cannot be excluded."),
        tr("eNGF is free software under the GNU Affero General Public License version 3. Sections 15 and 16 of that license set out the disclaimer of warranty and the limit of liability in full."),
    ] }

    static var benchmarkSource: String { tr("The Mac Benchmark follows the recommendations of the CIS Apple macOS Benchmarks, with descriptions adapted from the NIST macOS Security Compliance Project (CC BY 4.0). eNGF is not affiliated with or endorsed by the Center for Internet Security, and the Mac Benchmark is not a CIS certification.") }
}
