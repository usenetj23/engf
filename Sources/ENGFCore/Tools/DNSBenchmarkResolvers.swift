import Foundation

public enum DNSBenchmarkResolvers {
    public struct Entry: Sendable, Hashable {
        public let name: String
        public let address: String
    }

    public static let all: [Entry] = [
        Entry(name: "Cloudflare (no filtering)", address: "1.1.1.1"),
        Entry(name: "Cloudflare (malware blocking)", address: "1.1.1.2"),
        Entry(name: "Cloudflare (malware and adult content)", address: "1.1.1.3"),
        Entry(name: "Google Public DNS", address: "8.8.8.8"),
        Entry(name: "Quad9 (threat blocking)", address: "9.9.9.9"),
        Entry(name: "Quad9 (no threat blocking)", address: "9.9.9.10"),
        Entry(name: "Quad9 (threat blocking, ECS)", address: "9.9.9.11"),
        Entry(name: "Quad9 (no threat blocking, ECS)", address: "9.9.9.12"),
        Entry(name: "AdGuard (ads and trackers)", address: "94.140.14.14"),
        Entry(name: "AdGuard (no filtering)", address: "94.140.14.140"),
        Entry(name: "AdGuard (family)", address: "94.140.14.15"),
        Entry(name: "DNS4EU (protective)", address: "86.54.11.1"),
        Entry(name: "DNS4EU (protective, child)", address: "86.54.11.12"),
        Entry(name: "DNS4EU (protective, ads)", address: "86.54.11.13"),
        Entry(name: "DNS4EU (protective, child and ads)", address: "86.54.11.11"),
        Entry(name: "DNS4EU (no filtering)", address: "86.54.11.100"),
        Entry(name: "Yandex (basic)", address: "77.88.8.8"),
        Entry(name: "Yandex (safe)", address: "77.88.8.88"),
        Entry(name: "Yandex (family)", address: "77.88.8.7"),
        Entry(name: "Control D (no filtering)", address: "76.76.2.0"),
        Entry(name: "Control D (malware)", address: "76.76.2.1"),
        Entry(name: "Control D (ads and tracking)", address: "76.76.2.2"),
        Entry(name: "Control D (social)", address: "76.76.2.3"),
        Entry(name: "Control D (family)", address: "76.76.2.4"),
        Entry(name: "Control D (uncensored)", address: "76.76.2.5"),
    ]
}
