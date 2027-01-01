
import Foundation
import os

public struct WebhookMessage: Sendable, Equatable {
    public var title: String
    public var body: String
    public var severity: String
    public var entity: String
    public var occurredAt: Date
    public var techniques: [String]

    public init(title: String, body: String, severity: String, entity: String, occurredAt: Date, techniques: [String] = []) {
        self.techniques = techniques
        self.title = title
        self.body = body
        self.severity = severity
        self.entity = entity
        self.occurredAt = occurredAt
    }

    public var summary: String { "[\(severity)] \(title): \(entity)" }

    public func genericJSON(iso8601: Bool = true) -> [String: Any] {
        let formatter = ISO8601DateFormatter()
        var json: [String: Any] = [
            "content": summary,
            "text": summary,
            "title": title,
            "body": body,
            "severity": severity,
            "entity": entity,
            "timestamp": iso8601 ? formatter.string(from: occurredAt) : String(occurredAt.timeIntervalSince1970),
        ]
        if !techniques.isEmpty { json["attack_techniques"] = techniques }
        return json
    }
}

public enum WebhookTarget: Sendable, Equatable {
    case generic
    case telegram
}

public final class WebhookDispatcher: @unchecked Sendable {
    private let session: URLSession
    private let lock = NSLock()
    private var _consecutiveFailures = 0
    private var _lastError: String?

    public init(session: URLSession = .shared) {
        self.session = session
    }

    public var consecutiveFailures: Int { lock.lock(); defer { lock.unlock() }; return _consecutiveFailures }
    public var lastError: String? { lock.lock(); defer { lock.unlock() }; return _lastError }

    public static func target(for url: String) -> WebhookTarget? {
        let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parsed = URL(string: trimmed), SafeDestination.allows(parsed) else { return nil }
        return parsed.host()?.lowercased() == "api.telegram.org" ? .telegram : .generic
    }

    @discardableResult
    public func deliver(_ message: WebhookMessage, to urlString: String, telegramChatID: String = "") -> Bool {
        guard let target = Self.target(for: urlString) else {
            recordFailure(stored("the address must begin with https, or name a server on your own network"))
            return false
        }
        let ok: Bool
        switch target {
        case .generic:
            ok = postGeneric(message, to: urlString)
        case .telegram:
            ok = postTelegram(message, to: urlString, chatID: telegramChatID)
        }
        lock.lock()
        if ok { _consecutiveFailures = 0; _lastError = nil } else { _consecutiveFailures += 1 }
        lock.unlock()
        return ok
    }


    private func postGeneric(_ message: WebhookMessage, to urlString: String) -> Bool {
        guard let url = URL(string: urlString),
              let body = try? JSONSerialization.data(withJSONObject: message.genericJSON()) else {
            recordFailure(stored("payload serialization failed"))
            return false
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        request.timeoutInterval = 10
        return sendSynchronously(request)
    }

    private func postTelegram(_ message: WebhookMessage, to urlString: String, chatID: String) -> Bool {
        let chat = chatID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !chat.isEmpty, var components = URLComponents(string: urlString) else {
            recordFailure(stored("telegram URL or chat id missing"))
            return false
        }
        components.queryItems = [
            URLQueryItem(name: "chat_id", value: chat),
            URLQueryItem(name: "text", value: "\(message.summary)\n\(message.body)"),
        ]
        guard let url = components.url else { recordFailure(stored("telegram URL malformed")); return false }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 10
        return sendSynchronously(request)
    }

    private func sendSynchronously(_ request: URLRequest) -> Bool {
        let semaphore = DispatchSemaphore(value: 0)
        let success = OSAllocatedUnfairLock(initialState: false)
        let task = session.dataTask(with: request) { _, response, error in
            defer { semaphore.signal() }
            if let error { self.recordFailure(error.localizedDescription); return }
            if let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                success.withLock { $0 = true }
            } else if let http = response as? HTTPURLResponse {
                self.recordFailure("HTTP \(http.statusCode)")
            } else {
                self.recordFailure(stored("no HTTP response"))
            }
        }
        task.delegate = AlertExplainer.NoRedirects()
        task.resume()
        _ = semaphore.wait(timeout: .now() + 12)
        return success.withLock { $0 }
    }

    private func recordFailure(_ reason: String) {
        lock.lock(); _lastError = reason; lock.unlock()
    }
}