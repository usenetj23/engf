enum SecretSubject {
    static let all = [
        stored("the passwords and cookies of \(StoredTemplate.slot)"), stored("the messages of Signal"), stored("the session of Discord"),
        stored("the session of Slack"), stored("the session of Telegram"), stored("SSH keys"), stored("keys for cloud services"),
        stored("an .env file with keys (\(StoredTemplate.slot))"),
    ]
}
