// SPDX-License-Identifier: AGPL-3.0-only
// Disposable simulator protocol. A role may open its store only inside the synchronous admission callback.
import Foundation
import Dispatch
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

private enum Refusal: Error { case invalid }

private func need(_ value: Bool) throws {
    guard value else { throw Refusal.invalid }
}

private func digest(_ text: String) -> String { sha(Data(text.utf8)) }
private func ticks() -> UInt64 { DispatchTime.now().uptimeNanoseconds }

private func identifier(_ text: String) -> Bool {
    UUID(uuidString: text)?.uuidString.lowercased() == text
}

// Pin the actual objects. Reject renamed roots, links, non-directories and replaced markers.
private final class Pin {
    let path: String
    let fd: Int32
    let key: String
    init(_ path: String) throws {
        let file = open(path, O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)
        guard file >= 0 else { throw Refusal.invalid }
        var info = stat()
        guard fstat(file, &info) == 0 else {
            _ = close(file)
            throw Refusal.invalid
        }
        self.path = path
        fd = file
        key = "\(info.st_dev):\(info.st_ino)"
    }
    deinit { _ = close(fd) }
    func verify() throws { try need(Pin(path).key == key) }
    func names() throws -> Set<String> {
        let list = try FileManager.default.contentsOfDirectory(atPath: path)
        try need(list.count <= 5 && Set(list).count == list.count)
        return Set(list)
    }
}

// Only control directories exist in this fresh sibling of the trial directory.
// Each bounded ASCII marker is a single atomic, non-replacing mkdirat.
private final class Channel {
    let root: Pin
    let pins: [Pin]
    var seen = [String:Pin]()
    init(_ roots: [Pin]) {
        pins = roots
        root = roots[2]
    }
    func check() throws {
        for dir in pins { try dir.verify() }
        for point in seen.values {
            try point.verify()
            try need(point.names().isEmpty)
        }
    }
    func stable() throws {
        try check()
        try need(root.names() == Set(seen.keys))
    }
    func add(_ name: String) throws {
        try stable()
        try need(mkdirat(root.fd, name, 0o700) == 0)
        seen[name] = try Pin(root.path + "/" + name)
        // The peer can already have replied. Do not reject the next legal transition here.
        try check()
    }
    @MainActor func next(until end: UInt64, active: () -> Bool) async throws -> String {
        while true {
            try need(active() && !Task.isCancelled && ticks() < end)
            let names = try root.names()
            let old = Set(seen.keys)
            try need(old.isSubset(of: names))
            if names != old {
                let extra = names.subtracting(old)
                guard extra.count == 1, let name = extra.first else { throw Refusal.invalid }
                try need(name.utf8.count <= 200 && name.utf8.allSatisfy { $0 < 128 })
                seen[name] = try Pin(root.path + "/" + name)
                try stable()
                return name
            }
            // Suspend only while awaiting a missing transition. Never delay a launch to pace it.
            try await Task.sleep(nanoseconds: 10_000_000)
        }
    }
}

struct Admission {
    let dir: URL
    let role, launch, nonce, binding: String
    let plan: Data
    private init(dir: URL, role: String, launch: String, nonce: String, binding: String,
                 plan: Data) {
        self.dir = dir
        self.role = role
        self.launch = launch
        self.nonce = nonce
        self.binding = binding
        self.plan = plan
    }

    @MainActor static func enter(documents: URL, arguments: [String], active: () -> Bool,
                                 perform: (Admission) throws -> Void) async throws {
        try need(arguments.count == 6 && arguments[0] == "bcsl" && active())
        let nonce = arguments[1], role = arguments[2], launch = arguments[3]
        let planHash = arguments[4], commitment = arguments[5]
        try need(identifier(nonce) && identifier(launch) && launch != nonce)
        try need(["seed", "writer", "reader", "audit"].contains(role))
        for field in [planHash, commitment] {
            try need(field.utf8.count == 64 && field.utf8.allSatisfy {
                (48...57).contains($0) || (97...102).contains($0)
            })
        }
        let dir = documents.appendingPathComponent(nonce, isDirectory: true)
        let roots = try [documents.path, dir.path, documents.appendingPathComponent(launch).path].map(Pin.init)
        let channel = Channel(roots)
        let context = digest((arguments + roots.map(\.key)).joined(separator: "|"))
        let pid = getpid()
        let issued = ticks()
        let ready = "ready.\(pid).\(issued).\(UUID().uuidString.lowercased()).\(context)"
        try need(pid > 1)
        try channel.add(ready)
        // The launcher can be waiting for the activation callback to finish. Yield the actor.
        let ask = try await channel.next(until: issued + 30_000_000_000, active: active)
        let a = ask.components(separatedBy: ".")
        try need(a.count == 4 && a[0] == "ask" && identifier(a[1]) && a[3] == digest(ready))
        guard let end = UInt64(a[2]), String(end) == a[2] else { throw Refusal.invalid }
        // Sample only after the fresh challenge, on the foreground actor.
        try need(active() && !Task.isCancelled)
        let now = ticks()
        try need(issued <= now && now < end && end - now <= 15_000_000_000 && end <= issued + 30_000_000_000)
        let bound = digest(ask + "|" + ready) + "." + String(now)
        let answer = "proof." + bound + "." + digest(bound)
        try channel.add(answer)
        let permit = try await channel.next(until: end, active: active)
        let p = permit.components(separatedBy: ".")
        try need(p.count == 3 && p[0] == "allow" && identifier(p[1]))
        try need(digest("once|" + p[1]) == commitment)
        try need(p[2] == digest([ready, ask, answer, p[1]].joined(separator: "|")))
        try need(active() && !Task.isCancelled && ticks() < end)
        // Reserve exactly once even if the process dies before the first storage operation.
        try channel.add("spent")
        let path = dir.appendingPathComponent(role + ".plan").path
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw Refusal.invalid }
        defer { _ = close(fd) }
        var st = stat()
        try need(fstat(fd, &st) == 0 && (st.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG) && st.st_nlink == 1)
        try need(st.st_size > 0 && st.st_size <= 32768)
        var bytes = [UInt8](repeating: 0, count: Int(st.st_size) + 1)
        let n = bytes.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
        try need(n == Int(st.st_size))
        let plan = Data(bytes.prefix(n))
        try need(sha(plan) == planHash)
        try channel.stable()
        try need(getpid() == pid && active() && !Task.isCancelled && ticks() < end)
        try perform(Admission(dir: dir, role: role, launch: launch, nonce: nonce, binding: planHash, plan: plan))
    }
}
