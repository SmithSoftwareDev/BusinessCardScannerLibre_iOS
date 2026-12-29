// SPDX-License-Identifier: AGPL-3.0-only
// Disposable foreground process probe. No Contacts framework or user data.
#if !os(iOS) || !targetEnvironment(simulator)
#error("Simulator only")
#endif
import SwiftUI
import UIKit
import CoreData
import CryptoKit

enum Stop: Error { case identity, state, layout, lifecycle }
func sha(_ bytes: Data) -> String {
    SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
}

struct Plan: Codable {
    let trial, layout, operation, barrier, nonce, store, intent: String
    let authority: [String:String]
}

struct Record: Codable, Equatable {
    let key, receipt, card, owner, original, hash, parent, state, operation: String
    let size, revision: Int
}

struct Signal: Codable {
    let trial, launch, role, plan, store, stage: String
    let pid: Int32
    let rows: [Record]
    let tickets: [String]
    let changed: Bool
    let protection: [String:String]
}

struct Space {
    let dir: URL
    let plan: Plan
    let role, launch, binding: String
    var file: URL { dir.appendingPathComponent("library.sqlite") }
    var external: Bool { plan.layout == "external" }
    var response: URL { dir.appendingPathComponent(role + ".json") }
    init(_ admitted: Admission) throws {
        dir = admitted.dir
        role = admitted.role
        launch = admitted.launch
        binding = admitted.binding
        plan = try JSONDecoder().decode(Plan.self, from: admitted.plan)
        guard plan.nonce == admitted.nonce, ["inline","external"].contains(plan.layout),
              !FileManager.default.fileExists(atPath: response.path),
              FileManager.default.fileExists(atPath: file.path) == (role != "seed") else {
            throw Stop.identity
        }
    }
    func diagnostics() throws -> [String:String] {
        var fields = [String:String]()
        for name in try FileManager.default.contentsOfDirectory(atPath: dir.path)
            where name.hasPrefix("library.sqlite") || name.hasSuffix(".asset") {
            let url = dir.appendingPathComponent(name)
            var level = "missing"
            do {
                let info = try FileManager.default.attributesOfItem(atPath: url.path)
                if let item = info[.protectionKey] {
                    let value = (item as? FileProtectionType)?.rawValue ?? (item as? String)
                    if let value {
                        switch value {
                        case "NSFileProtectionComplete": level = "complete"
                        case "NSFileProtectionCompleteUnlessOpen": level = "unlessOpen"
                        case "NSFileProtectionCompleteUntilFirstUserAuthentication": level = "afterFirstUnlock"
                        case "NSFileProtectionCompleteWhenUserInactive": level = "whenInactive"
                        case "NSFileProtectionNone": level = "none"
                        default: level = "unknown"
                        }
                    } else { level = "unsupported" }
                }
            } catch { level = "access" }
            var backup = "unavailable"
            do {
                if let excluded = try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup {
                    backup = excluded ? "excluded" : "eligible"
                }
            } catch { backup = "access" }
            fields[name] = level + "/" + backup
        }
        return fields
    }
}

// Only the model, transfer types and digest primitive are shared by both implementations.
func model() -> NSManagedObjectModel {
    let schema = NSManagedObjectModel()
    let entity = NSEntityDescription()
    entity.name = "Fact"
    entity.managedObjectClassName = NSStringFromClass(NSManagedObject.self)
    entity.properties = ["key","record","payload","ticket"].map { name in
        let a = NSAttributeDescription()
        a.name = name
        a.attributeType = name == "key" ? .stringAttributeType : .binaryDataAttributeType
        a.isOptional = name != "key"
        return a
    }
    entity.uniquenessConstraints = [["key"]]
    schema.entities = [entity]
    return schema
}

@MainActor final class Session {
    var held: NSManagedObjectContext?
    private var started = false
    private var revoked = false
    func deactivate() {
        if started { revoked = true }
    }
    func start() {
        guard !started else { return }
        started = true
        Task { @MainActor in
            do {
                let docs = try FileManager.default.url(for: .documentDirectory, in: .userDomainMask,
                                                       appropriateFor: nil, create: false)
                try await Admission.enter(documents: docs, arguments: Array(CommandLine.arguments.suffix(6)),
                    active: { !self.revoked && UIApplication.shared.applicationState == .active },
                    perform: self.measure)
            } catch { return } // No admission or no trusted reply path. Host must refuse.
        }
    }
    private func measure(_ admission: Admission) throws {
        let space = try Space(admission)
        do {
            let signal: Signal
            if ["reader","audit"].contains(space.role) {
                signal = try inspect(space)
            } else {
                signal = try write(space)
            }
            guard UIApplication.shared.applicationState == .active else { throw Stop.lifecycle }
            let data = try JSONEncoder().encode(signal)
            try data.write(to: space.response, options: [.atomic, .completeFileProtection])
            // Remain parked with the live context retained. No save or cleanup on termination.
        } catch {
            let code = error as NSError
            let failure = error is Stop ? "contract" : "platform"
            let data = try JSONEncoder().encode(["failure": failure, "code": String(code.code)])
            try data.write(to: space.response, options: .atomic)
        }
    }
}

@main @MainActor struct RestartApp: App {
    @Environment(\.scenePhase) private var phase
    @State private var session = Session()
    var body: some Scene {
        WindowGroup {
            Color.white.onChange(of: phase, initial: true) { _, current in
                if current == .active { session.start() } else { session.deactivate() }
            }
        }
    }
}
