// SPDX-License-Identifier: AGPL-3.0-only
// Independent read path. No save, writer helper, mutation, seed fallback, migration or cleanup.
import CoreData
import Foundation

extension Session {
    func inspect(_ s: Space) throws -> Signal {
        guard s.role == "reader" || s.role == "audit", !s.plan.store.isEmpty,
              FileManager.default.isReadableFile(atPath: s.file.path) else { throw Stop.identity }
        let psc = NSPersistentStoreCoordinator(managedObjectModel: model())
        let flags: [AnyHashable:Any] = [NSReadOnlyPersistentStoreOption: true,
                                      NSMigratePersistentStoresAutomaticallyOption: false,
                                      NSInferMappingModelAutomaticallyOption: false]
        let source = try psc.addPersistentStore(ofType: NSSQLiteStoreType, configurationName: nil,
                                               at: s.file, options: flags)
        guard source.isReadOnly, psc.metadata(for: source)[NSStoreUUIDKey] as? String == s.plan.store
        else { throw Stop.identity }
        let view = NSManagedObjectContext(concurrencyType: .mainQueueConcurrencyType)
        held = view
        view.persistentStoreCoordinator = psc
        let query = NSFetchRequest<NSDictionary>(entityName: "Fact")
        query.resultType = .dictionaryResultType
        query.includesPendingChanges = false
        let list = try view.fetch(query)
        var actual = [String:Record](), tickets = [String:Record]()
        var seen = Set<String>()
        for item in list {
            guard let key = item["key"] as? String, seen.insert(key).inserted else { throw Stop.identity }
            let inline = item["payload"] as? Data
            if let data = item["record"] as? Data {
                let r = try JSONDecoder().decode(Record.self, from: data)
                guard item["ticket"] as? Data == nil, key == r.key,
                      ["D01","orientation-1","D08-back"].contains(r.original),
                      (1...99999).contains(r.size) else { throw Stop.state }
                let original: Data
                if s.plan.layout == "external" {
                    guard inline == nil else { throw Stop.layout }
                    original = try Data(contentsOf: s.dir.appendingPathComponent(r.original + ".asset"))
                } else if let bytes = inline {
                    original = bytes
                } else { throw Stop.layout }
                guard original.count == r.size, sha(original) == r.hash else { throw Stop.state }
                actual[key] = r
            } else if let data = item["ticket"] as? Data, inline == nil {
                let proof = try JSONDecoder().decode(Record.self, from: data)
                guard proof.receipt == key else { throw Stop.identity }
                tickets[key] = proof
            } else { throw Stop.state }
        }
        guard actual.count == tickets.count, !view.hasChanges else { throw Stop.state }
        for row in actual.values {
            guard tickets[row.receipt] == row else { throw Stop.state }
        }
        return try Signal(trial: s.plan.trial, launch: s.launch, role: s.role, plan: s.binding,
                          store: s.plan.store, stage: "readOnly", pid: ProcessInfo.processInfo.processIdentifier,
                          rows: Array(actual.values), tickets: Array(tickets.keys), changed: view.hasChanges,
                          protection: s.diagnostics())
    }
}
