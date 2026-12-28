// SPDX-License-Identifier: AGPL-3.0-only
import CoreData
import Foundation

extension Session {
    func write(_ s: Space) throws -> Signal {
        let p = s.plan
        let manager = NSPersistentStoreCoordinator(managedObjectModel: model())
        let options: [AnyHashable:Any] = [
            NSPersistentStoreFileProtectionKey: FileProtectionType.complete.rawValue,
            NSSQLitePragmasOption: ["journal_mode":"WAL", "synchronous":"FULL"],
            NSMigratePersistentStoresAutomaticallyOption: false, NSInferMappingModelAutomaticallyOption: false
        ]
        let store = try manager.addPersistentStore(ofType: NSSQLiteStoreType, configurationName: nil,
                                                   at: s.file, options: options)
        guard let uuid = manager.metadata(for: store)[NSStoreUUIDKey] as? String,
              s.role == "seed" ? p.store == "" : uuid == p.store else { throw Stop.identity }
        let context = NSManagedObjectContext(concurrencyType: .mainQueueConcurrencyType)
        context.persistentStoreCoordinator = manager
        held = context

        func fetch() throws -> [NSManagedObject] {
            try context.fetch(NSFetchRequest<NSManagedObject>(entityName: "Fact"))
        }
        func signal(_ stage: String) throws -> Signal {
            let facts = try fetch()
            var rows = [Record](), tickets = [String]()
            for f in facts {
                if let bytes = f.value(forKey: "record") as? Data {
                    rows.append(try JSONDecoder().decode(Record.self, from: bytes))
                } else if let key = f.value(forKey: "key") as? String {
                    tickets.append(key)
                } else { throw Stop.state }
            }
            return try Signal(trial: p.trial, launch: s.launch, role: s.role, plan: s.binding, store: uuid,
                              stage: stage, pid: ProcessInfo.processInfo.processIdentifier, rows: rows,
                              tickets: tickets, changed: context.hasChanges, protection: s.diagnostics())
        }
        func add(_ key: String) -> NSManagedObject {
            let item = NSEntityDescription.insertNewObject(forEntityName: "Fact", into: context)
            item.setValue(key, forKey: "key")
            return item
        }
        func place(_ name: String) throws -> Data {
            guard let url = Bundle.main.url(forResource: name, withExtension: "bin") else { throw Stop.layout }
            let bytes = try Data(contentsOf: url)
            guard !bytes.isEmpty, bytes.count < 100000, p.authority[name] == sha(bytes) else {
                throw Stop.identity
            }
            if s.external {
                let asset = s.dir.appendingPathComponent(name + ".asset")
                try bytes.write(to: asset, options: [.withoutOverwriting, .completeFileProtection])
                let handle = try FileHandle(forWritingTo: asset)
                try handle.synchronize()
                try handle.close()
                guard try Data(contentsOf: asset) == bytes else { throw Stop.state }
            }
            return bytes
        }
        func insert(_ card: String, _ owner: String, _ name: String, _ bytes: Data,
                    _ operation: String, _ revision: Int) throws -> Record {
            let row = Record(key: card + String(revision), receipt: p.nonce + "-" + card + String(revision),
                             card: card, owner: owner, original: name, hash: sha(bytes),
                             parent: revision == 1 ? "" : "A1", state: operation == "delete" ? "deleted" : "live",
                             operation: operation, size: bytes.count, revision: revision)
            let item = add(row.key)
            item.setValue(try JSONEncoder().encode(row), forKey: "record")
            if !s.external { item.setValue(bytes, forKey: "payload") }
            return row
        }
        func ticket(_ row: Record) throws {
            add(row.receipt).setValue(try JSONEncoder().encode(row), forKey: "ticket")
        }
        if s.role == "seed" {
            guard try fetch().isEmpty else { throw Stop.identity }
            try ticket(insert("A", "P1", "D01", place("D01"), "seed", 1))
            try ticket(insert("C", "P3", "D08-back", place("D08-back"), "seed", 1))
            try context.save()
            return try signal("seeded")
        }
        guard s.role == "writer", try fetch().count == 4, !context.hasChanges else { throw Stop.state }
        let next: String
        let data: Data
        if p.operation == "replace" {
            next = "orientation-1"
            data = try place(next)
            if p.barrier == "placed" && s.external { return try signal("placed") }
        } else {
            guard ["assign","delete"].contains(p.operation) else { throw Stop.state }
            next = "D01"
            guard let fact = try fetch().first(where: { $0.value(forKey: "key") as? String == "A1" })
            else { throw Stop.state }
            if s.external {
                data = try Data(contentsOf: s.dir.appendingPathComponent("D01.asset"))
            } else if let inline = fact.value(forKey: "payload") as? Data {
                data = inline
            } else { throw Stop.state }
            guard p.authority["D01"] == sha(data) else { throw Stop.identity }
        }
        let change = try insert("A", p.operation == "assign" ? "P2" : "P1", next, data, p.operation, 2)
        if p.barrier == "metadata" { return try signal("metadata") }
        try ticket(change)
        if p.barrier == "receipt" { return try signal("receipt") }
        guard p.barrier == "committed" else { throw Stop.state }
        try context.save()
        // Deliberately never acknowledge this operation. Only signal the test barrier.
        return try signal("committed")
    }
}
