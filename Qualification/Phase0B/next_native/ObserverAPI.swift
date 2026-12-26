// Type-check only. This file is outside every target and is never linked or run.
#if !os(iOS) || !targetEnvironment(simulator)
#error("Simulator SDK required")
#endif
import Foundation
import Contacts

private func checkObserverSurface(_ store: CNContactStore, keys: [CNKeyDescriptor]) throws {
    let status = CNContactStore.authorizationStatus(for: .contacts)
    if #available(iOS 18, *), status == .limited { return }
    guard status == .authorized else { return }
    let containers = try store.containers(matching: nil)
    guard containers.count == 1, let target = containers.first,
          target.type == .local, target.identifier == store.defaultContainerIdentifier() else { return }
    for unify in [false, true] {
        let request = CNContactFetchRequest(keysToFetch: keys)
        request.predicate = CNContact.predicateForContactsInContainer(withIdentifier: target.identifier)
        request.unifyResults = unify
        try store.enumerateContacts(with: request) { _, _ in }
    }
}
