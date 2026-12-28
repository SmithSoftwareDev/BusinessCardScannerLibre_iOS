// SPDX-License-Identifier: AGPL-3.0-only
// Unlinked capacity and API probe. No executable, permission request, store factory or output.
import Foundation

enum Refusal: Error { case scope, partial, identity, labels, field, changed }

struct Entry: Codable, Equatable {
    let label: String
    let value: String
}

struct Projection: Codable, Equatable {
    let id: String
    let names: [String] // given, family, organization, job, department
    let phones, emails, urls: [Entry]

    func validate() throws {
        guard id.utf8.count == 64, id.allSatisfy({ "0123456789abcdef".contains($0) }),
              names.count == 5, !names[0].isEmpty, !names[1].isEmpty else { throw Refusal.identity }
        for values in [phones, emails, urls] {
            guard values.count <= 4, values.allSatisfy({
                ["work","mobile","home","other","unlabeled"].contains($0.label) && !$0.value.isEmpty
            }) else { throw Refusal.labels }
        }
        for s in names + (phones + emails + urls).map(\.value) {
            guard s.utf8.count <= 160, s.utf8.allSatisfy({ (32...126).contains($0) }) else {
                throw Refusal.field
            }
        }
    }
}

// No value normalization or first-value shortcut. Preserve array order and multiplicity.
struct Capture: Codable, Equatable {
    let destination: String
    let raw, unified: [Projection]
    let links: [String: String]
    let markerRaw, markerUnified: Int

    static func bind(_ target: String, raw: [Projection], unified: [Projection],
                     links: [String: String], marker: String) throws -> Capture {
        guard target.utf8.count == 64, target.allSatisfy({ "0123456789abcdef".contains($0) }),
              marker.hasSuffix("@example.org"), !marker.isEmpty else { throw Refusal.scope }
        func count(_ items: [Projection]) throws -> Int {
            guard items.count <= 8, Set(items.map(\.id)).count == items.count else {
                throw Refusal.identity
            }
            var hits = 0
            for item in items {
                try item.validate()
                hits += item.emails.filter { $0.value == marker }.count
            }
            return hits
        }
        guard Set(raw.map(\.id)) == Set(links.keys),
              Set(unified.map(\.id)) == Set(links.values) else { throw Refusal.identity }
        return try Capture(destination: target, raw: raw.sorted { $0.id < $1.id },
                           unified: unified.sorted { $0.id < $1.id }, links: links,
                           markerRaw: count(raw), markerUnified: count(unified))
    }
}

#if os(iOS) && targetEnvironment(simulator)
import Contacts
import CryptoKit

enum Observer {
    // Before any invocation require external proof of isolated synthetic scope, fresh guest,
    // writable default and independent full visibility. Keep one random key per guest off logs.
    static func inspect(store: CNContactStore, local: String, marker: String,
                        guestKey: SymmetricKey) throws -> Capture {
        let fields = [CNContactIdentifierKey, CNContactTypeKey, CNContactGivenNameKey,
                      CNContactFamilyNameKey, CNContactOrganizationNameKey, CNContactJobTitleKey,
                      CNContactDepartmentNameKey, CNContactEmailAddressesKey, CNContactPhoneNumbersKey,
                      CNContactUrlAddressesKey, CNContactNamePrefixKey, CNContactNameSuffixKey,
                      CNContactMiddleNameKey, CNContactNicknameKey, CNContactPreviousFamilyNameKey,
                      CNContactPhoneticGivenNameKey, CNContactPhoneticMiddleNameKey,
                      CNContactPhoneticFamilyNameKey, CNContactPhoneticOrganizationNameKey,
                      CNContactImageDataAvailableKey, CNContactPostalAddressesKey, CNContactDatesKey,
                      CNContactBirthdayKey, CNContactNonGregorianBirthdayKey, CNContactRelationsKey,
                      CNContactSocialProfilesKey, CNContactInstantMessageAddressesKey]
        let keys = fields.map { $0 as CNKeyDescriptor }
        func alias(_ domain: String, _ id: String) throws -> String {
            guard !id.isEmpty, guestKey.bitCount == 256 else { throw Refusal.identity }
            return HMAC<SHA256>.authenticationCode(for: Data((domain + "\0" + id).utf8), using: guestKey)
                .map { String(format: "%02x", $0) }.joined()
        }
        func scope() throws -> Data {
            guard CNContactStore.authorizationStatus(for: .contacts) == .authorized,
                  !local.isEmpty else { throw Refusal.scope }
            let all = try store.containers(matching: nil)
            guard all.count == 1, let c = all.first, c.type == .local, c.identifier == local,
                  store.defaultContainerIdentifier() == local, let token = store.currentHistoryToken,
                  !token.isEmpty else { throw Refusal.scope }
            return token
        }
        func pair(_ label: String?, _ value: String) throws -> Entry {
            let name: String
            switch label {
            case nil: name = "unlabeled"
            case CNLabelWork: name = "work"
            case CNLabelHome: name = "home"
            case CNLabelOther: name = "other"
            case CNLabelPhoneNumberMobile: name = "mobile"
            default: throw Refusal.labels
            }
            return Entry(label: name, value: value)
        }
        func project(_ c: CNContact, _ domain: String) throws -> Projection {
            guard c.areKeysAvailable(keys) else { throw Refusal.partial }
            let unused = [c.namePrefix, c.middleName, c.nameSuffix, c.nickname, c.previousFamilyName,
                          c.phoneticGivenName, c.phoneticMiddleName, c.phoneticFamilyName,
                          c.phoneticOrganizationName]
            guard c.contactType == .person, unused.allSatisfy({ $0.isEmpty }),
                  !c.imageDataAvailable, c.birthday == nil, c.nonGregorianBirthday == nil,
                  c.postalAddresses.isEmpty, c.dates.isEmpty, c.contactRelations.isEmpty,
                  c.socialProfiles.isEmpty, c.instantMessageAddresses.isEmpty else { throw Refusal.field }
            return try Projection(id: alias(domain, c.identifier),
                                  names: [c.givenName,c.familyName,c.organizationName,c.jobTitle,c.departmentName],
                                  phones: c.phoneNumbers.map { try pair($0.label, $0.value.stringValue) },
                                  emails: c.emailAddresses.map { try pair($0.label, $0.value as String) },
                                  urls: c.urlAddresses.map { try pair($0.label, $0.value as String) })
        }
        let initial = try scope()
        func stable() throws {
            guard try scope() == initial else { throw Refusal.changed }
        }
        func collect(_ unified: Bool, _ filtered: Bool) throws -> [CNContact] {
            try stable()
            let request = CNContactFetchRequest(keysToFetch: keys)
            request.unifyResults = unified
            if filtered { request.predicate = CNContact.predicateForContactsInContainer(withIdentifier: local) }
            var rows = [CNContact]()
            var overflow = false
            try store.enumerateContacts(with: request) { item, stop in
                if rows.count == 8 {
                    overflow = true
                    stop.pointee = true
                } else {
                    rows.append(item)
                }
            }
            try stable()
            guard !overflow, rows.allSatisfy({ $0.areKeysAvailable(keys) }) else { throw Refusal.partial }
            return rows
        }
        func scan(_ filtered: Bool) throws -> Capture {
            let first = try collect(false, filtered)
            let second = try collect(true, filtered)
            let raw = try first.map { try project($0, "raw") }
            let unified = try second.map { try project($0, "unified") }
            var links = [String:String]()
            for (contact, row) in zip(first, raw) {
                try stable()
                let u = try store.unifiedContact(withIdentifier: contact.identifier, keysToFetch: keys)
                let linked = try project(u, "unified")
                guard unified.contains(linked), links.updateValue(linked.id, forKey: row.id) == nil else {
                    throw Refusal.identity
                }
            }
            try stable()
            return try Capture.bind(alias("container", local), raw: raw, unified: unified,
                                    links: links, marker: marker)
        }
        let scoped = try scan(true)
        guard try scan(false) == scoped else { throw Refusal.changed }
        return scoped
    }
}
#elseif !os(Linux)
#error("Only type-check on the iOS Simulator SDK")
#endif
