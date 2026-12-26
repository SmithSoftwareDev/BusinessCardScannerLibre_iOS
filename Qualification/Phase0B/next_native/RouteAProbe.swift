// Disposable Route A v3. Isolated iOS Simulator only.
#if !os(iOS) || !targetEnvironment(simulator)
#error("BCSL qualification requires an iOS Simulator.")
#endif
import SwiftUI
import Foundation
import UIKit
import Contacts
import ContactsUI

@main
@MainActor
struct ProbeApp: App {
    var body: some Scene { WindowGroup { ProbeHome() } }
}

private struct Trial: Identifiable {
    let id = UUID()
    let marker: String
}

private struct Attestation: Equatable {
    let arm: Int
    let grant: CNAuthorizationStatus
}

@MainActor
private enum Gate {
    static var consumed = false
    static func canRun(_ arm: Int, _ s: CNAuthorizationStatus) -> Bool {
        // Never count an already-granted launch as an A01–A05 fresh trial.
        if (1...5).contains(arm) { return s == .notDetermined }
        guard (6...12).contains(arm) else { return false }
        if s == .authorized { return true }
        if #available(iOS 18, *), s == .limited { return true }
        return false
    }
    static func name(_ s: CNAuthorizationStatus) -> String {
        if s == .notDetermined { return "notDetermined" }
        if s == .authorized { return "authorized" }
        if s == .denied { return "denied" }
        if s == .restricted { return "restricted" }
        if #available(iOS 18, *), s == .limited { return "limited" }
        return "unknown"
    }
}

@MainActor
private struct ProbeHome: View {
    @State private var approval: Attestation?
    @State private var arm = 0
    @State private var presented: Trial?
    @State private var attempt: UUID?
    @State private var hasCallback = false
    @State private var retired = false
    @State private var log: [String] = []
    @Environment(\.scenePhase) private var phase
    private var status: CNAuthorizationStatus { CNContactStore.authorizationStatus(for: .contacts) }
    private var marker: String { String(format: "bcs-b02-a%02d", arm) }
    private func note(_ event: String) {
        let tag = attempt.map { String($0.uuidString.prefix(8)) } ?? "launch"
        let s = status
        log.append("\(log.count + 1) \(tag) \(event) auth=\(Gate.name(s))(\(s.rawValue))")
    }
    private var eligible: Bool {
        phase == .active && attempt == nil && !Gate.consumed && Gate.canRun(arm, status)
    }
    private var attestation: Binding<Bool> {
        Binding(get: {
            approval == Attestation(arm: arm, grant: status)
        }, set: { checked in
            approval = checked && eligible ? Attestation(arm: arm, grant: status) : nil
        })
    }
    private func begin() {
        let s = status
        guard attempt == nil, phase == .active, !Gate.consumed, Gate.canRun(arm, s),
              approval == Attestation(arm: arm, grant: s) else {
            approval = nil
            note("blocked")
            return
        }
        Gate.consumed = true
        let value = Trial(marker: marker)
        attempt = value.id
        approval = nil
        note("A\(arm) handoff requested")
        presented = value
    }
    var body: some View {
        NavigationStack {
            Form {
                Section("One synthetic trial per process") {
                    Text("Dedicated simulator only. Verify the destination independently. Never grant full access to make a test work.")
                    Picker("Trial", selection: $arm) {
                        Text("Choose an arm").tag(0)
                        Text("A01 · Cancel").tag(1)
                        Text("A02 · Save").tag(2)
                        Text("A03 · Repeat save").tag(3)
                        Text("A04 · Edit then save").tag(4)
                        Text("A05 · Edit then cancel").tag(5)
                        ForEach(6...12, id: \.self) { number in
                            Text(verbatim: String(format: "A%02d · Existing grant control", number)).tag(number)
                        }
                    }
                    .disabled(attempt != nil || Gate.consumed)
                    .onChange(of: arm) { _, _ in approval = nil }
                    if arm != 0 { Text(verbatim: "\(marker)@example.org") }
                    Text("Status: \(Gate.name(status)) (\(status.rawValue))")
                    if arm != 0 && !Gate.canRun(arm, status) && attempt == nil {
                        Text("Blocked for this grant. A01–A05 require a fresh state. A06–A12 are preauthorized controls only.")
                    }
                    if attempt == nil {
                        Toggle("Verified isolation, S00 and zero matches for this marker", isOn: attestation)
                            .disabled(!eligible)
                        Button("Open new-contact editor") { begin() }
                            .disabled(!eligible || !attestation.wrappedValue)
                    } else {
                        Text("Do not retry. Inspect the independent destination count, fields and sentinel. No store result is inferred here.")
                    }
                }
                Section("Events processed on screen") {
                    ForEach(log, id: \.self) { row in Text(verbatim: row) }
                }
            }.navigationTitle("Route A · v3")
        }
        .onAppear { if log.isEmpty { note("home appeared") } }
        .onChange(of: phase) { _, newPhase in
            if newPhase != .active { approval = nil }
            note(newPhase == .active ? "active" : (newPhase == .background ? "background" : "inactive"))
        }
        .sheet(item: $presented, onDismiss: {
            guard attempt != nil, !retired else { return }
            retired = true
            note(hasCallback ? "dismissed after callback" : "dismissed without resolved callback")
        }) { t in
            NewContactSheet(trial: t) { token, contactPresent in
                guard token == attempt, presented?.id == token, !retired, !hasCallback else {
                    note("ignored stale or duplicate event")
                    return
                }
                hasCallback = true
                note(contactPresent ? "delegate returned contact" : "delegate returned nil")
                presented = nil
            }
            .interactiveDismissDisabled()
        }
    }
}

@MainActor
private struct NewContactSheet: UIViewControllerRepresentable {
    let trial: Trial
    let finish: @MainActor (UUID, Bool) -> Void
    func makeCoordinator() -> EditorDelegate { EditorDelegate(token: trial.id, finish: finish) }
    func makeUIViewController(context: Context) -> UINavigationController {
        let c = CNMutableContact()
        c.givenName = "Mira"
        c.familyName = "Vale"
        c.organizationName = "Cypress Example Works"
        c.jobTitle = "Project Lead"
        c.departmentName = "Design"
        c.phoneNumbers = [
            CNLabeledValue(label: CNLabelWork, value: CNPhoneNumber(stringValue: "+1 225 555 0101")),
            CNLabeledValue(label: CNLabelPhoneNumberMobile, value: CNPhoneNumber(stringValue: "+1 225 555 0102"))
        ]
        c.emailAddresses = [CNLabeledValue(label: CNLabelWork, value: "\(trial.marker)@example.org" as NSString)]
        c.urlAddresses = [CNLabeledValue(label: CNLabelWork, value: "https://example.org/Mira" as NSString)]
        let controller = CNContactViewController(forNewContact: c)
        controller.contactStore = context.coordinator.store
        controller.delegate = context.coordinator
        controller.allowsActions = false
        context.coordinator.current = controller
        return UINavigationController(rootViewController: controller)
    }
    func updateUIViewController(_ uiViewController: UINavigationController, context: Context) {}
    static func dismantleUIViewController(_ vc: UINavigationController, coordinator: EditorDelegate) {
        coordinator.current?.delegate = nil
        coordinator.current = nil
    }
}

@MainActor
private final class EditorDelegate: NSObject, CNContactViewControllerDelegate {
    let store = CNContactStore()
    let token: UUID
    let finish: @MainActor (UUID, Bool) -> Void
    weak var current: CNContactViewController?
    init(token: UUID, finish: @escaping @MainActor (UUID, Bool) -> Void) {
        self.token = token
        self.finish = finish
        super.init()
    }
    nonisolated func contactViewController(_ viewController: CNContactViewController,
                                          didCompleteWith contact: CNContact?) {
        // Only scalar observations cross the actor boundary. No contact object or field read-back.
        let source = ObjectIdentifier(viewController)
        let present = contact != nil
        Task { @MainActor [weak self] in
            guard let self, let current = self.current, ObjectIdentifier(current) == source else { return }
            self.finish(self.token, present)
        }
    }
    nonisolated func contactViewController(_ viewController: CNContactViewController,
                                          shouldPerformDefaultActionFor property: CNContactProperty) -> Bool { false }
}
