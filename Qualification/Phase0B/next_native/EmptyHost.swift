// Host for the isolated XCTest bundle only. No editor actions or contact queries.
#if !os(iOS) || !targetEnvironment(simulator)
#error("BCSL qualification host requires an iOS Simulator.")
#endif
import SwiftUI

@main
@MainActor
struct EmptyHost: App {
    var body: some Scene {
        WindowGroup {
            Text("Synthetic XCTest host. See the Xcode test report.")
        }
    }
}
