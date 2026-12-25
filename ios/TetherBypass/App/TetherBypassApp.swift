import SwiftUI

@main
struct TetherBypassApp: App {
    @StateObject private var controller = ProxyController()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(controller)
        }
    }
}
