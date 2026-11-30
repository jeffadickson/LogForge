import SwiftUI

@main
struct LogForgeMacApp: App {
    @StateObject private var client = LogForgeClient()
    @State private var activeTab: MacGuiTab = .events

    var body: some Scene {
        WindowGroup("LogForge for macOS") {
            ContentView(client: client, activeTab: $activeTab)
                .frame(minWidth: 1120, minHeight: 720)
        }
        .commands {
            CommandMenu("LogForge") {
                Button(client.isPaused ? "Resume Stream" : "Pause Stream") {
                    client.isPaused.toggle()
                }
                .keyboardShortcut("p", modifiers: .command)

                Button("Emit Demo Burst") {
                    Task { await client.emitDemo() }
                }
                .keyboardShortcut("d", modifiers: .command)

                Button("Clear Events") {
                    Task { await client.clearEvents() }
                }
                .keyboardShortcut("k", modifiers: .command)

                Divider()

                ForEach(Array(MacGuiTab.allCases.enumerated()), id: \.element.id) { idx, tab in
                    Button(tab.rawValue) {
                        activeTab = tab
                    }
                    .keyboardShortcut(KeyEquivalent(Character("\(idx + 1)")), modifiers: .command)
                }
            }
        }
    }
}
