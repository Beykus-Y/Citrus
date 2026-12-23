import SwiftUI
import NetworkExtension

private let demoYAML = """
ipv6: true
mode: rule
log-level: info
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - https://1.1.1.1/dns-query
tun:
  enable: true
  stack: mips
  auto-route: false
  auto-detect-interface: false
  mtu: 1500
  dns-hijack:
    - any:53
rules:
  - MATCH,DIRECT
"""

@main
struct CitrusDemoApp: App {
    var body: some Scene {
        WindowGroup { DemoView() }
    }
}

struct DemoView: View {
    @State private var manager: NETunnelProviderManager?
    @State private var yaml = demoYAML
    @State private var message = "Disconnected"
    @State private var busy = false

    var body: some View {
        NavigationView {
            VStack(alignment: .leading) {
                Text("Powered by Citrus")
                    .font(.headline)
                Text("Public PacketFlow SDK example. Direct route, no external proxy by default.")
                TextEditor(text: $yaml)
                    .font(.system(.caption, design: .monospaced))
                    .border(Color.secondary)
                Text(message).accessibilityIdentifier("status")
                HStack {
                    Button("Connect") { connect() }.disabled(busy)
                    Spacer()
                    Button("Disconnect") { manager?.connection.stopVPNTunnel() }
                }
            }
            .padding()
            .navigationTitle("Citrus SDK")
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
            updateStatus()
        }
        .task {
            do {
                manager = try await NETunnelProviderManager.loadAllFromPreferences()
                    .first(where: { ($0.protocolConfiguration as? NETunnelProviderProtocol)?
                        .providerBundleIdentifier == providerBundleID })
                updateStatus()
            } catch { message = error.localizedDescription }
        }
    }

    private var providerBundleID: String {
        (Bundle.main.bundleIdentifier ?? "org.citrus.sdk.demo") + ".PacketTunnel"
    }

    private func connect() {
        busy = true
        Task { @MainActor in
            defer { busy = false }
            do {
                let profile = manager ?? NETunnelProviderManager()
                let config = NETunnelProviderProtocol()
                config.providerBundleIdentifier = providerBundleID
                config.serverAddress = "Citrus SDK demo"
                // Sample YAML contains no credentials. Production hosts should
                // store their confidential configuration in private shared storage.
                config.providerConfiguration = ["yaml": yaml]
                profile.protocolConfiguration = config
                profile.localizedDescription = "Citrus SDK Demo"
                profile.isEnabled = true
                try await profile.saveToPreferences()
                try await profile.loadFromPreferences()
                manager = profile
                try profile.connection.startVPNTunnel()
                updateStatus()
            } catch {
                message = error.localizedDescription
            }
        }
    }

    private func updateStatus() {
        guard let status = manager?.connection.status else { message = "Disconnected"; return }
        switch status {
        case .invalid: message = "Invalid profile"
        case .disconnected: message = "Disconnected"
        case .connecting: message = "Connecting…"
        case .connected: message = "Connected"
        case .reasserting: message = "Network reconnecting…"
        case .disconnecting: message = "Disconnecting…"
        @unknown default: message = "Unknown state"
        }
    }
}
