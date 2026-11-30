import AppKit
import SwiftUI
import WebKit

struct WebSpaView: NSViewRepresentable {
    let urlString: String

    func makeNSView(context: Context) -> WKWebView {
        let wv = WKWebView(frame: .zero)
        if let url = URL(string: urlString) {
            wv.load(URLRequest(url: url))
        }
        return wv
    }

    func updateNSView(_ nsView: WKWebView, context: Context) {
        if let url = URL(string: urlString), nsView.url != url {
            nsView.load(URLRequest(url: url))
        }
    }
}

public struct ContentView: View {
    @ObservedObject var client: LogForgeClient
    @Binding var activeTab: MacGuiTab

    @State private var diffBaseline: String = ""
    @State private var diffTarget: String = ""
    @State private var newRuleName: String = "Error Spike"
    @State private var newRuleQuery: String = "level>=error"
    @State private var newRuleThreshold: String = "3"
    @State private var remoteAppName: String = ""
    @State private var remoteAppSpec: String = "debug"

    public init(client: LogForgeClient, activeTab: Binding<MacGuiTab>) {
        self.client = client
        self._activeTab = activeTab
    }

    public var body: some View {
        NavigationSplitView {
            sidebarView
                .frame(minWidth: 210)
        } detail: {
            VStack(spacing: 0) {
                headerBar
                tabPickerBar
                activitySparkline
                Divider()
                mainTabContent
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                footerBar
            }
            .background(Color(red: 0.043, green: 0.067, blue: 0.125))
        }
        .preferredColorScheme(.dark)
        .onAppear { client.startPolling() }
        .onDisappear { client.stopPolling() }
    }

    private var sidebarView: some View {
        List {
            Section("Collector Connection") {
                TextField("Collector URL", text: $client.baseUrl)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.caption, design: .monospaced))
                SecureField("API Token (optional)", text: $client.apiToken)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.caption, design: .monospaced))
                HStack {
                    Circle()
                        .fill(client.isConnected ? Color.green : Color.red)
                        .frame(width: 8, height: 8)
                    Text(client.engineName)
                        .font(.caption.bold())
                    Spacer()
                    Button("Reconnect") {
                        Task { await client.pollOnce() }
                    }
                    .controlSize(.small)
                }
                if !client.isConnected {
                    Button("Start Local Collector") {
                        client.spawnLocalRustCollector()
                    }
                    .controlSize(.small)
                }
            }

            Section("Machines & Runs") {
                Button("All Events (\(client.events.count))") {
                    client.selectedMachine = nil
                    client.selectedRunId = nil
                }
                .buttonStyle(.plain)
                .fontWeight(client.selectedMachine == nil ? .bold : .regular)

                ForEach(client.machines, id: \.self) { machine in
                    DisclosureGroup(machine) {
                        Button("All \(machine)") {
                            client.selectedMachine = machine
                            client.selectedRunId = nil
                        }
                        .buttonStyle(.plain)
                        ForEach(client.runs(for: machine), id: \.self) { run in
                            Button(run) {
                                client.selectedMachine = machine
                                client.selectedRunId = run
                            }
                            .buttonStyle(.plain)
                            .foregroundColor(client.selectedRunId == run ? .accentColor : .secondary)
                        }
                    }
                }
            }
        }
        .listStyle(.sidebar)
    }

    private var headerBar: some View {
        HStack(spacing: 10) {
            Text("LogForge")
                .font(.headline.bold())
            Text(client.isPaused ? "PAUSED (+\(client.pausedBufferCount))" : "LIVE")
                .font(.caption.bold())
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(client.isPaused ? Color.orange.opacity(0.35) : Color.green.opacity(0.25))
                .foregroundColor(client.isPaused ? .orange : .green)
                .cornerRadius(8)

            Text("\(client.filteredEvents.count)/\(client.events.count) evts")
                .font(.system(.caption, design: .monospaced))
                .foregroundColor(.secondary)
            Text(String(format: "%.1f%% err", client.errorRatePct))
                .font(.system(.caption, design: .monospaced))
                .foregroundColor(.red.opacity(0.85))
            Text(client.p95ElapsedMs > 0 ? String(format: "P95 %.0fms", client.p95ElapsedMs) : "P95 -")
                .font(.system(.caption, design: .monospaced))
                .foregroundColor(.cyan)

            Spacer()

            Toggle("Follow", isOn: $client.isFollowing)
                .toggleStyle(.button)
                .controlSize(.small)
            Button(client.isPaused ? "Resume" : "Pause") {
                client.isPaused.toggle()
                if !client.isPaused {
                    client.pausedBufferCount = 0
                    Task { await client.fetchEvents() }
                }
            }
            .controlSize(.small)
            Button(client.deltaMode.label) {
                client.deltaMode = client.deltaMode.next()
            }
            .controlSize(.small)
            Button("Bookmark") {
                if let id = client.selectedEventId { client.toggleBookmark(seq: id) }
            }
            .controlSize(.small)
            Button("Emit Demo") {
                Task { await client.emitDemo() }
            }
            .controlSize(.small)
            Button("Export .lfpack") {
                let panel = NSSavePanel()
                panel.nameFieldStringValue = "logforge-incident.lfpack"
                if panel.runModal() == .OK, let url = panel.url {
                    Task { await client.exportIncidentBundle(to: url) }
                }
            }
            .controlSize(.small)
            Button("Clear") {
                Task { await client.clearEvents() }
            }
            .controlSize(.small)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color(red: 0.059, green: 0.090, blue: 0.165))
    }

    private var tabPickerBar: some View {
        HStack(spacing: 8) {
            Picker("Tab", selection: $activeTab) {
                ForEach(MacGuiTab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .onChange(of: activeTab) { newTab in
                Task {
                    switch newTab {
                    case .waterfall: await client.refreshWaterfall(runId: client.selectedRunId)
                    case .patterns: await client.refreshPatterns()
                    case .bubbleUp: await client.runBubbleUp()
                    case .analytics: await client.runPipeAnalytics()
                    case .alertsControl: await client.refreshAlertsAndControl()
                    default: break
                    }
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(Color(red: 0.067, green: 0.094, blue: 0.153))
    }

    private var activitySparkline: some View {
        HStack(spacing: 8) {
            Text("ACTIVITY")
                .font(.caption2.bold())
                .foregroundColor(.secondary)
            Canvas(rendersAsynchronously: true) { ctx, size in
                let evts = client.filteredEvents
                let buckets = 40
                var inf = Array(repeating: 0, count: buckets)
                var wrn = Array(repeating: 0, count: buckets)
                var err = Array(repeating: 0, count: buckets)
                if !evts.isEmpty {
                    let minT = evts.first!.timestampEpochMs
                    let maxT = evts.last!.timestampEpochMs
                    let span = max(1.0, maxT - minT)
                    for (i, e) in evts.enumerated() {
                        let b = span <= 1.0
                            ? min(buckets - 1, (i * buckets) / max(1, evts.count))
                            : min(buckets - 1, max(0, Int(((e.timestampEpochMs - minT) / span) * Double(buckets - 1))))
                        let l = e.level.lowercased()
                        if l == "error" || l == "fatal" { err[b] += 1 }
                        else if l == "warn" || l == "warning" { wrn[b] += 1 }
                        else { inf[b] += 1 }
                    }
                }
                let maxTot = max(1, (0..<buckets).map { inf[$0] + wrn[$0] + err[$0] }.max() ?? 1)
                let bw = size.width / CGFloat(buckets)
                let barW = max(1, bw - 2)
                for i in 0..<buckets {
                    let x = CGFloat(i) * bw + 1
                    var y = size.height
                    let tot = inf[i] + wrn[i] + err[i]
                    if tot == 0 {
                        ctx.fill(Path(CGRect(x: x, y: size.height - 2, width: barW, height: 1.5)), with: .color(.gray.opacity(0.35)))
                        continue
                    }
                    for (cnt, col) in [(inf[i], Color.green), (wrn[i], Color.yellow), (err[i], Color.red)] where cnt > 0 {
                        let bh = max(1, (CGFloat(cnt) / CGFloat(maxTot)) * (size.height - 2))
                        y -= bh
                        ctx.fill(Path(CGRect(x: x, y: max(0, y), width: barW, height: bh)), with: .color(col))
                    }
                }
            }
            .frame(height: 22)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 4)
        .background(Color(red: 0.059, green: 0.090, blue: 0.165))
    }

    @ViewBuilder
    private var mainTabContent: some View {
        switch activeTab {
        case .events: eventsTab
        case .waterfall: waterfallTab
        case .timeline: timelineTab
        case .patterns: patternsTab
        case .bubbleUp: bubbleUpTab
        case .analytics: analyticsTab
        case .alertsControl: alertsControlTab
        case .webSpa: WebSpaView(urlString: client.baseUrl)
        }
    }

    private var eventsTab: some View {
        VSplitView {
            VStack(spacing: 0) {
                HStack {
                    TextField("Filter: ClipNumber=42 ElapsedMs>500 SupplyVoltage>3000mV OR regex:/timeout/i", text: $client.searchQuery)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.body, design: .monospaced))
                    Toggle("Artifacts Only", isOn: $client.onlyArtifacts)
                        .controlSize(.small)
                }
                .padding(8)

                let list = client.filteredEvents
                List(Array(list.enumerated()), id: \.element.id, selection: $client.selectedEventId) { idx, evt in
                    let prev = idx > 0 ? list[idx - 1] : nil
                    HStack(spacing: 8) {
                        Text("#\(evt.id)")
                            .frame(width: 48, alignment: .trailing)
                            .foregroundColor(.secondary)
                        Text(client.formatTime(for: evt, prev: prev))
                            .frame(width: 96, alignment: .leading)
                        Text(evt.shortLevel)
                            .frame(width: 36)
                            .fontWeight(.bold)
                            .foregroundColor(evt.levelColor)
                        Text(evt.stage ?? "-")
                            .frame(width: 100, alignment: .leading)
                            .foregroundColor(.cyan)
                            .lineLimit(1)
                        Text(evt.elapsedMs.map { String(format: "%.1fms", $0) } ?? "")
                            .frame(width: 64, alignment: .trailing)
                            .foregroundColor(.yellow)
                        Text(evt.message)
                            .lineLimit(1)
                        Spacer()
                        if !evt.artifacts.isEmpty {
                            Text("[\(evt.artifacts.count) ART]")
                                .foregroundColor(.orange)
                        }
                    }
                    .font(.system(size: 12, design: .monospaced))
                }
            }

            inspectorPane
                .frame(minHeight: 180)
        }
    }

    private var inspectorPane: some View {
        Group {
            if let selId = client.selectedEventId,
               let evt = client.events.first(where: { $0.id == selId }) {
                TabView {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("#\(evt.id) [\(evt.level)] \(evt.logger) • \(evt.machine)/\(evt.runId ?? "-")")
                                .font(.system(.caption, design: .monospaced).bold())
                                .foregroundColor(.cyan)
                            Text(evt.message)
                                .font(.system(.body, design: .monospaced))
                                .textSelection(.enabled)
                            if let ex = evt.exception, !ex.isEmpty {
                                Text("Exception:\n\(ex)")
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundColor(.red)
                                    .textSelection(.enabled)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                    }
                    .tabItem { Text("Overview") }

                    List(evt.properties.sorted(by: { $0.key < $1.key }), id: \.key) { k, v in
                        HStack {
                            Text(k).bold().frame(width: 180, alignment: .leading)
                            Text(v).textSelection(.enabled)
                        }
                        .font(.system(.caption, design: .monospaced))
                    }
                    .tabItem { Text("Properties (\(evt.properties.count))") }

                    ScrollView(.horizontal) {
                        HStack(spacing: 12) {
                            ForEach(evt.artifacts) { art in
                                VStack {
                                    if art.kind == "screenshot", let url = client.artifactUrl(seq: evt.id, index: art.index) {
                                        AsyncImage(url: url) { img in
                                            img.resizable().scaledToFit()
                                        } placeholder: {
                                            ProgressView()
                                        }
                                        .frame(width: 240, height: 140)
                                        .cornerRadius(6)
                                    }
                                    Text("\(art.kind): \(art.label ?? art.path)")
                                        .font(.caption2)
                                        .lineLimit(1)
                                }
                            }
                        }
                        .padding(10)
                    }
                    .tabItem { Text("Artifacts (\(evt.artifacts.count))") }

                    ScrollView {
                        Text(evt.rawJson)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(10)
                    }
                    .tabItem { Text("Raw JSON") }
                }
            } else {
                Text("Select an event to inspect properties, SharpUnits, screenshots, and raw JSON.")
                    .foregroundColor(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private var waterfallTab: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(String(format: "Stage Waterfall (Total: %.1f ms)", client.waterfallTotalMs))
                    .font(.headline)
                Button("Refresh") { Task { await client.refreshWaterfall(runId: client.selectedRunId) } }
                Spacer()
                Picker("Base", selection: $diffBaseline) {
                    ForEach(client.availableRuns, id: \.self) { Text($0).tag($0) }
                }.frame(width: 170)
                Picker("Target", selection: $diffTarget) {
                    ForEach(client.availableRuns, id: \.self) { Text($0).tag($0) }
                }.frame(width: 170)
                Button("Diff Runs") {
                    Task { await client.runDiff(baseline: diffBaseline, target: diffTarget) }
                }
            }
            HSplitView {
                List(client.waterfallBars) { bar in
                    HStack {
                        Text(bar.stage).frame(width: 140, alignment: .leading).bold()
                        GeometryReader { geo in
                            let total = max(1.0, client.waterfallTotalMs)
                            let x = CGFloat(bar.startOffsetMs / total) * geo.size.width
                            let w = max(6, CGFloat(bar.durationMs / total) * geo.size.width)
                            RoundedRectangle(cornerRadius: 3)
                                .fill(bar.errorCount > 0 ? Color.red : Color.cyan)
                                .frame(width: min(w, geo.size.width - x), height: 14)
                                .offset(x: x)
                        }
                        .frame(height: 16)
                        Text(String(format: "%.1f ms (%d evts)", bar.durationMs, bar.eventCount))
                            .font(.system(.caption, design: .monospaced))
                            .frame(width: 130, alignment: .trailing)
                    }
                }
                VStack(alignment: .leading) {
                    Text(client.diffSummary).font(.caption).foregroundColor(.cyan).padding(.horizontal, 8)
                    List(client.diffRows) { row in
                        HStack {
                            Text(row.stage).frame(width: 110, alignment: .leading)
                            Text(String(format: "%.1f → %.1f ms (%+.1f)", row.baselineAvgMs, row.targetAvgMs, row.deltaMs))
                                .foregroundColor(row.deltaMs > 0 ? .red : .green)
                            Spacer()
                            Text(row.status).foregroundColor(.secondary)
                        }
                        .font(.system(.caption, design: .monospaced))
                    }
                }
            }
        }
        .padding(10)
    }

    private var timelineTab: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Synchronized Latency Timeline & Screenshot Filmstrip")
                .font(.headline)
            Canvas(rendersAsynchronously: true) { ctx, size in
                let pts = client.filteredEvents.compactMap { e -> (LogEventModel, Double)? in
                    guard let ms = e.elapsedMs else { return nil }
                    return (e, ms)
                }
                guard !pts.isEmpty else { return }
                let maxV = max(1.0, pts.map(\.1).max() ?? 1.0)
                var path = Path()
                for (i, pair) in pts.enumerated() {
                    let x = 16 + (pts.count <= 1 ? size.width / 2 : CGFloat(i) / CGFloat(pts.count - 1) * (size.width - 32))
                    let y = size.height - 16 - CGFloat(pair.1 / maxV) * (size.height - 32)
                    if i == 0 { path.move(to: CGPoint(x: x, y: y)) } else { path.addLine(to: CGPoint(x: x, y: y)) }
                    let col: Color = pair.0.level.lowercased() == "error" ? .red : .cyan
                    ctx.fill(Path(ellipseIn: CGRect(x: x - 3, y: y - 3, width: 6, height: 6)), with: .color(col))
                }
                ctx.stroke(path, with: .color(.cyan), lineWidth: 1.8)
            }
            .frame(minHeight: 180)
            .background(Color(red: 0.035, green: 0.055, blue: 0.102))
            .cornerRadius(6)

            ScrollView(.horizontal) {
                HStack(spacing: 10) {
                    ForEach(client.filteredEvents.filter { !$0.artifacts.isEmpty }.prefix(24)) { evt in
                        if let shot = evt.artifacts.first(where: { $0.kind == "screenshot" }),
                           let url = client.artifactUrl(seq: evt.id, index: shot.index) {
                            Button {
                                client.selectedEventId = evt.id
                                activeTab = .events
                            } label: {
                                VStack {
                                    AsyncImage(url: url) { img in
                                        img.resizable().scaledToFill()
                                    } placeholder: {
                                        Color.gray.opacity(0.2)
                                    }
                                    .frame(width: 110, height: 64)
                                    .clipped()
                                    .cornerRadius(4)
                                    Text("#\(evt.id) \(evt.stage ?? evt.shortLevel)")
                                        .font(.system(.caption2, design: .monospaced))
                                }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
            .frame(height: 92)
        }
        .padding(10)
    }

    private var patternsTab: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Drain3-Lite Log Pattern Mining").font(.headline)
                Spacer()
                Button("Refresh Patterns") { Task { await client.refreshPatterns() } }
            }
            List(client.patterns) { p in
                HStack {
                    Text(p.id).frame(width: 55, alignment: .leading).foregroundColor(.secondary)
                    Text("\(p.count)").frame(width: 50, alignment: .trailing).bold()
                    Text(String(format: "%.1f%%", p.percentage)).frame(width: 55, alignment: .trailing)
                    if p.isNew {
                        Text("NEW").font(.caption2.bold()).padding(.horizontal, 4).background(Color.blue).cornerRadius(3)
                    }
                    Text(p.template).lineLimit(1)
                }
                .font(.system(.caption, design: .monospaced))
            }
        }
        .padding(10)
    }

    private var bubbleUpTab: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                TextField("Anomaly Query (e.g. level>=error)", text: $client.bubbleUpQuery)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                Button("Analyze BubbleUp") { Task { await client.runBubbleUp() } }
            }
            Text(client.bubbleUpSummary).font(.caption).foregroundColor(.cyan)
            List(client.bubbleUpRows) { row in
                HStack {
                    Text(row.field).frame(width: 130, alignment: .leading).bold()
                    Text(row.value).frame(minWidth: 160, alignment: .leading)
                    Spacer()
                    Text(String(format: "Sel %.1f%% | Base %.1f%% | Δ %+.1f%%", row.selectionPct, row.baselinePct, row.deltaPct))
                        .foregroundColor(row.deltaPct > 0 ? .red : .green)
                }
                .font(.system(.caption, design: .monospaced))
            }
        }
        .padding(10)
    }

    private var analyticsTab: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                TextField("Pipe query", text: $client.analyticsQuery)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                Button("Run") { Task { await client.runPipeAnalytics() } }
                Button("By Stage") {
                    client.analyticsQuery = "| stats count(), avg(ElapsedMs), p95(ElapsedMs) by Stage | sort count desc"
                    Task { await client.runPipeAnalytics() }
                }
                Button("Top Loggers") {
                    client.analyticsQuery = "| top 10 Logger"
                    Task { await client.runPipeAnalytics() }
                }
            }
            Text(client.analyticsSummary).font(.caption).foregroundColor(.cyan)
            List(Array(client.analyticsRows.enumerated()), id: \.offset) { _, row in
                HStack {
                    ForEach(client.analyticsColumns, id: \.self) { col in
                        Text("\(col): \(row[col] ?? "")")
                            .frame(minWidth: 100, alignment: .leading)
                    }
                }
                .font(.system(.caption, design: .monospaced))
            }
        }
        .padding(10)
    }

    private var alertsControlTab: some View {
        HSplitView {
            VStack(alignment: .leading, spacing: 8) {
                Text("Live Alert Rules & Trigger History").font(.headline)
                HStack {
                    TextField("Name", text: $newRuleName).textFieldStyle(.roundedBorder)
                    TextField("Query", text: $newRuleQuery).textFieldStyle(.roundedBorder)
                    TextField("Thr", text: $newRuleThreshold).frame(width: 48).textFieldStyle(.roundedBorder)
                    Button("Add Rule") {
                        let thr = Int(newRuleThreshold) ?? 1
                        Task { await client.addAlertRule(name: newRuleName, query: newRuleQuery, threshold: thr) }
                    }
                }
                List {
                    Section("Rules (\(client.alertRules.count))") {
                        ForEach(client.alertRules) { r in
                            Text("\(r.name) — \(r.query) (thr \(r.thresholdCount) / \(r.windowSeconds)s)")
                                .font(.system(.caption, design: .monospaced))
                        }
                    }
                    Section("Recent Triggers (\(client.alertHistory.count))") {
                        ForEach(client.alertHistory) { h in
                            Text("[\(h.ruleName)] count=\(h.matchCount) #\(h.sampleSeq): \(h.message)")
                                .font(.system(.caption, design: .monospaced))
                                .foregroundColor(.red)
                        }
                    }
                }
            }
            .padding(10)

            VStack(alignment: .leading, spacing: 8) {
                Text("Remote Level Control (LOGFORGE_FILTER) v\(client.remoteVersion)").font(.headline)
                TextField("Default Filter Spec", text: $client.remoteDefaultSpec)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                HStack {
                    TextField("App Name", text: $remoteAppName).textFieldStyle(.roundedBorder)
                    TextField("App Spec", text: $remoteAppSpec).textFieldStyle(.roundedBorder)
                }
                HStack {
                    Button("Apply Level Control") {
                        Task {
                            await client.applyRemoteLevelControl(
                                defaultSpec: client.remoteDefaultSpec,
                                appName: remoteAppName,
                                appSpec: remoteAppSpec
                            )
                        }
                    }
                    Button("Refresh") { Task { await client.refreshAlertsAndControl() } }
                }
                List(client.remoteAppSpecs.sorted(by: { $0.key < $1.key }), id: \.key) { k, v in
                    HStack {
                        Text(k).bold()
                        Spacer()
                        Text(v).foregroundColor(.cyan)
                    }
                    .font(.system(.caption, design: .monospaced))
                }
            }
            .padding(10)
        }
    }

    private var footerBar: some View {
        HStack {
            Text(client.statusMessage)
                .font(.system(.caption2, design: .monospaced))
                .foregroundColor(.secondary)
            Spacer()
            Text(client.baseUrl)
                .font(.system(.caption2, design: .monospaced))
                .foregroundColor(.secondary)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(Color(red: 0.035, green: 0.055, blue: 0.102))
    }
}
