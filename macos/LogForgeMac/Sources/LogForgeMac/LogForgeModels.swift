import Foundation
import SwiftUI

public enum MacGuiTab: String, CaseIterable, Identifiable {
    case events = "Events"
    case waterfall = "Waterfall & Diff"
    case timeline = "Timeline"
    case patterns = "Patterns"
    case bubbleUp = "BubbleUp"
    case analytics = "Analytics"
    case alertsControl = "Alerts & Control"
    case webSpa = "Web SPA"

    public var id: String { rawValue }
}

public enum DeltaTimeMode: Int, CaseIterable {
    case utc = 0
    case deltaPrev = 1
    case deltaAnchor = 2

    public var label: String {
        switch self {
        case .utc: return "Time: UTC"
        case .deltaPrev: return "Time: Δprev"
        case .deltaAnchor: return "Time: Δanchor"
        }
    }

    public func next() -> DeltaTimeMode {
        DeltaTimeMode(rawValue: (rawValue + 1) % 3) ?? .utc
    }
}

public struct LogArtifactModel: Identifiable, Hashable {
    public let id = UUID()
    public let kind: String
    public let path: String
    public let label: String?
    public let index: Int
}

public struct LogEventModel: Identifiable, Hashable {
    public let id: Int64
    public let timestampUtc: String
    public let timestampEpochMs: Double
    public let level: String
    public let logger: String
    public let message: String
    public let exception: String?
    public let machine: String
    public let runId: String?
    public let stage: String?
    public let elapsedMs: Double?
    public let properties: [String: String]
    public let artifacts: [LogArtifactModel]
    public let rawJson: String

    public var shortLevel: String {
        switch level.lowercased() {
        case "trace": return "TRC"
        case "debug": return "DBG"
        case "info": return "INF"
        case "warn", "warning": return "WRN"
        case "error": return "ERR"
        case "fatal", "critical": return "FTL"
        default: return level.prefix(3).uppercased()
        }
    }

    public var levelColor: Color {
        switch level.lowercased() {
        case "trace": return .gray
        case "debug": return Color(red: 0.38, green: 0.65, blue: 0.98)
        case "info": return Color(red: 0.20, green: 0.83, blue: 0.60)
        case "warn", "warning": return Color(red: 0.98, green: 0.75, blue: 0.14)
        case "error": return Color(red: 0.97, green: 0.44, blue: 0.44)
        case "fatal", "critical": return Color(red: 0.91, green: 0.47, blue: 0.98)
        default: return .primary
        }
    }
}

public struct WaterfallBarModel: Identifiable {
    public let id = UUID()
    public let stage: String
    public let startOffsetMs: Double
    public let durationMs: Double
    public let eventCount: Int
    public let errorCount: Int
    public let logger: String
}

public struct StageDiffRowModel: Identifiable {
    public let id = UUID()
    public let stage: String
    public let baselineAvgMs: Double
    public let targetAvgMs: Double
    public let deltaMs: Double
    public let targetErrors: Int
    public let status: String
}

public struct PatternClusterModel: Identifiable {
    public let id: String
    public let count: Int
    public let percentage: Double
    public let errorCount: Int
    public let isNew: Bool
    public let template: String
}

public struct BubbleUpRowModel: Identifiable {
    public let id = UUID()
    public let field: String
    public let value: String
    public let selectionPct: Double
    public let baselinePct: Double
    public let deltaPct: Double
    public let divergenceScore: Double
}

public struct AlertRuleModel: Identifiable {
    public let id: String
    public let name: String
    public let query: String
    public let thresholdCount: Int
    public let windowSeconds: Int
}

public struct AlertTriggerModel: Identifiable {
    public let id: String
    public let ruleName: String
    public let matchCount: Int
    public let sampleSeq: Int64
    public let message: String
}

@MainActor
public final class LogForgeClient: ObservableObject {
    @Published public var baseUrl: String = "http://127.0.0.1:5178"
    @Published public var apiToken: String = ""
    @Published public var isConnected: Bool = false
    @Published public var engineName: String = "Disconnected"
    @Published public var statusMessage: String = "Connecting to LogForge collector..."

    @Published public var events: [LogEventModel] = []
    @Published public var selectedEventId: Int64?
    @Published public var selectedMachine: String?
    @Published public var selectedRunId: String?
    @Published public var searchQuery: String = ""
    @Published public var onlyArtifacts: Bool = false
    @Published public var isPaused: Bool = false
    @Published public var isFollowing: Bool = true
    @Published public var pausedBufferCount: Int = 0
    @Published public var deltaMode: DeltaTimeMode = .utc
    @Published public var bookmarks: Set<Int64> = []
    @Published public var anchorSeq: Int64?

    @Published public var waterfallBars: [WaterfallBarModel] = []
    @Published public var waterfallTotalMs: Double = 0
    @Published public var availableRuns: [String] = []
    @Published public var diffRows: [StageDiffRowModel] = []
    @Published public var diffSummary: String = "Select two runs and click Diff Runs."

    @Published public var patterns: [PatternClusterModel] = []
    @Published public var bubbleUpQuery: String = "level>=error"
    @Published public var bubbleUpRows: [BubbleUpRowModel] = []
    @Published public var bubbleUpSummary: String = "Click Analyze to run BubbleUp divergence."

    @Published public var analyticsQuery: String = "| stats count(), avg(ElapsedMs), p95(ElapsedMs) by Stage | sort count desc"
    @Published public var analyticsColumns: [String] = []
    @Published public var analyticsRows: [[String: String]] = []
    @Published public var analyticsChartHint: String = "table"
    @Published public var analyticsSummary: String = "Run a pipe query to aggregate logs."

    @Published public var alertRules: [AlertRuleModel] = []
    @Published public var alertHistory: [AlertTriggerModel] = []
    @Published public var remoteDefaultSpec: String = "info"
    @Published public var remoteVersion: Int = 1
    @Published public var remoteAppSpecs: [String: String] = [:]

    private var pollTimer: Timer?
    private var lastSeq: Int64 = 0

    public init() {}

    public func startPolling() {
        stopPolling()
        Task { await pollOnce() }
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.75, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.pollOnce()
            }
        }
    }

    public func stopPolling() {
        pollTimer?.invalidate()
        pollTimer = nil
    }

    public var filteredEvents: [LogEventModel] {
        events.filter { evt in
            if let m = selectedMachine, !m.isEmpty, evt.machine != m { return false }
            if let r = selectedRunId, !r.isEmpty, evt.runId != r { return false }
            if onlyArtifacts && evt.artifacts.isEmpty { return false }
            let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !q.isEmpty {
                let hay = "\(evt.level) \(evt.logger) \(evt.machine) \(evt.runId ?? "") \(evt.stage ?? "") \(evt.message)".lowercased()
                if !hay.contains(q) { return false }
            }
            return true
        }
    }

    public var errorRatePct: Double {
        let list = filteredEvents
        guard !list.isEmpty else { return 0 }
        let errs = list.filter { $0.level.lowercased() == "error" || $0.level.lowercased() == "fatal" }.count
        return 100.0 * Double(errs) / Double(list.count)
    }

    public var p95ElapsedMs: Double {
        let vals = filteredEvents.compactMap(\.elapsedMs).sorted()
        guard !vals.isEmpty else { return 0 }
        let idx = min(vals.count - 1, Int(Double(vals.count - 1) * 0.95))
        return vals[idx]
    }

    public var machines: [String] {
        Array(Set(events.map(\.machine))).sorted()
    }

    public func runs(for machine: String) -> [String] {
        Array(Set(events.filter { $0.machine == machine }.compactMap(\.runId))).sorted()
    }

    public func toggleBookmark(seq: Int64) {
        if bookmarks.contains(seq) {
            bookmarks.remove(seq)
            statusMessage = "Removed bookmark #\(seq)"
        } else {
            bookmarks.insert(seq)
            anchorSeq = seq
            statusMessage = "Bookmarked #\(seq) (set as Δanchor)"
        }
    }

    public func formatTime(for evt: LogEventModel, prev: LogEventModel?) -> String {
        let base: String
        switch deltaMode {
        case .utc:
            if let tIdx = evt.timestampUtc.firstIndex(of: "T") {
                base = String(evt.timestampUtc[evt.timestampUtc.index(after: tIdx)...].prefix(12))
            } else {
                base = String(evt.timestampUtc.prefix(12))
            }
        case .deltaPrev:
            if let prev {
                base = Self.formatDelta(evt.timestampEpochMs - prev.timestampEpochMs)
            } else {
                base = "+0.0ms"
            }
        case .deltaAnchor:
            if let anchorId = anchorSeq, let anchor = events.first(where: { $0.id == anchorId }) {
                base = Self.formatDelta(evt.timestampEpochMs - anchor.timestampEpochMs)
            } else {
                base = String(evt.timestampUtc.prefix(12))
            }
        }
        return bookmarks.contains(evt.id) ? "★ \(base)" : base
    }

    private static func formatDelta(_ ms: Double) -> String {
        let sign = ms >= 0 ? "+" : "-"
        let a = abs(ms)
        if a < 1000 { return String(format: "%@%.1fms", sign, a) }
        if a < 60_000 { return String(format: "%@%.2fs", sign, a / 1000.0) }
        return String(format: "%@%.2fm", sign, a / 60_000.0)
    }

    private func makeRequest(path: String, method: String = "GET", body: Data? = nil) -> URLRequest? {
        let trimmed = baseUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let url = URL(string: "\(trimmed)\(path)") else { return nil }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.timeoutInterval = 3.0
        if !apiToken.isEmpty {
            req.setValue("Bearer \(apiToken)", forHTTPHeaderField: "Authorization")
        }
        if let body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return req
    }

    public func pollOnce() async {
        guard let healthReq = makeRequest(path: "/api/health") else { return }
        do {
            let (hData, _) = try await URLSession.shared.data(for: healthReq)
            if let obj = try? JSONSerialization.jsonObject(with: hData) as? [String: Any] {
                isConnected = true
                engineName = (obj["engine"] as? String) ?? "LogForge"
                let latest = (obj["latestSequenceId"] as? NSNumber)?.int64Value ?? 0
                if isPaused {
                    pausedBufferCount = max(0, Int(latest - lastSeq))
                    return
                }
                if latest != lastSeq || events.isEmpty {
                    await fetchEvents()
                    lastSeq = latest
                }
            }
        } catch {
            isConnected = false
            engineName = "Offline"
            statusMessage = "Waiting for LogForge at \(baseUrl) (run `logforge-rs web --demo`)"
        }
    }

    public func fetchEvents() async {
        guard let req = makeRequest(path: "/api/events?limit=2000") else { return }
        do {
            let (data, _) = try await URLSession.shared.data(for: req)
            guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let arr = root["events"] as? [[String: Any]] else { return }
            let parsed = arr.compactMap(Self.parseEvent)
            self.events = parsed
            self.availableRuns = Array(Set(parsed.compactMap(\.runId))).sorted()
            if isFollowing, let last = parsed.last {
                selectedEventId = last.id
            }
            statusMessage = "Connected (\(engineName)) • \(parsed.count) events"
        } catch {
            statusMessage = "Failed to fetch events: \(error.localizedDescription)"
        }
    }

    public func emitDemo() async {
        guard let req = makeRequest(path: "/api/demo", method: "POST") else { return }
        _ = try? await URLSession.shared.data(for: req)
        await fetchEvents()
        statusMessage = "Emitted demo burst + PNG & Playwright trace"
    }

    public func clearEvents() async {
        guard let req = makeRequest(path: "/api/clear", method: "POST") else { return }
        _ = try? await URLSession.shared.data(for: req)
        events = []
        selectedEventId = nil
        statusMessage = "Cleared log buffer"
    }

    public func refreshWaterfall(runId: String? = nil) async {
        let q = runId.map { "?runId=\($0.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? $0)" } ?? ""
        guard let req = makeRequest(path: "/api/analyze/waterfall\(q)") else { return }
        guard let (data, _) = try? await URLSession.shared.data(for: req),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        waterfallTotalMs = (obj["totalDurationMs"] as? NSNumber)?.doubleValue ?? 0
        if let bars = obj["bars"] as? [[String: Any]] {
            waterfallBars = bars.map { b in
                WaterfallBarModel(
                    stage: (b["stage"] as? String) ?? "-",
                    startOffsetMs: (b["startOffsetMs"] as? NSNumber)?.doubleValue ?? 0,
                    durationMs: (b["durationMs"] as? NSNumber)?.doubleValue ?? 0,
                    eventCount: (b["eventCount"] as? NSNumber)?.intValue ?? 0,
                    errorCount: (b["errorCount"] as? NSNumber)?.intValue ?? 0,
                    logger: (b["logger"] as? String) ?? ""
                )
            }
        }
    }

    public func runDiff(baseline: String, target: String) async {
        let b = baseline.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? baseline
        let t = target.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? target
        guard let req = makeRequest(path: "/api/analyze/run-diff?baseline=\(b)&target=\(t)") else { return }
        guard let (data, _) = try? await URLSession.shared.data(for: req),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        let totalDelta = (obj["totalDeltaMs"] as? NSNumber)?.doubleValue ?? 0
        diffSummary = String(format: "%@ → %@ | Total Δ: %+.1f ms", baseline, target, totalDelta)
        if let stages = obj["stages"] as? [[String: Any]] {
            diffRows = stages.map { s in
                StageDiffRowModel(
                    stage: (s["stage"] as? String) ?? "-",
                    baselineAvgMs: (s["baselineAvgMs"] as? NSNumber)?.doubleValue ?? 0,
                    targetAvgMs: (s["targetAvgMs"] as? NSNumber)?.doubleValue ?? 0,
                    deltaMs: (s["deltaMs"] as? NSNumber)?.doubleValue ?? 0,
                    targetErrors: (s["targetErrors"] as? NSNumber)?.intValue ?? 0,
                    status: (s["status"] as? String) ?? ""
                )
            }
        }
    }

    public func refreshPatterns() async {
        guard let req = makeRequest(path: "/api/analyze/patterns?max=50") else { return }
        guard let (data, _) = try? await URLSession.shared.data(for: req),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else { return }
        patterns = arr.map { p in
            PatternClusterModel(
                id: (p["patternId"] as? String) ?? UUID().uuidString,
                count: (p["count"] as? NSNumber)?.intValue ?? 0,
                percentage: (p["percentage"] as? NSNumber)?.doubleValue ?? 0,
                errorCount: (p["errorCount"] as? NSNumber)?.intValue ?? 0,
                isNew: (p["isNew"] as? Bool) ?? false,
                template: (p["template"] as? String) ?? ""
            )
        }
    }

    public func runBubbleUp() async {
        let payload = try? JSONSerialization.data(withJSONObject: ["query": bubbleUpQuery])
        guard let req = makeRequest(path: "/api/analyze/bubbleup", method: "POST", body: payload),
              let (data, _) = try? await URLSession.shared.data(for: req),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        let sel = (obj["selectionCount"] as? NSNumber)?.intValue ?? 0
        let base = (obj["baselineCount"] as? NSNumber)?.intValue ?? 0
        var rows: [BubbleUpRowModel] = []
        if let dims = obj["dimensions"] as? [[String: Any]] {
            for dim in dims {
                let field = (dim["field"] as? String) ?? "-"
                let div = (dim["divergenceScore"] as? NSNumber)?.doubleValue ?? 0
                if let deltas = dim["topDeltas"] as? [[String: Any]] {
                    for d in deltas.prefix(3) {
                        rows.append(BubbleUpRowModel(
                            field: field,
                            value: (d["value"] as? String) ?? "-",
                            selectionPct: (d["selectionPct"] as? NSNumber)?.doubleValue ?? 0,
                            baselinePct: (d["baselinePct"] as? NSNumber)?.doubleValue ?? 0,
                            deltaPct: (d["deltaPct"] as? NSNumber)?.doubleValue ?? 0,
                            divergenceScore: div
                        ))
                    }
                }
            }
        }
        bubbleUpRows = rows
        bubbleUpSummary = "Selection: \(sel) vs Baseline: \(base) (\(rows.count) top deltas)"
    }

    public func runPipeAnalytics() async {
        let payload = try? JSONSerialization.data(withJSONObject: ["query": analyticsQuery])
        guard let req = makeRequest(path: "/api/analyze/pipe", method: "POST", body: payload),
              let (data, _) = try? await URLSession.shared.data(for: req),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        analyticsColumns = (obj["columns"] as? [String]) ?? []
        analyticsChartHint = (obj["chartHint"] as? String) ?? "table"
        let matched = (obj["matchedEvents"] as? NSNumber)?.intValue ?? 0
        if let rawRows = obj["rows"] as? [[String: Any]] {
            analyticsRows = rawRows.map { row in
                var dict: [String: String] = [:]
                for (k, v) in row { dict[k] = "\(v)" }
                return dict
            }
        }
        analyticsSummary = "Matched \(matched) events → \(analyticsRows.count) rows (chart: \(analyticsChartHint))"
    }

    public func refreshAlertsAndControl() async {
        if let req = makeRequest(path: "/api/alerts"),
           let (data, _) = try? await URLSession.shared.data(for: req),
           let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
            alertRules = arr.map { r in
                AlertRuleModel(
                    id: (r["id"] as? String) ?? UUID().uuidString,
                    name: (r["name"] as? String) ?? "Rule",
                    query: (r["query"] as? String) ?? "",
                    thresholdCount: (r["thresholdCount"] as? NSNumber)?.intValue ?? 1,
                    windowSeconds: (r["windowSeconds"] as? NSNumber)?.intValue ?? 60
                )
            }
        }
        if let req = makeRequest(path: "/api/alerts/history"),
           let (data, _) = try? await URLSession.shared.data(for: req),
           let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
            alertHistory = arr.map { h in
                AlertTriggerModel(
                    id: (h["id"] as? String) ?? UUID().uuidString,
                    ruleName: (h["ruleName"] as? String) ?? "",
                    matchCount: (h["matchCount"] as? NSNumber)?.intValue ?? 0,
                    sampleSeq: (h["sampleSeq"] as? NSNumber)?.int64Value ?? 0,
                    message: (h["message"] as? String) ?? ""
                )
            }
        }
        if let req = makeRequest(path: "/api/control/levels"),
           let (data, _) = try? await URLSession.shared.data(for: req),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            remoteVersion = (obj["version"] as? NSNumber)?.intValue ?? 1
            remoteDefaultSpec = (obj["defaultFilterSpec"] as? String) ?? ""
            remoteAppSpecs = (obj["applicationSpecs"] as? [String: String]) ?? [:]
        }
    }

    public func addAlertRule(name: String, query: String, threshold: Int) async {
        let payload = try? JSONSerialization.data(withJSONObject: [
            "name": name,
            "query": query,
            "thresholdCount": threshold,
            "windowSeconds": 60,
            "cooldownSeconds": 30
        ])
        guard let req = makeRequest(path: "/api/alerts", method: "POST", body: payload) else { return }
        _ = try? await URLSession.shared.data(for: req)
        await refreshAlertsAndControl()
    }

    public func applyRemoteLevelControl(defaultSpec: String, appName: String, appSpec: String) async {
        var specs = remoteAppSpecs
        if !appName.trimmingCharacters(in: .whitespaces).isEmpty && !appSpec.trimmingCharacters(in: .whitespaces).isEmpty {
            specs[appName.trimmingCharacters(in: .whitespaces)] = appSpec.trimmingCharacters(in: .whitespaces)
        }
        let payload = try? JSONSerialization.data(withJSONObject: [
            "defaultFilterSpec": defaultSpec,
            "applicationSpecs": specs
        ])
        guard let req = makeRequest(path: "/api/control/levels", method: "POST", body: payload) else { return }
        _ = try? await URLSession.shared.data(for: req)
        await refreshAlertsAndControl()
        statusMessage = "Updated remote LOGFORGE_FILTER level control"
    }

    public func exportIncidentBundle(to destinationUrl: URL) async {
        guard let req = makeRequest(path: "/api/export/bundle") else { return }
        do {
            let (data, _) = try await URLSession.shared.data(for: req)
            try data.write(to: destinationUrl, options: .atomic)
            statusMessage = "Exported .lfpack bundle (\(data.count) bytes) to \(destinationUrl.lastPathComponent)"
        } catch {
            statusMessage = "Failed to export .lfpack: \(error.localizedDescription)"
        }
    }

    public func spawnLocalRustCollector() {
        let candidates = [
            "/usr/local/bin/logforge-rs",
            "/opt/homebrew/bin/logforge-rs",
            Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("logforge-rs").path,
            FileManager.default.currentDirectoryPath + "/rust/logforge-viewer/target/release/logforge-rs"
        ]
        guard let bin = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
            statusMessage = "logforge-rs binary not found; start manually with `cargo run -- web --demo`"
            return
        }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.arguments = ["web", "--port", "5178", "--demo"]
        do {
            try proc.run()
            statusMessage = "Started local logforge-rs collector on :5178"
        } catch {
            statusMessage = "Could not spawn logforge-rs: \(error.localizedDescription)"
        }
    }

    public func artifactUrl(seq: Int64, index: Int) -> URL? {
        let trimmed = baseUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        var q = "\(trimmed)/api/artifacts/file?seq=\(seq)&index=\(index)"
        if !apiToken.isEmpty { q += "&token=\(apiToken)" }
        return URL(string: q)
    }

    private static func parseEvent(_ dict: [String: Any]) -> LogEventModel? {
        let seq = (dict["sequenceId"] as? NSNumber)?.int64Value ?? 0
        let ts = (dict["timestampUtc"] as? String) ?? ""
        let epoch = parseIsoEpochMs(ts)
        let level = (dict["level"] as? String) ?? "Info"
        let logger = (dict["logger"] as? String) ?? ""
        let message = (dict["message"] as? String) ?? ""
        let exception = dict["exception"] as? String
        let machine = (dict["machine"] as? String) ?? "LOCAL"
        let runId = dict["runId"] as? String
        let stage = dict["stage"] as? String
        let elapsed = (dict["elapsedMs"] as? NSNumber)?.doubleValue

        var props: [String: String] = [:]
        if let p = dict["properties"] as? [String: Any] {
            for (k, v) in p { props[k] = "\(v)" }
        }
        var arts: [LogArtifactModel] = []
        if let a = dict["artifacts"] as? [[String: Any]] {
            for (idx, item) in a.enumerated() {
                arts.append(LogArtifactModel(
                    kind: (item["kind"] as? String) ?? "file",
                    path: (item["path"] as? String) ?? "",
                    label: item["label"] as? String,
                    index: idx
                ))
            }
        }
        let rawData = try? JSONSerialization.data(withJSONObject: dict, options: [.prettyPrinted, .sortedKeys])
        let rawJson = rawData.flatMap { String(data: $0, encoding: .utf8) } ?? "{}"
        return LogEventModel(
            id: seq,
            timestampUtc: ts,
            timestampEpochMs: epoch,
            level: level,
            logger: logger,
            message: message,
            exception: exception,
            machine: machine,
            runId: runId,
            stage: stage,
            elapsedMs: elapsed,
            properties: props,
            artifacts: arts,
            rawJson: rawJson
        )
    }

    private static func parseIsoEpochMs(_ iso: String) -> Double {
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = fmt.date(from: iso) { return d.timeIntervalSince1970 * 1000.0 }
        fmt.formatOptions = [.withInternetDateTime]
        if let d = fmt.date(from: iso) { return d.timeIntervalSince1970 * 1000.0 }
        return 0
    }
}
