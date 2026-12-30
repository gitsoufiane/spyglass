import Foundation
import SpyglassCore
import SwiftUI

struct AgentSetupSheet: View {
    let store: InspectorStore
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Label("AI Agent & Skill Setup", systemImage: "sparkles")
                    .font(.title3.bold())
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }

            GroupBox("1. Local Pi Skill") {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        Circle()
                            .fill(store.isPiSkillInstalled ? Color.green : Color.orange)
                            .frame(width: 8, height: 8)
                        Text(store.isPiSkillInstalled
                             ? "Installed at ~/.pi/agent/skills/spyglass/SKILL.md"
                             : "Not installed yet")
                            .font(.caption)
                        Spacer()
                    }
                    HStack(spacing: 8) {
                        Button(store.isPiSkillInstalled ? "Update Pi Skill" : "Install Pi Skill") {
                            store.installPiSkill()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)

                        Button("Copy Skill Markdown") {
                            store.copySkillMarkdown()
                        }
                        .controlSize(.small)

                        Button("Open ~/.spyglass/") {
                            store.openLogsFolder()
                        }
                        .controlSize(.small)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 2)
            }

            GroupBox("2. Instructions for Any AI Agent (Install CLI + Add Skill)") {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Give this prompt to Pi, Claude Code, Codex, Cursor, or any coding agent:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    ScrollView {
                        Text(store.agentSetupPrompt())
                            .font(.system(size: 11, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                    }
                    .frame(height: 165)
                    .background(Color.primary.opacity(0.05))
                    .clipShape(RoundedRectangle(cornerRadius: 6))

                    HStack(spacing: 8) {
                        Button("Copy Install & Skill Instructions") {
                            store.copyAgentSetupPrompt()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)

                        Button("Copy Live Audit Prompt") {
                            store.copyAIAnalysisPrompt()
                        }
                        .controlSize(.small)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 2)
            }

            if let msg = store.statusMessage {
                Text(msg)
                    .font(.caption)
                    .foregroundStyle(.green)
            }
        }
        .padding(18)
        .frame(width: 560)
    }
}

extension InspectorStore {
    static func defaultPiSkillPath() -> String {
        let agentDir = ProcessInfo.processInfo.environment["PI_CODING_AGENT_DIR"]
            ?? "\(SpyglassPaths.invokingUserInfo().home)/.pi/agent"
        return "\(agentDir)/skills/spyglass/SKILL.md"
    }

    func copyAIAnalysisPrompt() {
        SpyglassPaths.ensureAgentSymlink()
        refreshSummarySnapshot()
        let cliPath = cliExecutablePath()
        let prompt = """
        Analyze my Mac's recorded network traffic using Spyglass:
        - Health check: \(cliPath) status --json
        - Security audit: \(cliPath) audit --json
        - Read-only SQL: \(cliPath) schema --json && \(cliPath) sql "SELECT ..." --json
        - Live summary JSON: ~/.spyglass/summary.json
        - Streaming events JSONL: ~/.spyglass/events.jsonl
        - Full SQLite WAL database: ~/.spyglass/spyglass.sqlite

        Check for suspicious apps, unsigned binaries, unexpected incoming connections, high uploads, PID churn, or unwanted telemetry.
        """
        copyText(prompt, label: "AI audit prompt")
    }

    func agentSetupPrompt() -> String {
        """
        Install Spyglass on this Mac and add its skill so you can inspect and audit all network traffic autonomously:

        1. Install Spyglass via Homebrew (skip if `which spyglass` already works):
           brew tap gitsoufiane/spyglass https://github.com/gitsoufiane/spyglass
           brew install gitsoufiane/spyglass/spyglass

        2. Install the Spyglass skill:
           spyglass skill install
           (For Pi, this writes ~/.pi/agent/skills/spyglass/SKILL.md; run /reload afterwards. For another agent, run `spyglass skill print` and save it to your skills folder.)

        3. Verify autonomous access:
           spyglass status --json
           spyglass audit --json

        Logs live at ~/.spyglass/ (summary.json, events.jsonl, spyglass.sqlite) and require no sudo to read.
        """
    }

    func copyAgentSetupPrompt() {
        SpyglassPaths.ensureAgentSymlink()
        copyText(agentSetupPrompt(), label: "agent setup & skill instructions")
    }

    func installPiSkill() {
        let cliPath = cliExecutablePath()
        guard FileManager.default.isExecutableFile(atPath: cliPath) else {
            lastError = "Bundled spyglass CLI not found at \(cliPath)"
            return
        }
        Task {
            let result = await Task.detached { () -> String? in
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: cliPath)
                proc.arguments = ["skill", "install"]
                let errPipe = Pipe()
                proc.standardError = errPipe
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    if proc.terminationStatus == 0 { return nil }
                    let data = errPipe.fileHandleForReading.readDataToEndOfFile()
                    return String(bytes: data, encoding: .utf8) ?? "skill install failed"
                } catch {
                    return error.localizedDescription
                }
            }.value
            self.isPiSkillInstalled = FileManager.default.fileExists(atPath: Self.defaultPiSkillPath())
            if let errorText = result {
                self.lastError = errorText
            } else {
                self.statusMessage = "Installed skill to ~/.pi/agent/skills/spyglass/SKILL.md (run /reload in Pi)"
            }
        }
    }

    func copySkillMarkdown() {
        let cliPath = cliExecutablePath()
        guard FileManager.default.isExecutableFile(atPath: cliPath) else {
            lastError = "Bundled spyglass CLI not found at \(cliPath)"
            return
        }
        Task {
            let output = await Task.detached { () -> String? in
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: cliPath)
                proc.arguments = ["skill", "print"]
                let outPipe = Pipe()
                proc.standardOutput = outPipe
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    guard proc.terminationStatus == 0 else { return nil }
                    let data = outPipe.fileHandleForReading.readDataToEndOfFile()
                    return String(bytes: data, encoding: .utf8)
                } catch {
                    return nil
                }
            }.value
            if let markdown = output, !markdown.isEmpty {
                self.copyText(markdown, label: "SKILL.md content")
            } else {
                self.lastError = "Failed to read skill markdown from spyglass CLI"
            }
        }
    }
}
