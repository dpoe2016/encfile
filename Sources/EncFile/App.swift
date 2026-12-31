import SwiftUI
import AppKit
import UniformTypeIdentifiers

// MARK: - EncFile Hauptapp
//
// Deutsche Oberfläche: Dateien per Drag & Drop oder Auswahldialog hinzufügen,
// mit Passwort (PBKDF2 + AES-256-GCM) oder Schlüsseldatei verschlüsseln/entschlüsseln.

@main
struct EncFileApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        WindowGroup {
            ContentView()
        }
        .windowResizability(.contentSize)
    }
}

// MARK: - App-Delegate und Finder-Dienste
//
// Stellt zwei In-App-Dienste bereit (Info.plist → NSServices), die über
// Rechtsklick → Dienste in Finder aufgerufen werden können:
//   serviceEncryptFiles / serviceDecryptFiles
// Die Dienste laden die markierten Dateien in das Hauptfenster;
// Passwort oder Schlüsseldatei wird dann wie gewohnt im UI gewählt.

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    /// Dateien, die per Dienst übergeben wurden und noch nicht ans Modell gereicht wurden,
    /// falls der Dienst eintrifft, bevor der Launch abgeschlossen ist.
    private var pendingServiceFiles: [URL] = []
    private var didFinishLaunch = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        didFinishLaunch = true
        applyPendingServiceFiles()
    }

    // MARK: Diénste-Handler (NSMessage aus der Info.plist)

    @objc func serviceEncryptFiles(_ pboard: NSPasteboard, userData: String, error: AutoreleasingUnsafeMutablePointer<NSString>) {
        handleServiceRequest(pboard: pboard, error: error)
    }

    @objc func serviceDecryptFiles(_ pboard: NSPasteboard, userData: String, error: AutoreleasingUnsafeMutablePointer<NSString>) {
        handleServiceRequest(pboard: pboard, error: error)
    }

    private func handleServiceRequest(pboard: NSPasteboard, error: AutoreleasingUnsafeMutablePointer<NSString>) {
        let urls = fileURLs(from: pboard)
        guard !urls.isEmpty else {
            error.pointee = NSString(string: "Es wurden keine Dateien übergeben.")
            return
        }
        pendingServiceFiles = urls
        applyPendingServiceFiles()
    }

    private func applyPendingServiceFiles() {
        guard !pendingServiceFiles.isEmpty else { return }
        let urls = pendingServiceFiles
        pendingServiceFiles = []

        VaultModel.shared.loadForService(urls)
        NSApp.activate(ignoringOtherApps: true)

        if let window = NSApp.windows.first {
            window.makeKeyAndOrderFront(nil)
        } else if didFinishLaunch {
            // Alle Fenster geschlossen: neues WindowGroup-Fenster öffnen.
            NSApp.sendAction(#selector(NSApplication.newWindowForTab(_:)), to: nil, from: nil)
        }
        // Beim frischen Launch zeigt SwiftUI das Fenster automatisch.
    }

    private func fileURLs(from pboard: NSPasteboard) -> [URL] {
        // Legacy-Dateiliste (NSFilenamesPboardType)
        if let paths = pboard.propertyList(forType: NSPasteboard.PasteboardType("NSFilesPboardType")) as? [String] {
            return paths.map { URL(fileURLWithPath: $0) }
        }
        // Moderne Datei-URLs (public.file-url), einzeln oder als Liste
        if let paths = pboard.propertyList(forType: .fileURL) as? [String] {
            return paths.map { URL(fileURLWithPath: $0) }
        }
        if let path = pboard.string(forType: .fileURL) {
            return [URL(fileURLWithPath: path)]
        }
        return []
    }
}

// MARK: - Modell

enum CredentialMode: String, CaseIterable, Identifiable {
    case password
    case keyfile

    var id: String { rawValue }
}

@MainActor
final class VaultModel: ObservableObject {
    /// Geteiltes Modell, damit auch die Finder-Dienste (AppDelegate) darauf zugreifen können.
    static let shared = VaultModel()

    private init() {}

    @Published var files: [URL] = []
    @Published var credentialMode: CredentialMode = .password
    @Published var password: String = ""
    @Published var passwordConfirmation: String = ""
    @Published var keyfileURL: URL?
    @Published var deleteOriginals = false
    @Published var isWorking = false
    @Published var statusText: String?
    @Published var alertMessage: String?

    // MARK: Dateiverwaltung

    func addFile(_ url: URL) {
        guard !files.contains(url) else { return }
        files.append(url)
        statusText = nil
    }

    func removeFile(_ url: URL) {
        files.removeAll { $0 == url }
    }

    /// Lädt Dateien, die per Finder-Dienst übergeben wurden.
    func loadForService(_ urls: [URL]) {
        for url in urls where !files.contains(url) {
            files.append(url)
        }
        statusText = "Dateien und/oder Ordner über den Finder-Dienst geladen — bitte Zugangsdaten angeben und Verschlüsseln bzw. Entschlüsseln starten."
        password = ""
        passwordConfirmation = ""
    }

    func chooseFiles() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = true
        panel.canChooseFiles = true
        panel.message = "Wählen Sie die zu verarbeitenden Dateien oder Ordner"
        if panel.runModal() == .OK {
            for url in panel.urls {
                addFile(url)
            }
        }
    }

    func chooseKeyfile() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.message = "Wählen Sie die EncFile-Schlüsseldatei"
        if panel.runModal() == .OK, let url = panel.url {
            keyfileURL = url
            statusText = nil
        }
    }

    func createKeyfile() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Schlüssel.\(EncFile.keyFileExtension)"
        panel.message = "Speicherort für die neue Schlüsseldatei"
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try EncFile.generateKeyfile(into: url)
                keyfileURL = url
                statusText = "Neue Schlüsseldatei erstellt: \(url.lastPathComponent)"
            } catch {
                statusText = error.localizedDescription
            }
        }
    }

    // MARK: Verarbeitung

    func process(encrypting: Bool) {
        guard !files.isEmpty else {
            statusText = "Keine Dateien oder Ordner ausgewählt."
            return
        }
        switch credentialMode {
        case .password:
            guard !password.isEmpty else {
                statusText = "Bitte ein Passwort eingeben."
                return
            }
            guard password == passwordConfirmation else {
                statusText = "Die Passwörter stimmen nicht überein."
                return
            }
        case .keyfile:
            guard keyfileURL != nil else {
                statusText = "Bitte eine Schlüsseldatei wählen oder erstellen."
                return
            }
        }

        isWorking = true
        statusText = nil

        let snapshot = files
        let pw = password
        let keyfile = credentialMode == .keyfile ? keyfileURL : nil
        let removeOriginals = deleteOriginals

        DispatchQueue.global(qos: .userInitiated).async { [self] in
            var successes = 0
            var failures: [String] = []

            for file in snapshot {
                var isDirectory: ObjCBool = false
                let isDir = FileManager.default.fileExists(atPath: file.path, isDirectory: &isDirectory) && isDirectory.boolValue
                do {
                    if encrypting {
                        let targetName = isDir
                            ? EncFile.encryptedFolderName(for: file)
                            : EncFile.encryptedName(for: file)
                        let target = Self.uniqueURL(in: file.deletingLastPathComponent(), named: targetName)
                        if isDir {
                            if let keyfile {
                                try EncFile.encryptFolder(inputURL: file, to: target, keyfileURL: keyfile)
                            } else {
                                try EncFile.encryptFolder(inputURL: file, to: target, password: pw)
                            }
                        } else {
                            if let keyfile {
                                try EncFile.encrypt(inputURL: file, to: target, keyfileURL: keyfile)
                            } else {
                                try EncFile.encrypt(inputURL: file, to: target, password: pw)
                            }
                        }
                    } else if EncFile.isFolderArchive(file) {
                        // Ordner-Archiv: entpackt in einen neuen Ordner mit dem Originalnamen.
                        let target = Self.uniqueURL(in: file.deletingLastPathComponent(), named: EncFile.decryptedName(for: file))
                        if let keyfile {
                            try EncFile.decryptFolder(inputURL: file, to: target, keyfileURL: keyfile)
                        } else {
                            try EncFile.decryptFolder(inputURL: file, to: target, password: pw)
                        }
                    } else {
                        let target = Self.uniqueURL(in: file.deletingLastPathComponent(), named: EncFile.decryptedName(for: file))
                        if let keyfile {
                            try EncFile.decrypt(inputURL: file, to: target, keyfileURL: keyfile)
                        } else {
                            try EncFile.decrypt(inputURL: file, to: target, password: pw)
                        }
                    }
                    if removeOriginals {
                        try? FileManager.default.removeItem(at: file)
                    }
                    successes += 1
                } catch {
                    failures.append("\(file.lastPathComponent): \(error.localizedDescription)")
                }
            }

            let remainingFiles = removeOriginals ? [] : snapshot
            DispatchQueue.main.async {
                self.isWorking = false
                self.statusText = failures.isEmpty
                    ? "Fertig: \(successes) Element(e) verarbeitet."
                    : "Fertig: \(successes) verarbeitet, \(failures.count) Fehler."
                if !failures.isEmpty {
                    self.alertMessage = failures.joined(separator: "\n")
                }
                self.files = remainingFiles
                self.password = ""
                self.passwordConfirmation = ""
            }
        }
    }

    /// Liefert eine eindeutige Zieldatei (hängt bei Namenskonflikten " 2", " 3" … an).
    nonisolated static func uniqueURL(in directory: URL, named name: String) -> URL {
        var candidate = directory.appendingPathComponent(name)
        guard FileManager.default.fileExists(atPath: candidate.path) else { return candidate }
        let nsName = name as NSString
        let base = nsName.deletingPathExtension
        let ext = nsName.pathExtension
        var counter = 2
        while true {
            let candidateName = ext.isEmpty ? "\(base) \(counter)" : "\(base) \(counter).\(ext)"
            candidate = directory.appendingPathComponent(candidateName)
            if !FileManager.default.fileExists(atPath: candidate.path) { return candidate }
            counter += 1
        }
    }
}

// MARK: - Oberfläche

struct ContentView: View {
    @ObservedObject private var model = VaultModel.shared
    @State private var isDropTargeted = false

    var body: some View {
        VStack(spacing: 16) {
            header

            dropZone

            Divider()

            Picker("Verschlüsselungsart", selection: $model.credentialMode) {
                Text("Passwort").tag(CredentialMode.password)
                Text("Schlüsseldatei").tag(CredentialMode.keyfile)
            }
            .pickerStyle(.segmented)
            .frame(width: 340)

            credentialInput

            Toggle("Originaldatei nach erfolgreicher Verarbeitung löschen", isOn: $model.deleteOriginals)
                .toggleStyle(.checkbox)

            Divider()

            actionButtons

            if model.isWorking {
                ProgressView()
                    .controlSize(.small)
            } else if let status = model.statusText {
                Text(status)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        .padding(24)
        .frame(minWidth: 540, idealWidth: 560, minHeight: 640)
        .navigationTitle("EncFile")
        .alert("EncFile", isPresented: Binding(
            get: { model.alertMessage != nil },
            set: { if !$0 { model.alertMessage = nil } }
        )) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.alertMessage ?? "")
        }
    }

    private var header: some View {
        VStack(spacing: 4) {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 40))
                .foregroundStyle(.tint)
            Text("EncFile")
                .font(.largeTitle.bold())
            Text("Dateien und Ordner sicher verschlüsseln und entschlüsseln")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }

    private var dropZone: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(style: StrokeStyle(lineWidth: 1.5, dash: [6]))
                .foregroundStyle(isDropTargeted ? Color.accentColor : Color.secondary.opacity(0.5))
                .background(
                    RoundedRectangle(cornerRadius: 12)
                        .fill(isDropTargeted ? Color.accentColor.opacity(0.08) : Color.clear)
                )

            if model.files.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "arrow.down.doc.fill")
                        .font(.title)
                        .foregroundStyle(.secondary)
                    Text("Dateien oder Ordner hierher ziehen")
                    Text("oder klicken zum Auswählen")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .foregroundStyle(.secondary)
            } else {
                ScrollView {
                    VStack(spacing: 4) {
                        ForEach(model.files, id: \.self) { url in
                            HStack(spacing: 8) {
                                Image(systemName: Self.iconName(for: url))
                                    .foregroundStyle(.secondary)
                                Text(url.lastPathComponent)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer()
                                Button {
                                    model.removeFile(url)
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                                .help("Entfernen")
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                        }
                    }
                    .padding(8)
                }
                .frame(maxHeight: 180)
            }
        }
        .frame(height: 220)
        .contentShape(Rectangle())
        .onTapGesture {
            model.chooseFiles()
        }
        .onDrop(of: [UTType.fileURL], isTargeted: $isDropTargeted) { providers, _ in
            for provider in providers {
                _ = provider.loadObject(ofClass: URL.self) { url, _ in
                    guard let url else { return }
                    DispatchQueue.main.async {
                        model.addFile(url)
                    }
                }
            }
            return true
        }
    }

    @ViewBuilder
    private var credentialInput: some View {
        switch model.credentialMode {
        case .password:
            VStack(spacing: 8) {
                SecureField("Passwort", text: $model.password)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 340)
                SecureField("Passwort bestätigen", text: $model.passwordConfirmation)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 340)
            }
        case .keyfile:
            HStack(spacing: 8) {
                Image(systemName: "key.fill")
                    .foregroundStyle(.secondary)
                Text(model.keyfileURL?.path ?? "Keine Schlüsseldatei gewählt")
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .foregroundStyle(.secondary)
                    .frame(width: 260, alignment: .leading)
                Button("Wählen…") { model.chooseKeyfile() }
                Button("Neu erstellen…") { model.createKeyfile() }
            }
            .frame(height: 24)
        }
    }

    private var actionButtons: some View {
        HStack(spacing: 12) {
            Button {
                model.process(encrypting: true)
            } label: {
                Label("Verschlüsseln", systemImage: "lock.fill")
                    .frame(minWidth: 150)
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.isWorking || model.files.isEmpty)

            Button {
                model.process(encrypting: false)
            } label: {
                Label("Entschlüsseln", systemImage: "lock.open.fill")
                    .frame(minWidth: 150)
            }
            .disabled(model.isWorking || model.files.isEmpty)
        }
        .font(.title3)
    }

    /// Symbol für die Dateiliste: Ordner, EncFile oder normale Datei.
    private static func iconName(for url: URL) -> String {
        var isDirectory: ObjCBool = false
        if FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory), isDirectory.boolValue {
            return "folder.fill"
        }
        return EncFile.isEncFile(url) ? "lock.doc.fill" : "doc.fill"
    }
}