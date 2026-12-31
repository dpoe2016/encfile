import AppKit
import UniformTypeIdentifiers

// MARK: - EncFile Finder-Quick-Action
//
// Wird über Rechtsklick → Schnelle Aktionen in Finder aufgerufen.
// Der Principal Class (siehe Info.plist: NSExtensionPrincipalClass) ist ein
// NSViewController, dessen Ansicht vom System als kleines Fenster über dem
// Finder dargestellt wird.
//
// Wichtige Details:
// - Die Ausgabe wird in das .itemReplacementDirectory geschrieben.
// - Es werden nur die Ausgabe-ItemProvider zurückgegeben (ohne die Eingabe),
//   dadurch ersetzt das Ergebnis die Originaldatei.
// - @objc(EncFileQuickActionHandler) stellt sicher, dass NSClassFromString den
//   Namen aus der Info.plist exakt findet.

@objc(EncFileQuickActionHandler)
final class EncFileQuickActionHandler: NSViewController, NSExtensionRequestHandling {

    private var extensionContext: NSExtensionContext?
    private var inputURL: URL?
    private var keyfileURL: URL?

    // UI-Elemente
    private let fileTitleLabel = NSTextField(labelWithString: "Wird geladen …")
    private let operationControl = NSSegmentedControl(
        labels: ["Verschlüsseln", "Entschlüsseln"],
        trackingMode: .selectOne, target: nil, action: nil
    )
    private let credentialControl = NSSegmentedControl(
        labels: ["Passwort", "Schlüsseldatei"],
        trackingMode: .selectOne, target: nil, action: nil
    )
    private let passwordField = NSSecureTextField()
    private let keyfileButton = NSButton(title: "Schlüsseldatei wählen…", target: nil, action: nil)
    private let keyfileStatusLabel = NSTextField(labelWithString: "")
    private let runButton = NSButton(title: "Verarbeiten", target: nil, action: nil)
    private let cancelButton = NSButton(title: "Abbrechen", target: nil, action: nil)
    private let spinner = NSProgressSpinner(style: .spinning)

    // MARK: NSExtensionRequestHandling

    func beginRequest(with context: NSExtensionContext) {
        self.extensionContext = context
        _ = self.view // Ansicht erzwingen, damit die UI bereitsteht

        guard let item = context.inputItems.first as? NSExtensionItem,
              let attachment = item.attachments?.first else {
            context.cancelRequest(withError: CocoaError(.fileReadUnknown))
            return
        }

        loadAttachment(attachment) { [weak self] url in
            guard let self else { return }
            DispatchQueue.main.async {
                if let url {
                    self.inputURL = url
                    self.fileTitleLabel.stringValue = url.lastPathComponent
                    let encrypted = EncFile.isEncFile(url) || EncFile.hasEncFileExtension(url)
                    self.operationControl.selectedSegment = encrypted ? 1 : 0
                    self.runButton.isEnabled = true
                } else {
                    self.fileTitleLabel.stringValue = "Datei konnte nicht geladen werden"
                }
            }
        }
    }

    // MARK: Ansicht

    private final class FlippedView: NSView {
        override var isFlipped: Bool { true }
    }

    override func loadView() {
        let root = FlippedView(frame: NSRect(x: 0, y: 0, width: 320, height: 270))

        fileTitleLabel.frame = NSRect(x: 10, y: 10, width: 300, height: 18)
        fileTitleLabel.font = .boldSystemFont(ofSize: 13)
        fileTitleLabel.alignment = .center
        fileTitleLabel.lineBreakMode = .byTruncatingMiddle
        root.addSubview(fileTitleLabel)

        operationControl.frame = NSRect(x: 30, y: 38, width: 260, height: 24)
        operationControl.selectedSegment = 0
        root.addSubview(operationControl)

        credentialControl.frame = NSRect(x: 30, y: 70, width: 260, height: 24)
        credentialControl.selectedSegment = 0
        credentialControl.target = self
        credentialControl.action = #selector(credentialChanged)
        root.addSubview(credentialControl)

        passwordField.frame = NSRect(x: 30, y: 104, width: 260, height: 24)
        passwordField.placeholderString = "Passwort"
        root.addSubview(passwordField)

        keyfileButton.frame = NSRect(x: 30, y: 104, width: 180, height: 24)
        keyfileButton.target = self
        keyfileButton.action = #selector(chooseKeyfile)
        keyfileButton.isHidden = true
        root.addSubview(keyfileButton)

        keyfileStatusLabel.frame = NSRect(x: 215, y: 107, width: 95, height: 16)
        keyfileStatusLabel.font = .systemFont(ofSize: 11)
        keyfileStatusLabel.textColor = .secondaryLabelColor
        keyfileStatusLabel.lineBreakMode = .byTruncatingMiddle
        keyfileStatusLabel.isHidden = true
        root.addSubview(keyfileStatusLabel)

        cancelButton.frame = NSRect(x: 60, y: 230, width: 100, height: 30)
        cancelButton.target = self
        cancelButton.action = #selector(cancelAction)
        root.addSubview(cancelButton)

        runButton.frame = NSRect(x: 170, y: 230, width: 110, height: 30)
        runButton.target = self
        runButton.action = #selector(runAction)
        runButton.keyEquivalent = "\r"
        runButton.isEnabled = false
        root.addSubview(runButton)

        spinner.frame = NSRect(x: 152, y: 180, width: 16, height: 16)
        spinner.isHidden = true
        root.addSubview(spinner)

        self.view = root
    }

    // MARK: Aktionen

    @objc private func credentialChanged() {
        let useKeyfile = credentialControl.selectedSegment == 1
        passwordField.isHidden = useKeyfile
        keyfileButton.isHidden = !useKeyfile
        keyfileStatusLabel.isHidden = !useKeyfile
    }

    @objc private func chooseKeyfile() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.message = "Wählen Sie die EncFile-Schlüsseldatei"
        if panel.runModal() == .OK, let url = panel.url {
            keyfileURL = url
            keyfileStatusLabel.stringValue = url.lastPathComponent
        }
    }

    @objc private func cancelAction() {
        let error = NSError(domain: NSCocoaErrorDomain, code: NSUserCancelledError, userInfo: nil)
        extensionContext?.cancelRequest(withError: error)
    }

    @objc private func runAction() {
        guard let context = extensionContext, let inputURL else { return }
        let encrypting = operationControl.selectedSegment == 0
        let useKeyfile = credentialControl.selectedSegment == 1

        let password: String
        if useKeyfile {
            guard keyfileURL != nil else {
                showAlert("Bitte eine Schlüsseldatei wählen.")
                return
            }
            password = ""
        } else {
            guard !passwordField.stringValue.isEmpty else {
                showAlert("Bitte ein Passwort eingeben.")
                return
            }
            password = passwordField.stringValue
        }

        runButton.isEnabled = false
        cancelButton.isEnabled = false
        passwordField.isEnabled = false
        keyfileButton.isEnabled = false
        credentialControl.isEnabled = false
        operationControl.isEnabled = false
        spinner.isHidden = false
        spinner.startAnimation(nil)

        let keyfile = useKeyfile ? keyfileURL : nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                let outputURL = try self?.process(
                    inputURL: inputURL,
                    encrypting: encrypting,
                    password: password,
                    keyfileURL: keyfile
                )
                guard let outputURL else { return }
                DispatchQueue.main.async {
                    self?.finish(withOutputAt: outputURL, context: context)
                }
            } catch {
                DispatchQueue.main.async {
                    self?.restoreUI()
                    self?.showAlert(error.localizedDescription)
                }
            }
        }
    }

    // MARK: Verarbeitung

    private func process(inputURL: URL, encrypting: Bool, password: String, keyfileURL: URL?) throws -> URL {
        let replacementDirectory = try FileManager.default.url(
            for: .itemReplacementDirectory,
            in: .userDomainMask,
            appropriateFor: URL(fileURLWithPath: NSHomeDirectory()),
            create: true
        )
        let outputName = encrypting
            ? EncFile.encryptedName(for: inputURL)
            : EncFile.decryptedName(for: inputURL)
        let outputURL = replacementDirectory.appendingPathComponent(outputName)

        if encrypting {
            if let keyfileURL {
                try EncFile.encrypt(inputURL: inputURL, to: outputURL, keyfileURL: keyfileURL)
            } else {
                try EncFile.encrypt(inputURL: inputURL, to: outputURL, password: password)
            }
        } else {
            if let keyfileURL {
                try EncFile.decrypt(inputURL: inputURL, to: outputURL, keyfileURL: keyfileURL)
            } else {
                try EncFile.decrypt(inputURL: inputURL, to: outputURL, password: password)
            }
        }
        return outputURL
    }

    private func finish(withOutputAt outputURL: URL, context: NSExtensionContext) {
        let itemProvider = NSItemProvider()
        itemProvider.registerFileRepresentation(
            forTypeIdentifier: UTType.data.identifier,
            fileOptions: [],
            visibility: .all,
            loadHandler: { completionHandler in
                completionHandler(outputURL, false, nil)
                return nil
            }
        )
        let outputItem = NSExtensionItem()
        outputItem.attachments = [itemProvider]
        // Die Eingabe-ItemProvider werden absichtlich NICHT zurückgegeben:
        // Die Originaldatei wird dadurch durch das Ergebnis ersetzt.
        context.completeRequest(returningItems: [outputItem], completionHandler: nil)
    }

    private func restoreUI() {
        runButton.isEnabled = true
        cancelButton.isEnabled = true
        passwordField.isEnabled = true
        keyfileButton.isEnabled = true
        credentialControl.isEnabled = true
        operationControl.isEnabled = true
        spinner.stopAnimation(nil)
        spinner.isHidden = true
    }

    private func showAlert(_ message: String) {
        let alert = NSAlert()
        alert.messageText = "EncFile"
        alert.informativeText = message
        alert.alertStyle = .warning
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    // MARK: Eingabe laden

    /// Lädt die erste Datei-Anhängung als temporäre Kopie; versucht mehrere
    //  Typkennungen, falls die erste nicht funktioniert.
    private func loadAttachment(_ attachment: NSItemProvider, completion: @escaping (URL?) -> Void) {
        var candidates = attachment.registeredTypeIdentifiers
        for fallback in [UTType.item.identifier, UTType.data.identifier] where !candidates.contains(fallback) {
            candidates.append(fallback)
        }

        func tryNext(index: Int) {
            guard index < candidates.count else {
                completion(nil)
                return
            }
            attachment.loadFileRepresentation(forTypeIdentifier: candidates[index]) { url, error in
                if let url, error == nil {
                    completion(url)
                } else {
                    tryNext(index: index + 1)
                }
            }
        }
        tryNext(index: 0)
    }
}