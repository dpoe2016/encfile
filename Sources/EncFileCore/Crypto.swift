import Foundation
import CryptoKit
import CommonCrypto

// MARK: - EncFileCore
//
// Gemeinsame Verschlüsselungs-Logik für die EncFile-App und die Finder-Quick-Action.
//
// Dateiformat (alles Big-Endian, Header 42 Bytes):
//   Offset 0  .. 7  : Magie "ENCFILE1"
//   Offset 8        : Modus (0 = Passwort/PBKDF2, 1 = Schlüsseldatei/Rohschlüssel)
//   Offset 9        : Flags (Bit 0 = Ordner-Archiv, sonst 0)
//   Offset 10 .. 13 : PBKDF2-Iterationen (nur bei Modus 0 relevant, sonst 0)
//   Offset 14 .. 29 : Salt (16 Bytes, nur bei Modus 0 relevant, sonst Nullen)
//   Offset 30 .. 41 : AES-GCM-Nonce (12 Bytes)
//   Offset 42 ..    : Ciphertext + GCM-Tag (16 Bytes)
//
// Schlüsseldatei-Format (40 Bytes):
//   Magie "ENCKEYv1" (8 Bytes) + 32 Zufallsbytes als AES-256-Schlüssel

public enum EncFileError: LocalizedError {
    case invalidFormat
    case wrongPassword
    case wrongCredential
    case keyfileInvalid
    case keyDerivationFailed
    case fileAccessFailed
    case archivingFailed

    public var errorDescription: String? {
        switch self {
        case .invalidFormat:
            return "Die Datei ist keine gültige EncFile-Datei."
        case .wrongPassword:
            return "Falsches Passwort oder beschädigte Datei."
        case .wrongCredential:
            return "Diese Datei wurde mit einem anderen Modus verschlüsselt (Passwort vs. Schlüsseldatei)."
        case .keyfileInvalid:
            return "Die Schlüsseldatei ist ungültig."
        case .keyDerivationFailed:
            return "Schlüsselherleitung fehlgeschlagen."
        case .fileAccessFailed:
            return "Auf die Datei konnte nicht zugegriffen werden."
        case .archivingFailed:
            return "Das Ordner-Archiv konnte nicht erstellt oder entpackt werden."
        }
    }
}

public enum EncryptionMode: UInt8 {
    case password = 0
    case keyfile = 1
}

public enum EncFile {
    public static let fileExtension = "encfile"
    public static let keyFileExtension = "encfilekey"

    private static let fileMagic: [UInt8] = Array("ENCFILE1".utf8)
    private static let keyFileMagic: [UInt8] = Array("ENCKEYv1".utf8)
    private static let headerSize = 42
    private static let saltSize = 16
    private static let pbkdf2Iterations = 600_000

    // MARK: - Öffentliche API

    /// Verschlüsselt `inputURL` nach `outputURL` using einem Passwort (PBKDF2 + AES-256-GCM).
    public static func encrypt(inputURL: URL, to outputURL: URL, password: String) throws {
        var salt = [UInt8](repeating: 0, count: saltSize)
        guard SecRandomCopyBytes(kSecRandomDefault, saltSize, &salt) == errSecSuccess else {
            throw EncFileError.keyDerivationFailed
        }
        let key = try deriveKey(password: password, salt: Data(salt), iterations: pbkdf2Iterations)
        let plaintext = try loadData(from: inputURL)
        try seal(plaintext: plaintext, to: outputURL, mode: .password, folderArchive: false,
                 key: key, salt: Data(salt), iterations: pbkdf2Iterations)
    }

    /// Verschlüsselt einen gesamten Ordner zu EINER EncFile-Datei
    /// (der Ordner wird als ZIP-Archiv verschlüsselt; Flag im Header).
    public static func encryptFolder(inputURL: URL, to outputURL: URL, password: String) throws {
        let zipURL = try createFolderArchive(from: inputURL)
        defer { try? FileManager.default.removeItem(at: zipURL) }
        var salt = [UInt8](repeating: 0, count: saltSize)
        guard SecRandomCopyBytes(kSecRandomDefault, saltSize, &salt) == errSecSuccess else {
            throw EncFileError.keyDerivationFailed
        }
        let key = try deriveKey(password: password, salt: Data(salt), iterations: pbkdf2Iterations)
        let plaintext = try loadData(from: zipURL)
        try seal(plaintext: plaintext, to: outputURL, mode: .password, folderArchive: true,
                 key: key, salt: Data(salt), iterations: pbkdf2Iterations)
    }

    /// Entschlüsselt eine mit Passwort verschlüsselte EncFile-Datei.
    public static func decrypt(inputURL: URL, to outputURL: URL, password: String) throws {
        let parsed = try parseHeader(of: inputURL)
        guard parsed.mode == .password else { throw EncFileError.wrongCredential }
        let key = try deriveKey(password: password, salt: parsed.salt, iterations: parsed.iterations)
        try openAndWrite(parsed.sealedBox, key: key, to: outputURL)
    }

    /// Entschlüsselt ein Ordner-Archiv (Passwort-Modus) und entpackt den Ordner nach `outputURL`.
    public static func decryptFolder(inputURL: URL, to outputURL: URL, password: String) throws {
        let parsed = try parseHeader(of: inputURL)
        guard parsed.mode == .password else { throw EncFileError.wrongCredential }
        guard parsed.isFolderArchive else { throw EncFileError.invalidFormat }
        let key = try deriveKey(password: password, salt: parsed.salt, iterations: parsed.iterations)
        try openFolderArchive(parsed.sealedBox, key: key, to: outputURL)
    }

    /// Verschlüsselt `inputURL` nach `outputURL` using einem zufälligen 256-Bit-Schlüssel aus einer Schlüsseldatei.
    public static func encrypt(inputURL: URL, to outputURL: URL, keyfileURL: URL) throws {
        let key = try readKey(fromKeyfile: keyfileURL)
        let plaintext = try loadData(from: inputURL)
        try seal(plaintext: plaintext, to: outputURL, mode: .keyfile, folderArchive: false,
                 key: key, salt: Data(repeating: 0, count: saltSize), iterations: 0)
    }

    /// Verschlüsselt einen gesamten Ordner zu EINER EncFile-Datei (Schlüsseldatei-Modus).
    public static func encryptFolder(inputURL: URL, to outputURL: URL, keyfileURL: URL) throws {
        let zipURL = try createFolderArchive(from: inputURL)
        defer { try? FileManager.default.removeItem(at: zipURL) }
        let key = try readKey(fromKeyfile: keyfileURL)
        let plaintext = try loadData(from: zipURL)
        try seal(plaintext: plaintext, to: outputURL, mode: .keyfile, folderArchive: true,
                 key: key, salt: Data(repeating: 0, count: saltSize), iterations: 0)
    }

    /// Entschlüsselt eine mit einer Schlüsseldatei verschlüsselte EncFile-Datei.
    public static func decrypt(inputURL: URL, to outputURL: URL, keyfileURL: URL) throws {
        let parsed = try parseHeader(of: inputURL)
        guard parsed.mode == .keyfile else { throw EncFileError.wrongCredential }
        let key = try readKey(fromKeyfile: keyfileURL)
        try openAndWrite(parsed.sealedBox, key: key, to: outputURL)
    }

    /// Entschlüsselt ein Ordner-Archiv (Schlüsseldatei-Modus) und entpackt den Ordner nach `outputURL`.
    public static func decryptFolder(inputURL: URL, to outputURL: URL, keyfileURL: URL) throws {
        let parsed = try parseHeader(of: inputURL)
        guard parsed.mode == .keyfile else { throw EncFileError.wrongCredential }
        guard parsed.isFolderArchive else { throw EncFileError.invalidFormat }
        let key = try readKey(fromKeyfile: keyfileURL)
        try openFolderArchive(parsed.sealedBox, key: key, to: outputURL)
    }

    /// Erzeugt eine neue Zufalls-Schlüsseldatei (32 Zufallsbytes mit Kopfzeile).
    public static func generateKeyfile(into url: URL) throws {
        var keyBytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, 32, &keyBytes) == errSecSuccess else {
            throw EncFileError.keyDerivationFailed
        }
        var data = Data(keyFileMagic)
        data.append(contentsOf: keyBytes)
        try writeData(data, to: url)
    }

    /// Liest den AES-256-Schlüssel aus einer EncFile-Schlüsseldatei.
    public static func readKey(fromKeyfile url: URL) throws -> SymmetricKey {
        let data = try loadData(from: url)
        guard data.count == 40, Array(data.prefix(8)) == keyFileMagic else {
            throw EncFileError.keyfileInvalid
        }
        return SymmetricKey(data: data.subdata(in: 8..<40))
    }

    /// Prüft per Magie, ob es sich um eine EncFile-Datei handelt (liest nur die ersten Bytes).
    public static func isEncFile(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        let magic = (try? handle.read(upToCount: 8)) ?? Data()
        guard magic.count == 8 else { return false }
        return Array(magic) == fileMagic
    }

    /// Prüft, ob es sich um ein EncFile-Ordner-Archiv handelt (Flag im Header).
    public static func isFolderArchive(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        let header = (try? handle.read(upToCount: 10)) ?? Data()
        guard header.count == 10, Array(header.prefix(8)) == fileMagic else { return false }
        return (header[9] & 0x01) == 1
    }

    /// Prüft, ob die Datei den Namen einer EncFile-Datei hat.
    public static func hasEncFileExtension(_ url: URL) -> Bool {
        url.pathExtension.lowercased() == fileExtension
    }

    /// Standard-Name für die verschlüsselte Ausgabedatei: "foto.jpg" -> "foto.encfile".
    public static func encryptedName(for url: URL) -> String {
        url.deletingPathExtension().lastPathComponent + "." + fileExtension
    }

    /// Standard-Name für das verschlüsselte Ordner-Archiv: "Fotos" -> "Fotos.encfile".
    /// (Der Ordnername behält seine Endung bei, da Ordner keine Datei-Endung haben.)
    public static func encryptedFolderName(for url: URL) -> String {
        url.lastPathComponent + "." + fileExtension
    }

    /// Standard-Name für die entschlüsselte Ausgabedatei: "foto.encfile" -> "foto".
    public static func decryptedName(for url: URL) -> String {
        let name = url.lastPathComponent
        guard name.lowercased().hasSuffix("." + fileExtension) else { return name }
        let stripped = String(name.dropLast(1 + fileExtension.count))
        return stripped.isEmpty ? name : stripped
    }

    // MARK: - Internes

    private struct ParsedFile {
        let mode: EncryptionMode
        let isFolderArchive: Bool
        let salt: Data
        let iterations: Int
        let sealedBox: AES.GCM.SealedBox
    }

    private static func parseHeader(of url: URL) throws -> ParsedFile {
        let data = try loadData(from: url)
        guard data.count > headerSize + 16,
              Array(data.prefix(8)) == fileMagic,
              let mode = EncryptionMode(rawValue: data[8]) else {
            throw EncFileError.invalidFormat
        }
        let iterations = data.subdata(in: 10..<14).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).bigEndian }
        let salt = data.subdata(in: 14..<30)
        let nonceData = data.subdata(in: 30..<42)
        guard let nonce = try? AES.GCM.Nonce(data: nonceData) else {
            throw EncFileError.invalidFormat
        }
        let ciphertextEnd = data.count - 16
        let sealedBox = try AES.GCM.SealedBox(
            nonce: nonce,
            ciphertext: data.subdata(in: 42..<ciphertextEnd),
            tag: data.suffix(16)
        )
        let isFolderArchive = (data[9] & 0x01) == 1
        return ParsedFile(mode: mode, isFolderArchive: isFolderArchive, salt: salt,
                          iterations: Int(iterations), sealedBox: sealedBox)
    }

    /// Gemeinsamer Kern: versiegelt die Klartextdaten und schreibt Header + Ciphertext + Tag.
    /// `folderArchive` setzt das Flag im Header, damit die Entschlüsselung weiß,
    /// dass der Klartext ein ZIP-Archiv ist, das entpackt werden muss.
    private static func seal(plaintext: Data, to outputURL: URL, mode: EncryptionMode, folderArchive: Bool,
                             key: SymmetricKey, salt: Data, iterations: Int) throws {
        let nonce = AES.GCM.Nonce()
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce)

        var output = Data()
        output.append(contentsOf: fileMagic)
        output.append(mode.rawValue)
        output.append(folderArchive ? 0x01 : 0x00) // Flags: Bit 0 = Ordner-Archiv
        output.append(contentsOf: UInt32(iterations).bigEndianBytes)
        output.append(contentsOf: salt)
        output.append(contentsOf: Array(nonce))
        output.append(sealed.ciphertext)
        output.append(sealed.tag)
        try writeData(output, to: outputURL)
    }

    private static func openSealed(_ sealedBox: AES.GCM.SealedBox, key: SymmetricKey) throws -> Data {
        do {
            return try AES.GCM.open(sealedBox, using: key)
        } catch let error as CryptoKitError {
            if #available(macOS 14.4, *) {
                if error == .authenticationFailure {
                    throw EncFileError.wrongPassword
                }
            }
            throw EncFileError.invalidFormat
        }
    }

    private static func openAndWrite(_ sealedBox: AES.GCM.SealedBox, key: SymmetricKey, to outputURL: URL) throws {
        let plaintext = try openSealed(sealedBox, key: key)
        try writeData(plaintext, to: outputURL)
    }

    /// Entschlüsselt ein Ordner-Archiv in eine temporäre ZIP-Datei und entpackt sie in den Zielordner.
    private static func openFolderArchive(_ sealedBox: AES.GCM.SealedBox, key: SymmetricKey, to folderURL: URL) throws {
        let plaintext = try openSealed(sealedBox, key: key)
        let zipURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("EncFile-\(UUID().uuidString).zip")
        defer { try? FileManager.default.removeItem(at: zipURL) }
        try writeData(plaintext, to: zipURL)
        try runDitto(arguments: ["-x", "-k", zipURL.path, folderURL.path])
    }

    /// Packt die Inhalte eines Ordners (ohne den Ordner selbst) als ZIP-Archiv in eine temporäre Datei.
    private static func createFolderArchive(from folderURL: URL) throws -> URL {
        let zipURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("EncFile-\(UUID().uuidString).zip")
        try runDitto(arguments: ["-c", "-k", folderURL.path, zipURL.path])
        return zipURL
    }

    private static func runDitto(arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
        process.arguments = arguments
        do {
            try process.run()
        } catch {
            throw EncFileError.fileAccessFailed
        }
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw EncFileError.archivingFailed
        }
    }

    private static func deriveKey(password: String, salt: Data, iterations: Int) throws -> SymmetricKey {
        var derived = Data(count: 32)
        let passwordBytes = Array(password.utf8)
        let result = passwordBytes.withUnsafeBufferPointer { passwordBuffer -> Int32 in
            Array(salt).withUnsafeBufferPointer { saltBuffer in
                derived.withUnsafeMutableBytes { derivedBuffer in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBuffer.baseAddress, passwordBuffer.count,
                        saltBuffer.baseAddress, saltBuffer.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        UInt32(clamping: iterations),
                        derivedBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        derivedBuffer.count
                    )
                }
            }
        }
        guard result == errSecSuccess else { throw EncFileError.keyDerivationFailed }
        return SymmetricKey(data: derived)
    }

    private static func loadData(from url: URL) throws -> Data {
        do {
            return try Data(contentsOf: url, options: .mappedIfSafe)
        } catch {
            throw EncFileError.fileAccessFailed
        }
    }

    private static func writeData(_ data: Data, to url: URL) throws {
        do {
            try data.write(to: url, options: .atomic)
        } catch {
            throw EncFileError.fileAccessFailed
        }
    }
}

private extension UInt32 {
    /// Big-Endian-Darstellung der Bytes (für den Header).
    var bigEndianBytes: [UInt8] {
        withUnsafeBytes(of: bigEndian) { Array($0) }
    }
}