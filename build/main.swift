import Foundation

// Schneller Round-Trip-Test für EncFileCore (CLI, ohne UI).

let dir = FileManager.default.temporaryDirectory
    .appendingPathComponent("encfile-test-\(UUID().uuidString)", isDirectory: true)
try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: dir) }

let original = dir.appendingPathComponent("geheim.txt")
let originalContent = "Hello World — Umlaute äöüß und Emoji 🎉".data(using: .utf8)!
try originalContent.write(to: original)

// 1) Passwort-Modus
let encPw = dir.appendingPathComponent("out1.encfile")
try EncFile.encrypt(inputURL: original, to: encPw, password: "test123")
assert(EncFile.isEncFile(encPw), "Magie-Check fehlgeschlagen")

let decPw = dir.appendingPathComponent("back1.txt")
try EncFile.decrypt(inputURL: encPw, to: decPw, password: "test123")
let roundTrip = try Data(contentsOf: decPw)
assert(roundTrip == originalContent, "Passwort-Round-Trip ungleich")

// 2) Falsches Passwort muss scheitern
do {
    _ = try EncFile.decrypt(inputURL: encPw, to: dir.appendingPathComponent("x.txt"), password: "falsch")
    assert(false, "Falsches Passwort hätte scheitern müssen")
} catch let e as EncFileError where e == .wrongPassword {
    // erwartet
}

// 3) Schlüsseldatei-Modus
let keyfile = dir.appendingPathComponent("schluessel.encfilekey")
try EncFile.generateKeyfile(into: keyfile)
let encKf = dir.appendingPathComponent("out2.encfile")
try EncFile.encrypt(inputURL: original, to: encKf, keyfileURL: keyfile)

let decKf = dir.appendingPathComponent("back2.txt")
try EncFile.decrypt(inputURL: encKf, to: decKf, keyfileURL: keyfile)
let roundTrip2 = try Data(contentsOf: decKf)
assert(roundTrip2 == originalContent, "Schlüssel-Datei-Round-Trip ungleich")

// 4) Modus-Vertauschung muss wrongCredential ergeben
do {
    _ = try EncFile.decrypt(inputURL: encPw, to: dir.appendingPathComponent("y.txt"), keyfileURL: keyfile)
    assert(false, "Passwort-Datei mit Schlüssel entschlüsseln hätte scheitern müssen")
} catch let e as EncFileError where e == .wrongCredential {
    // erwartet
}

// 5) Namenslogik
assert(EncFile.encryptedName(for: URL(fileURLWithPath: "/tmp/foto.jpg")) == "foto.encfile")
assert(EncFile.decryptedName(for: URL(fileURLWithPath: "/tmp/foto.encfile")) == "foto")
assert(EncFile.encryptedFolderName(for: URL(fileURLWithPath: "/tmp/Fotos")) == "Fotos.encfile")

// 6) Ordner-Archiv (Passwort): Round-Trip inkl. Unterordner, Umlaute und leerem Ordner
let folder = dir.appendingPathComponent("Fotos", isDirectory: true)
try FileManager.default.createDirectory(at: folder.appendingPathComponent("Unterordner"), withIntermediateDirectories: true)
try FileManager.default.createDirectory(at: folder.appendingPathComponent("Leer"), withIntermediateDirectories: true)
let fileA = folder.appendingPathComponent("bild.txt")
try "Inhalt A äöü".data(using: .utf8)!.write(to: fileA)
let fileB = folder.appendingPathComponent("Unterordner/notiz.txt")
try "Inhalt B".data(using: .utf8)!.write(to: fileB)

let encFolder = dir.appendingPathComponent("Fotos.encfile")
try EncFile.encryptFolder(inputURL: folder, to: encFolder, password: "ordner123")
assert(EncFile.isEncFile(encFolder), "Ordner-Archiv: Magie-Check fehlgeschlagen")
assert(EncFile.isFolderArchive(encFolder), "Ordner-Archiv: Flag fehlt im Header")

let decFolder = dir.appendingPathComponent("Fotos Kopie", isDirectory: true)
try EncFile.decryptFolder(inputURL: encFolder, to: decFolder, password: "ordner123")
let dataA = try Data(contentsOf: decFolder.appendingPathComponent("bild.txt"))
assert(dataA == "Inhalt A äöü".data(using: .utf8)!, "Ordner-Datei A nach Round-Trip ungleich")
let dataB = try Data(contentsOf: decFolder.appendingPathComponent("Unterordner/notiz.txt"))
assert(dataB == "Inhalt B".data(using: .utf8)!, "Ordner-Datei B nach Round-Trip ungleich")
var leerIsDir: ObjCBool = false
assert(FileManager.default.fileExists(atPath: decFolder.appendingPathComponent("Leer").path, isDirectory: &leerIsDir) && leerIsDir.boolValue, "Leerer Unterordner fehlt nach dem Entpacken")

// 7) Falsches Passwort beim Ordner-Archiv muss scheitern (bevor irgendetwas geschrieben wird)
do {
    _ = try EncFile.decryptFolder(inputURL: encFolder, to: dir.appendingPathComponent("sollte-nicht-existieren"), password: "falsch")
    assert(false, "Falsches Passwort beim Ordner-Archiv hätte scheitern müssen")
} catch let e as EncFileError where e == .wrongPassword {
    // erwartet
}

// 8) Ordner-Archiv (Schlüsseldatei): Round-Trip
let encFolderKf = dir.appendingPathComponent("Fotos2.encfile")
try EncFile.encryptFolder(inputURL: folder, to: encFolderKf, keyfileURL: keyfile)
assert(EncFile.isFolderArchive(encFolderKf), "Ordner-Archiv (Schlüssel): Flag fehlt im Header")
let decFolderKf = dir.appendingPathComponent("Fotos2 Kopie", isDirectory: true)
try EncFile.decryptFolder(inputURL: encFolderKf, to: decFolderKf, keyfileURL: keyfile)
let dataKF = try Data(contentsOf: decFolderKf.appendingPathComponent("bild.txt"))
assert(dataKF == "Inhalt A äöü".data(using: .utf8)!, "Ordner-Datei (Schlüssel) nach Round-Trip ungleich")

// 9) Reguläre EncFile-Datei ist kein Ordner-Archiv; decryptFolder darauf schlägt fehl
assert(!EncFile.isFolderArchive(encPw), "Regulär verschlüsselte Datei darf nicht als Ordner-Archiv gelten")
assert(!EncFile.isFolderArchive(original), "Klartext-Datei darf nicht als Ordner-Archiv gelten")
do {
    _ = try EncFile.decryptFolder(inputURL: encPw, to: dir.appendingPathComponent("sollte-auch-nicht-existieren"), password: "test123")
    assert(false, "decryptFolder auf reguläre Datei hätte scheitern müssen")
} catch let e as EncFileError where e == .invalidFormat {
    // erwartet
}

print("ALLE TESTS BESTANDEN")
