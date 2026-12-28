// rex-vault: a Touch ID password vault for the Rex terminal.
//
// The vault (~/Library/Application Support/rex-vault/passwords.vault) is
// created and edited with this helper from a terminal; every command that
// shows or changes entries asks for the master password. Rex fills passwords
// from it with Touch ID (`pick`), which never writes the vault.
//
//   rex-vault init      Create an empty vault with a new master password,
//                       then optionally set up Touch ID.
//   rex-vault add       Add an entry (label, username, and a password typed
//                       twice without echo).
//   rex-vault edit      Choose an entry and change its fields.
//   rex-vault delete    Choose an entry and delete it.
//   rex-vault list      Show labels and usernames (never passwords).
//   rex-vault passwd    Change the master password: re-encrypts the vault
//                       with a new salt and refreshes the Touch ID setup.
//   rex-vault enroll    Wrap the vault key with a new Secure Enclave key that
//                       needs Touch ID.
//   rex-vault unenroll  Delete the Touch ID wrapper.
//   rex-vault status    Show whether the vault and the wrapper exist.
//   rex-vault pick --session S --block B [--send-anyway] [--no-enter]
//                       Run by the Rex action in a floating pane. Touch ID,
//                       choose an entry in the built-in picker, then type its
//                       password into block B via `rex block call write -` (stdin, never
//                       argv). Without --send-anyway it only types when B is at
//                       a hidden-input prompt (canonical, no echo), checked
//                       before Touch ID and again right before typing, and
//                       presses Return afterwards unless --no-enter.

import CommonCrypto
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

// MARK: - Paths and constants

let home = FileManager.default.homeDirectoryForCurrentUser
let appSupport = home.appendingPathComponent("Library/Application Support")
let env = ProcessInfo.processInfo.environment
#if REX_VAULT_TESTING
// Test builds only (swiftc -D REX_VAULT_TESTING): always a throwaway
// directory, never the real vault.
guard let testDir = env["REX_VAULT_DIR"], testDir.hasPrefix("/") else {
    FileHandle.standardError.write(Data("rex-vault (test build): set REX_VAULT_DIR to a throwaway directory.\n".utf8))
    exit(64)
}
let ownDir = URL(fileURLWithPath: testDir, isDirectory: true)
#else
let ownDir = appSupport.appendingPathComponent("rex-vault", isDirectory: true)
#endif
let vaultURL = ownDir.appendingPathComponent("passwords.vault")
let vaultLockURL = ownDir.appendingPathComponent("passwords.vault.lock")
let wrapperURL = ownDir.appendingPathComponent("touchid.key")

// Vault file: magic, version, KDF id, iterations (big-endian), salt, then the
// AES-256-GCM sealed JSON entries with all of the above as associated data.
let vaultMagic = Data("REXVAULT".utf8)
let vaultVersion: UInt8 = 1
let kdfPBKDF2HmacSHA256: UInt8 = 1
let defaultIterations: UInt32 = 2_000_000
let saltLength = 16
let minMasterPasswordLength = 8

let wrapperMagic = Data("REXVTTID".utf8)
let wrapperVersion: UInt8 = 1
let wrapperInfo = Data("rex-vault-touchid".utf8)

/// `pick` exits on its own after this long, e.g. if the pane is forgotten.
let pickIdleSeconds: UInt32 = 300

// MARK: - Errors

struct Failure: LocalizedError {
    let code: String
    let message: String
    init(_ code: String, _ message: String) { self.code = code; self.message = message }
    var errorDescription: String? { message }
}

func posix(_ what: String) -> Failure {
    Failure("io", "\(what): \(String(cString: strerror(errno)))")
}

// MARK: - Vault file

struct VaultFile {
    let iterations: UInt32
    let salt: Data
    let header: Data
    let box: AES.GCM.SealedBox
}

struct Entry: Codable, Equatable {
    let id: UUID
    var label: String
    var username: String
    var password: String

    /// Byte-exact: Swift's String == treats Unicode look-alikes (NFC and NFD
    /// forms) as equal, but a password is typed as its exact bytes.
    static func == (a: Entry, b: Entry) -> Bool {
        a.id == b.id && a.label.utf8.elementsEqual(b.label.utf8)
            && a.username.utf8.elementsEqual(b.username.utf8)
            && a.password.utf8.elementsEqual(b.password.utf8)
    }
}

func makeOwnDir() throws {
    try FileManager.default.createDirectory(
        at: ownDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
}

/// flock on the vault's lock file: shared while reading, exclusive while
/// writing. Readers wait at most 500 ms, writers 5 s.
func withVaultLock<T>(exclusive: Bool, _ body: () throws -> T) throws -> T {
    try makeOwnDir()
    let fd = open(vaultLockURL.path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw posix("open lock file") }
    defer { close(fd) }
    let deadline = Date().addingTimeInterval(exclusive ? 5 : 0.5)
    while flock(fd, (exclusive ? LOCK_EX : LOCK_SH) | LOCK_NB) != 0 {
        guard errno == EWOULDBLOCK || errno == EINTR else { throw posix("lock vault") }
        guard Date() < deadline else {
            throw Failure("busy", "Another rex-vault is using the vault. Try again.")
        }
        usleep(10_000)
    }
    defer { flock(fd, LOCK_UN) }
    return try body()
}

let noVault = Failure("no_vault", "No password vault yet. In a terminal run:\n  rex-vault init")

/// Reads and parses the vault without locking; callers hold the lock.
func readVaultUnlocked() throws -> VaultFile {
    guard FileManager.default.fileExists(atPath: vaultURL.path) else { throw noVault }
    return try parseVault(try Data(contentsOf: vaultURL))
}

func readVault() throws -> VaultFile {
    guard FileManager.default.fileExists(atPath: vaultURL.path) else { throw noVault }
    return try withVaultLock(exclusive: false) { try readVaultUnlocked() }
}

func parseVault(_ data: Data) throws -> VaultFile {
    let corrupted = Failure("corrupted", "The vault file is corrupted or unreadable.")
    guard data.count > vaultMagic.count + 1, data.prefix(vaultMagic.count) == vaultMagic else { throw corrupted }
    var offset = vaultMagic.count
    let version = data[offset]; offset += 1
    guard version <= vaultVersion else {
        throw Failure("newer_vault", "The vault was written by a newer rex-vault (format \(version)); update rex-vault.")
    }
    guard version == vaultVersion, data.count > offset + 5, data[offset] == kdfPBKDF2HmacSHA256 else {
        throw corrupted
    }
    offset += 1
    let iterations = data[offset..<(offset + 4)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    offset += 4
    guard (100_000...100_000_000).contains(iterations), data.count > offset + saltLength else { throw corrupted }
    let salt = data.subdata(in: offset..<(offset + saltLength))
    offset += saltLength
    let header = data.subdata(in: 0..<offset)
    guard let box = try? AES.GCM.SealedBox(combined: data.subdata(in: offset..<data.count)) else { throw corrupted }
    return VaultFile(iterations: iterations, salt: salt, header: header, box: box)
}

/// Returns nil when the key does not open the vault.
func openVault(_ file: VaultFile, key: SymmetricKey) throws -> [Entry]? {
    guard var plaintext = try? AES.GCM.open(file.box, using: key, authenticating: file.header) else {
        return nil
    }
    defer { plaintext.resetBytes(in: 0..<plaintext.count) }
    guard let entries = try? JSONDecoder().decode([Entry].self, from: plaintext) else {
        throw Failure("corrupted", "The vault contents could not be decoded.")
    }
    return entries
}

func sealVault(_ entries: [Entry], key: SymmetricKey, salt: Data, iterations: UInt32) throws -> Data {
    var header = vaultMagic
    header.append(vaultVersion)
    header.append(kdfPBKDF2HmacSHA256)
    withUnsafeBytes(of: iterations.bigEndian) { header.append(contentsOf: $0) }
    header.append(salt)
    var plaintext = try JSONEncoder().encode(entries)
    defer { plaintext.resetBytes(in: 0..<plaintext.count) }
    guard let sealed = try AES.GCM.seal(plaintext, using: key, authenticating: header).combined else {
        throw Failure("seal", "Could not encrypt the vault.")
    }
    return header + sealed
}

/// Applies `change` to the vault's current contents under an exclusive lock
/// and writes the result. Prompts must be done before calling this: `pick`
/// waits only briefly for the lock. If `key` no longer opens the vault (the
/// master password was changed in another terminal), nothing is written.
func updateVault(key: SymmetricKey, _ change: (inout [Entry]) throws -> Void) throws {
    try withVaultLock(exclusive: true) {
        let file = try readVaultUnlocked()
        guard var entries = try openVault(file, key: key) else {
            throw Failure("changed", "The master password was changed in another terminal. Nothing was saved.")
        }
        try change(&entries)
        try writeOwnerOnly(try sealVault(entries, key: key, salt: file.salt, iterations: file.iterations),
                           to: vaultURL)
    }
}

func deriveKey(password: String, salt: Data, iterations: UInt32) throws -> SymmetricKey {
    var pw = Data(password.utf8)
    defer { pw.resetBytes(in: 0..<pw.count) }
    var derived = [UInt8](repeating: 0, count: 32)
    defer { derived.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
    let count = pw.count
    let status = pw.withUnsafeBytes { p in
        salt.withUnsafeBytes { s in
            CCKeyDerivationPBKDF(
                CCPBKDFAlgorithm(kCCPBKDF2),
                p.bindMemory(to: Int8.self).baseAddress, count,
                s.bindMemory(to: UInt8.self).baseAddress, salt.count,
                CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), iterations,
                &derived, derived.count)
        }
    }
    guard status == kCCSuccess else { throw Failure("kdf", "Key derivation failed.") }
    return SymmetricKey(data: derived)
}

// MARK: - Touch ID wrapper
//
// An SE P-256 key (use requires current biometrics) does ECDH with an
// ephemeral key, HKDF derives a wrapping key, and AES-GCM seals the vault key
// with the vault salt as associated data. `passwd` rotates the salt, so a
// stale wrapper fails to open and reports "mismatch". The Secure Enclave only
// offers P-256, so this wrapper (unlike the vault itself) relies on P-256.

func randomBytes(_ n: Int) throws -> Data {
    var b = [UInt8](repeating: 0, count: n)
    guard SecRandomCopyBytes(kSecRandomDefault, n, &b) == errSecSuccess else {
        throw Failure("random", "No random bytes available.")
    }
    return Data(b)
}

func makeWrapper(_ key: SymmetricKey, vaultSalt: Data) throws -> Data {
    var cfErr: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet], &cfErr)
    else { throw Failure("touchid_setup", "Could not create the Touch ID access control.") }
    let seKey: SecureEnclave.P256.KeyAgreement.PrivateKey
    do {
        seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
    } catch {
        throw Failure("touchid_setup", "Could not create a Secure Enclave key: \(error.localizedDescription)")
    }
    let salt = try randomBytes(saltLength)
    let eph = P256.KeyAgreement.PrivateKey()
    let shared = try eph.sharedSecretFromKeyAgreement(with: seKey.publicKey)
    let wrapKey = shared.hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: salt, sharedInfo: wrapperInfo, outputByteCount: 32)
    var keyData = key.withUnsafeBytes { Data($0) }
    defer { keyData.resetBytes(in: 0..<keyData.count) }
    guard let sealed = try AES.GCM.seal(keyData, using: wrapKey, authenticating: vaultSalt).combined else {
        throw Failure("touchid_setup", "Could not seal the vault key.")
    }
    let seBlob = seKey.dataRepresentation
    let ephPub = eph.publicKey.rawRepresentation
    var out = Data()
    out.append(wrapperMagic)
    out.append(wrapperVersion)
    withUnsafeBytes(of: UInt16(seBlob.count).bigEndian) { out.append(contentsOf: $0) }
    out.append(seBlob)
    withUnsafeBytes(of: UInt16(ephPub.count).bigEndian) { out.append(contentsOf: $0) }
    out.append(ephPub)
    out.append(salt)
    out.append(sealed)
    return out
}

func unwrapKey(_ data: Data, vaultSalt: Data) throws -> SymmetricKey {
    let dead = Failure("not_enrolled", "The Touch ID setup is unreadable. Run: rex-vault enroll")
    var offset = 0
    func take(_ n: Int) throws -> Data {
        guard n >= 0, data.count >= offset + n else { throw dead }
        defer { offset += n }
        return data.subdata(in: offset..<(offset + n))
    }
    func takeU16() throws -> Int {
        let b = try take(2)
        return Int(b[b.startIndex]) << 8 | Int(b[b.startIndex + 1])
    }
    guard try take(wrapperMagic.count) == wrapperMagic, try take(1).first == wrapperVersion else { throw dead }
    let seBlob = try take(try takeU16())
    let ephPub = try take(try takeU16())
    let salt = try take(saltLength)
    guard let box = try? AES.GCM.SealedBox(combined: data.subdata(in: offset..<data.count)) else { throw dead }

    let context = LAContext()
    context.localizedReason = "fill a password in Rex"
    context.localizedFallbackTitle = ""
    do {
        // Evaluate explicitly first. Leaving the SE operation to raise the
        // prompt on its own hangs with no dialog when run from a Rex pane;
        // an evaluated context is then used by the SE key without a second
        // prompt.
        var cfErr: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet], &cfErr)
        else { throw Failure("touchid_failed", "Could not create the Touch ID access control.") }
        let done = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var authError: Error?
        context.evaluateAccessControl(
            access, operation: .useKeyKeyExchange, localizedReason: "fill a password in Rex"
        ) { ok, err in
            if !ok { authError = err ?? Failure("touchid_failed", "Touch ID failed.") }
            done.signal()
        }
        done.wait()
        if let authError { throw authError }
        // Never let the SE step raise a prompt of its own (that hangs with no
        // dialog); if it rejects the evaluated context, fail fast instead.
        context.interactionNotAllowed = true
        let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: seBlob, authenticationContext: context)
        let pub = try P256.KeyAgreement.PublicKey(rawRepresentation: ephPub)
        let shared = try seKey.sharedSecretFromKeyAgreement(with: pub)
        let wrapKey = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: salt, sharedInfo: wrapperInfo, outputByteCount: 32)
        guard var keyData = try? AES.GCM.open(box, using: wrapKey, authenticating: vaultSalt),
              keyData.count == 32
        else {
            throw Failure("mismatch",
                          "The vault changed since Touch ID was set up. Run: rex-vault enroll")
        }
        defer { keyData.resetBytes(in: 0..<keyData.count) }
        return SymmetricKey(data: keyData)
    } catch let f as Failure {
        throw f
    } catch let e as NSError where e.domain == LAErrorDomain {
        switch LAError.Code(rawValue: e.code) {
        case .biometryNotEnrolled:
            throw Failure("touchid_unavailable", "No fingerprints are enrolled on this Mac.")
        case .userCancel, .systemCancel, .appCancel, .userFallback:
            throw Failure("canceled", "Touch ID was canceled (LAError \(e.code)).")
        case .biometryLockout:
            throw Failure("touchid_locked",
                          "Touch ID is locked after too many attempts. Unlock your Mac with its password, then try again.")
        case .notInteractive:
            // The SE key refused the evaluated context; most likely the
            // enrolled fingerprints changed (biometryCurrentSet).
            throw Failure("touchid_failed",
                          "Touch ID didn't unlock the key. If fingerprints changed, run: rex-vault enroll")
        default:
            throw Failure("touchid_failed", "Touch ID failed: \(e.localizedDescription)")
        }
    } catch {
        throw Failure("touchid_failed",
                      "Touch ID failed: \(error.localizedDescription). If fingerprints changed, run: rex-vault enroll")
    }
}

/// Atomic, owner-only write (O_EXCL temp file, fchmod 0600, fsync, rename).
func writeOwnerOnly(_ data: Data, to url: URL) throws {
    try FileManager.default.createDirectory(
        at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])
    let tmp = url.deletingLastPathComponent()
        .appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
    let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
    guard fd >= 0 else { throw posix("create \(tmp.lastPathComponent)") }
    var ok = false
    defer { if !ok { close(fd); unlink(tmp.path) } }
    guard fchmod(fd, 0o600) == 0 else { throw posix("chmod") }
    try data.withUnsafeBytes { buf in
        var off = 0
        while off < buf.count {
            let n = write(fd, buf.baseAddress! + off, buf.count - off)
            if n < 0 { if errno == EINTR { continue }; throw posix("write") }
            off += n
        }
    }
    guard fsync(fd) == 0 else { throw posix("fsync") }
    close(fd)
    guard rename(tmp.path, url.path) == 0 else { unlink(tmp.path); ok = true; throw posix("rename") }
    ok = true
}

// MARK: - Helpers

/// Whether only root and we can change this file or directory. `adminGroupOK`
/// also allows group write for the admin group (Homebrew's own folders are
/// set up that way, and admins can become root anyway).
func onlyWeCanWrite(_ path: String, type: mode_t, adminGroupOK: Bool) -> Bool {
    var st = stat()
    guard stat(path, &st) == 0, (st.st_mode & S_IFMT) == type,
          st.st_uid == 0 || st.st_uid == getuid(), (st.st_mode & S_IWOTH) == 0
    else { return false }
    return (st.st_mode & S_IWGRP) == 0 || (adminGroupOK && st.st_gid == 80)
}

/// Fixed install locations first, then absolute PATH entries (`extra` before
/// PATH, same rules). A program planted by another user must not receive the
/// password (rex) or vouch for a prompt (herdr): the folder searched, the
/// program itself and the folder it really lives in (symlinks resolved) must
/// be owned by root or us and not writable by others.
func findExecutable(_ name: String, preferred: [String], extra: [String] = []) -> String? {
    var fixed = preferred
    #if REX_VAULT_TESTING
    if let dir = env["REX_VAULT_TEST_BIN"] { fixed = [dir] }  // stand-in rex and herdr
    #endif
    let path = extra + (env["PATH"] ?? "").split(separator: ":").map(String.init)
    let dirs = fixed.map { ($0, true) } + path.filter { $0.hasPrefix("/") }.map { ($0, false) }
    for (dir, adminGroupOK) in dirs {
        guard onlyWeCanWrite(dir, type: S_IFDIR, adminGroupOK: adminGroupOK),
              let real = realpath((dir as NSString).appendingPathComponent(name), nil)
        else { continue }
        defer { free(real) }
        let program = String(cString: real)
        if onlyWeCanWrite(program, type: S_IFREG, adminGroupOK: adminGroupOK),
           onlyWeCanWrite((program as NSString).deletingLastPathComponent, type: S_IFDIR, adminGroupOK: adminGroupOK),
           access(program, X_OK) == 0 {
            return program
        }
    }
    return nil
}

let brewDirs = ["/opt/homebrew/bin", "/usr/local/bin"]

/// Rex takes a local socket as an absolute path or a unix:/// URL. Anything
/// else names a host, or is malformed (Rex ignores unix://name and quietly
/// uses the default server).
func isSocketAddress(_ server: String) -> Bool {
    server.hasPrefix("/") || (server.lowercased().hasPrefix("unix:///") && server.utf8.count > 8)
}

struct Run { let status: Int32; let stdout: Data }

/// Children get our environment, except a REX_SERVER that isn't a local
/// socket: `rex` must not send a password to a server named by host. (`pick`
/// refuses such a REX_SERVER up front; this keeps other paths local too.)
let childEnv: [String: String] = {
    var e = env
    if let s = e["REX_SERVER"], !isSocketAddress(s) { e.removeValue(forKey: "REX_SERVER") }  // incl. empty
    return e
}()

/// The child currently running (rex, herdr, ps), so an abort can stop it.
nonisolated(unsafe) var childPID: pid_t = 0
/// Set by SIGALRM (timeout) or SIGINT (Ctrl+C while no child is running).
nonisolated(unsafe) var pickAborted: sig_atomic_t = 0

/// Run a program without a shell. `stdinData` is written then closed;
/// otherwise stdin is /dev/null. stderr is discarded (never shown: it could
/// echo a request).
func run(_ exe: String, _ args: [String], stdinData: Data? = nil) throws -> Run {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: exe)
    p.arguments = args
    p.environment = childEnv
    let out = Pipe(), inp = Pipe()
    p.standardOutput = out
    p.standardError = FileHandle.nullDevice
    p.standardInput = stdinData != nil ? inp : FileHandle.nullDevice
    try p.run()
    childPID = p.processIdentifier
    defer { childPID = 0 }
    if pickAborted != 0 { p.terminate() }  // abort arrived before childPID was set
    if let d = stdinData {
        // try-able write: a child that exits early must not crash us
        // (SIGPIPE is ignored in main).
        try? inp.fileHandleForWriting.write(contentsOf: d)
        try? inp.fileHandleForWriting.close()
    }
    let o = (try? out.fileHandleForReading.readToEnd()) ?? Data()
    p.waitUntilExit()
    return Run(status: p.terminationStatus, stdout: o)
}

func stripControls(_ s: String) -> String {
    String(String.UnicodeScalarView(s.unicodeScalars.filter {
        $0.value >= 0x20 && !(0x7F...0x9F).contains($0.value)
    }))
}

// MARK: - Built-in picker

/// Set while the built-in picker runs: an abort (timeout) then only sets
/// `pickAborted`, so the picker can restore the terminal before returning.
nonisolated(unsafe) var builtinPickerActive: sig_atomic_t = 0

/// The entry picker, drawn on the pane's own tty (no other program runs).
/// Type to filter (every space-separated word must appear in the label or
/// username, case ignored), Up/Down or Ctrl+P/Ctrl+N to move, Enter to
/// choose, Esc or Ctrl+C to cancel. Returns the chosen item's index, or nil
/// when cancelled. `items` must already be free of control characters.
func builtinPick(_ items: [(label: String, username: String)], header: [String],
                 prompt: String = "Password> ") throws -> Int? {
    let fd = STDIN_FILENO
    guard isatty(fd) == 1, isatty(STDOUT_FILENO) == 1 else {
        throw Failure("picker_failed", "The picker needs a terminal.")
    }
    var saved = termios()
    guard tcgetattr(fd, &saved) == 0 else { throw posix("read terminal settings") }
    var raw = saved
    raw.c_lflag &= ~tcflag_t(ICANON | ECHO | ISIG | IEXTEN)  // Ctrl+C is a key here
    raw.c_iflag &= ~tcflag_t(IXON | ICRNL)
    withUnsafeMutableBytes(of: &raw.c_cc) { cc in
        cc[Int(VMIN)] = 1
        cc[Int(VTIME)] = 0
    }
    builtinPickerActive = 1  // before raw mode: a timeout must not _exit with the tty raw
    guard tcsetattr(fd, TCSANOW, &raw) == 0 else {
        builtinPickerActive = 0
        throw posix("set terminal settings")
    }

    func emit(_ s: String) {
        let bytes = Array(s.utf8)
        var off = 0
        while off < bytes.count {
            let n = bytes[off...].withUnsafeBytes { write(STDOUT_FILENO, $0.baseAddress, $0.count) }
            if n < 0 { if errno == EINTR { continue }; return }
            off += n
        }
    }
    emit("\u{1b}[?1049h\u{1b}[?7l")  // alternate screen, no autowrap (wide characters)
    defer {
        emit("\u{1b}[?7h\u{1b}[?1049l")
        tcsetattr(fd, TCSANOW, &saved)
        builtinPickerActive = 0
    }

    let haystacks = items.map { "\($0.label) \($0.username)".lowercased() }
    var query = ""
    var matches = Array(items.indices)
    var selected = 0, top = 0
    var size = (rows: 0, cols: 0)

    func termSize() -> (rows: Int, cols: Int) {
        var ws = winsize()
        guard ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0, ws.ws_row > 0, ws.ws_col > 0 else { return (24, 80) }
        return (Int(ws.ws_row), Int(ws.ws_col))
    }
    func clip(_ s: String, _ width: Int) -> String {
        s.count <= width ? s : String(s.prefix(max(0, width - 1))) + "…"
    }
    func refilter() {
        let words = query.lowercased().split(separator: " ")
        matches = items.indices.filter { i in words.allSatisfy { haystacks[i].contains($0) } }
        selected = 0
        top = 0
    }
    func move(_ delta: Int) {
        guard !matches.isEmpty else { return }
        selected = min(max(0, selected + delta), matches.count - 1)
    }
    func arrow(_ final: UInt8) {
        if final == UInt8(ascii: "A") { move(-1) }
        if final == UInt8(ascii: "B") { move(1) }
    }
    func draw() {
        size = termSize()
        let (rows, cols) = size
        // In a very short pane, drop the count, then trailing header lines
        // (keeping "Typing into" longest), so the selected entry stays visible.
        var head = header
        var showCount = true
        if 1 + head.count + 1 >= rows { showCount = false }
        while 1 + head.count >= rows, !head.isEmpty { head.removeLast() }
        var lines = [clip(prompt + query, cols)]
        lines += head.map { "\u{1b}[1m" + clip($0, cols) + "\u{1b}[0m" }
        if showCount {
            lines.append("\u{1b}[2m" + clip("  \(matches.count)/\(items.count)", cols) + "\u{1b}[0m")
        }
        let visible = max(1, rows - lines.count)
        if selected < top { top = selected }
        if selected >= top + visible { top = selected - visible + 1 }
        for row in top..<min(matches.count, top + visible) {
            let item = items[matches[row]]
            let text = clip("\(row == selected ? ">" : " ") \(item.label)  \(item.username)", cols)
            lines.append(row == selected ? "\u{1b}[7m" + text + "\u{1b}[0m" : text)
        }
        let cursor = min(cols, prompt.count + query.count + 1)
        emit("\u{1b}[H\u{1b}[2J" + lines.prefix(rows).joined(separator: "\r\n") + "\u{1b}[1;\(cursor)H")
    }

    draw()
    var buf = [UInt8](repeating: 0, count: 256)
    var pending: [UInt8] = []
    while pickAborted == 0 {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let ready = poll(&pfd, 1, 250)  // wake up to notice timeouts and resizes
        if ready < 0 { if errno == EINTR { continue }; throw posix("read keys") }
        if ready == 0 {
            if termSize() != size { draw() }
            continue
        }
        let n = read(fd, &buf, buf.count)
        if n < 0 { if errno == EINTR || errno == EAGAIN { continue }; throw posix("read keys") }
        if n == 0 { return nil }  // the terminal went away
        pending += buf[0..<n]

        var typed: [UInt8] = []
        func flushTyped() {
            guard !typed.isEmpty else { return }
            query += String(decoding: typed, as: UTF8.self)
            typed = []
            refilter()
        }
        var i = 0
        keys: while i < pending.count {
            let b = pending[i]
            switch b {
            case 0x1b:
                // Esc [ params final (CSI) or Esc O final (SS3) is a key such as
                // an arrow. Esc Esc cancels; Esc + another byte (Alt+key) is
                // ignored. An unfinished sequence waits for more input. A broken
                // one is dropped up to the stray byte, which is then read as a key
                // (so Ctrl+C or Esc still works).
                guard i + 1 < pending.count else { break keys }
                let kind = pending[i + 1]
                if kind == 0x1b { return nil }
                if kind == UInt8(ascii: "O") {
                    guard i + 2 < pending.count else { break keys }
                    guard (0x40...0x7E).contains(pending[i + 2]) else { i += 2; continue }
                    flushTyped()
                    arrow(pending[i + 2])
                    i += 3
                    continue
                }
                guard kind == UInt8(ascii: "[") else { i += 2; continue }
                var j = i + 2
                while j < pending.count, (0x20...0x3F).contains(pending[j]) { j += 1 }  // params, intermediates
                guard j < pending.count else { break keys }
                guard (0x40...0x7E).contains(pending[j]) else { i = j; continue }
                flushTyped()
                arrow(pending[j])
                i = j + 1
                continue
            case 0x0d:  // Enter
                flushTyped()
                if !matches.isEmpty { return matches[selected] }
            case 0x03:  // Ctrl+C
                return nil
            case 0x7f, 0x08:  // Backspace
                flushTyped()
                if !query.isEmpty { query.removeLast(); refilter() }
            case 0x15:  // Ctrl+U
                flushTyped()
                query = ""
                refilter()
            case 0x10: flushTyped(); move(-1)  // Ctrl+P
            case 0x0e: flushTyped(); move(1)   // Ctrl+N
            case 0x00..<0x20: break  // other control keys
            default: typed.append(b)
            }
            i += 1
        }
        // Keep a UTF-8 character split across reads for the next one.
        var cut = typed.count
        if !typed.isEmpty {
            for back in 1...min(3, typed.count) {
                let byte = typed[typed.count - back]
                if byte & 0xC0 == 0xC0 {  // lead byte: is its sequence complete?
                    let need = byte >= 0xF0 ? 4 : byte >= 0xE0 ? 3 : 2
                    if back < need { cut = typed.count - back }
                    break
                }
                if byte & 0x80 == 0 { break }
            }
        }
        let carry = Array(typed[cut...])
        typed.removeLast(typed.count - cut)
        flushTyped()
        pending = carry + Array(pending[i...])
        draw()

        // A lone Esc cancels, unless more bytes follow at once (a key sequence).
        if pending == [0x1b] {
            var more = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            if poll(&more, 1, 50) <= 0 { return nil }
        }
    }
    return nil  // timed out
}

// MARK: - Commands

func requireTTY(_ command: String) throws {
    guard isatty(STDIN_FILENO) == 1 else {
        throw Failure("no_tty", "Run `rex-vault \(command)` in a terminal.")
    }
}

/// Reads a secret without echo, from the terminal only.
func readSecret(_ prompt: String) throws -> String {
    var buf = [CChar](repeating: 0, count: 1024)
    defer { buf.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
    guard readpassphrase(prompt, &buf, buf.count, RPP_REQUIRE_TTY) != nil else {
        throw Failure("canceled", "Canceled.")
    }
    return String(cString: buf)
}

/// Reads a visible line (label, username), trimmed.
func readField(_ prompt: String) throws -> String {
    print(prompt, terminator: "")
    fflush(stdout)
    guard let line = readLine(strippingNewline: true) else { throw Failure("canceled", "Canceled.") }
    guard stripControls(line) == line else {
        throw Failure("control_chars", "Control characters (such as arrow keys or a tab) aren't allowed.")
    }
    return line.trimmingCharacters(in: .whitespaces)
}

func confirm(_ prompt: String, default yes: Bool) throws -> Bool {
    let answer = try readField(prompt + (yes ? " [Y/n] " : " [y/N] ")).lowercased()
    return answer.isEmpty ? yes : (answer == "y" || answer == "yes")
}

func readNewMasterPassword() throws -> String {
    let password = try readSecret("New master password: ")
    guard password.count >= minMasterPasswordLength else {
        throw Failure("weak_password",
                      "Use at least \(minMasterPasswordLength) characters (a long passphrase is best). Nothing was changed.")
    }
    guard try readSecret("Repeat the new master password: ").utf8.elementsEqual(password.utf8) else {
        throw Failure("no_match", "The passwords didn't match. Nothing was changed.")
    }
    return password
}

func readEntryPassword() throws -> String {
    let password = try readSecret("Password: ")
    guard !password.isEmpty else { throw Failure("no_password", "The password can't be empty. Nothing was saved.") }
    guard stripControls(password) == password else {
        throw Failure("control_chars",
                      "Rex can't type passwords with control characters (such as a tab). Nothing was saved.")
    }
    guard try readSecret("Repeat the password: ").utf8.elementsEqual(password.utf8) else {
        throw Failure("no_match", "The passwords didn't match. Nothing was saved.")
    }
    return password
}

/// Asks for the master password and opens the vault with it.
func unlock(_ prompt: String = "Master password: ") throws -> (file: VaultFile, key: SymmetricKey, entries: [Entry]) {
    let file = try readVault()
    let password = try readSecret(prompt)
    guard !password.isEmpty else { throw Failure("bad_password", "Incorrect master password.") }
    let key = try deriveKey(password: password, salt: file.salt, iterations: file.iterations)
    guard let entries = try openVault(file, key: key) else {
        throw Failure("bad_password", "Incorrect master password.")
    }
    return (file, key, entries)
}

func writeWrapper(_ key: SymmetricKey, vaultSalt: Data) throws {
    try writeOwnerOnly(try makeWrapper(key, vaultSalt: vaultSalt), to: wrapperURL)
}

/// The built-in picker, for choosing an entry to edit or delete.
func chooseEntry(_ entries: [Entry], _ action: String) throws -> Entry {
    guard !entries.isEmpty else {
        throw Failure("empty", "The vault is empty. Add an entry with: rex-vault add")
    }
    let shown = entries.map { (label: stripControls($0.label), username: stripControls($0.username)) }
    guard let idx = try builtinPick(shown, header: ["Choose the entry to \(action)", "Enter: choose   Esc: cancel"],
                                   prompt: "Entry> ")
    else { throw Failure("canceled", "Canceled.") }
    return entries[idx]
}

func cmdInit() throws {
    try requireTTY("init")
    let exists = Failure("exists", "A vault already exists at \(vaultURL.path).")
    if FileManager.default.fileExists(atPath: vaultURL.path) { throw exists }
    print("Creating a password vault at \(vaultURL.path).")
    print("If you forget the master password, the vault can't be recovered.")
    let password = try readNewMasterPassword()
    let salt = try randomBytes(saltLength)
    let key = try deriveKey(password: password, salt: salt, iterations: defaultIterations)
    let hadWrapper = try withVaultLock(exclusive: true) { () throws -> Bool in
        if FileManager.default.fileExists(atPath: vaultURL.path) { throw exists }
        try writeOwnerOnly(try sealVault([], key: key, salt: salt, iterations: defaultIterations), to: vaultURL)
        // A Touch ID setup left from an earlier vault can't open this one.
        let had = FileManager.default.fileExists(atPath: wrapperURL.path)
        if had && unlink(wrapperURL.path) != 0 && errno != ENOENT { throw posix("remove old Touch ID setup") }
        return had
    }
    if hadWrapper { print("Removed an old Touch ID setup that belonged to a previous vault.") }
    print("Vault created.")
    if try confirm("Set up Touch ID for Rex now?", default: true) {
        try enrollLocked(key)
        print("Touch ID is set up.")
    } else {
        print("You can set it up later with: rex-vault enroll")
    }
    print("Add entries with: rex-vault add")
}

func cmdAdd() throws {
    try requireTTY("add")
    let vault = try unlock()
    let label = try readField("Label: ")
    guard !label.isEmpty else { throw Failure("no_label", "The label can't be empty. Nothing was saved.") }
    let username = try readField("Username (optional): ")
    let password = try readEntryPassword()
    try updateVault(key: vault.key) {
        $0.append(Entry(id: UUID(), label: label, username: username, password: password))
    }
    print("Added \"\(label)\".")
}

func cmdList() throws {
    try requireTTY("list")
    let vault = try unlock()
    guard !vault.entries.isEmpty else {
        print("The vault is empty. Add an entry with: rex-vault add")
        return
    }
    for e in vault.entries {
        let user = stripControls(e.username)
        print(user.isEmpty ? stripControls(e.label) : "\(stripControls(e.label))  (\(user))")
    }
}

func cmdEdit() throws {
    try requireTTY("edit")
    let vault = try unlock()
    let old = try chooseEntry(vault.entries, "edit")
    print("Editing \"\(stripControls(old.label))\". Press Return to keep a value.")
    let label = try readField("Label [\(stripControls(old.label))]: ")
    let username = try readField("Username [\(stripControls(old.username))] (- to clear): ")
    let password = try confirm("Change the password?", default: false) ? try readEntryPassword() : nil
    try updateVault(key: vault.key) { entries in
        guard let i = entries.firstIndex(where: { $0.id == old.id }) else {
            throw Failure("gone", "That entry was deleted in another terminal. Nothing was saved.")
        }
        guard entries[i] == old else {
            throw Failure("entry_changed", "That entry was changed in another terminal. Nothing was saved.")
        }
        if !label.isEmpty { entries[i].label = label }
        if username == "-" { entries[i].username = "" } else if !username.isEmpty { entries[i].username = username }
        if let password { entries[i].password = password }
    }
    print("Saved \"\(label.isEmpty ? stripControls(old.label) : label)\".")
}

func cmdDelete() throws {
    try requireTTY("delete")
    let vault = try unlock()
    let entry = try chooseEntry(vault.entries, "delete")
    guard try confirm("Delete \"\(stripControls(entry.label))\"?", default: false) else {
        print("Nothing was deleted.")
        return
    }
    try updateVault(key: vault.key) { entries in
        guard let i = entries.firstIndex(where: { $0.id == entry.id }) else {
            throw Failure("gone", "That entry was already deleted in another terminal.")
        }
        guard entries[i] == entry else {
            throw Failure("entry_changed", "That entry was changed in another terminal. Nothing was deleted.")
        }
        entries.remove(at: i)
    }
    print("Deleted \"\(stripControls(entry.label))\".")
}

func cmdPasswd() throws {
    try requireTTY("passwd")
    let vault = try unlock("Current master password: ")
    let password = try readNewMasterPassword()
    let salt = try randomBytes(saltLength)
    let newKey = try deriveKey(password: password, salt: salt, iterations: defaultIterations)
    let wrapperNote: String? = try withVaultLock(exclusive: true) {
        let file = try readVaultUnlocked()
        guard let entries = try openVault(file, key: vault.key) else {
            throw Failure("changed", "The master password was changed in another terminal. Nothing was changed.")
        }
        // The vault first: if refreshing Touch ID then fails, the vault is
        // intact and the stale wrapper is removed (it can't open it anyway).
        try writeOwnerOnly(try sealVault(entries, key: newKey, salt: salt, iterations: defaultIterations),
                           to: vaultURL)
        guard FileManager.default.fileExists(atPath: wrapperURL.path) else { return nil }
        do {
            try writeWrapper(newKey, vaultSalt: salt)
            return "Touch ID setup refreshed."
        } catch {
            unlink(wrapperURL.path)
            return "Couldn't refresh Touch ID (\(error.localizedDescription)); run: rex-vault enroll"
        }
    }
    print("Master password changed.")
    if let wrapperNote { print(wrapperNote) }
}

/// Writes the Touch ID wrapper for `key` under the exclusive lock, after
/// checking that `key` still opens the vault (the master password may have
/// changed in another terminal meanwhile).
func enrollLocked(_ key: SymmetricKey) throws {
    try withVaultLock(exclusive: true) {
        let file = try readVaultUnlocked()
        guard try openVault(file, key: key) != nil else {
            throw Failure("changed", "The master password was changed in another terminal. Nothing was changed.")
        }
        try writeWrapper(key, vaultSalt: file.salt)
    }
}

func cmdEnroll() throws {
    try requireTTY("enroll")
    let vault = try unlock()
    try enrollLocked(vault.key)
    print("Done. Touch ID is set up for Rex (\(wrapperURL.path)).")
}

func cmdUnenroll() throws {
    if FileManager.default.fileExists(atPath: ownDir.path) {
        try withVaultLock(exclusive: true) {
            if unlink(wrapperURL.path) != 0 && errno != ENOENT { throw posix("remove wrapper") }
        }
    }
    print("Touch ID setup for Rex removed.")
}

func cmdStatus() {
    let vault = FileManager.default.fileExists(atPath: vaultURL.path)
    let enrolled = FileManager.default.fileExists(atPath: wrapperURL.path)
    print("vault:    \(vault ? vaultURL.path : "missing, run: rex-vault init")")
    print("touch id: \(enrolled ? "enrolled (\(wrapperURL.path))" : "not enrolled, run: rex-vault enroll")")
}

struct PickOptions {
    var session = ""
    var block = ""
    var guarded = true
    var pressEnter = true
}

func parsePick(_ args: [String]) throws -> PickOptions {
    var o = PickOptions()
    var it = args.makeIterator()
    while let a = it.next() {
        switch a {
        case "--session": o.session = it.next() ?? ""
        case "--block": o.block = it.next() ?? ""
        case "--send-anyway": o.guarded = false
        case "--no-enter": o.pressEnter = false
        default: throw Failure("usage", "unknown option \(a)")
        }
    }
    guard !o.session.isEmpty, !o.block.isEmpty else {
        throw Failure("usage", "usage: rex-vault pick --session S --block B [--send-anyway] [--no-enter]")
    }
    return o
}

func rexPath() throws -> String {
    let bundled = appSupport
        .appendingPathComponent("com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS")
        .path
    // Not the Homebrew folders: its `rex` formula is an unrelated program.
    // REX_BIN_DIR is set by Rex in its panes.
    guard let p = findExecutable("rex", preferred: [bundled], extra: [env["REX_BIN_DIR"] ?? ""]) else {
        throw Failure("no_rex", "Can't find the rex command.")
    }
    return p
}

// MARK: - Prompt check
//
// A password prompt is canonical input with echo off. An idle zsh line
// editor also has echo off, but not canonical, so it never passes.

/// What `checkTarget` found: where keys will land, and what is reading them.
/// The first check's result is pinned: the second check (right before
/// typing) must see the same program the picker header named.
struct TargetState {
    /// The Rex pane's foreground process (e.g. sudo, ssh, herdr): its PID and
    /// name. Both are pinned: a program can exec another and keep its PID.
    var fgPID: Int32
    var fgName: String
    /// For herdr panes: the pane, its shell and tty, and the tty's foreground
    /// process group (the program at the inner prompt).
    var herdrPane: String? = nil
    var herdrShellPID: Int32? = nil
    var herdrTTY: String? = nil
    var herdrPGID: Int32? = nil
    /// The programs in that process group (PID -> command), pinned too.
    var herdrMembers: [Int32: String] = [:]
    /// The program reading the keys (e.g. "sudo"), for the picker header.
    var reader: String
    var atPrompt: Bool
}

let pickerPrograms: Set<String> = ["rex-vault", "rex-vault-test"]
let pickerLabel = "rex-vault picker"  // must match PICKER_LABEL in password.lua
let pickerTarget = Failure("picker_target", "That pane is a password picker; nothing was typed.")

func rexForeground(_ rex: String, _ o: PickOptions) throws -> [String: Any] {
    guard let r = try? run(rex, ["block", "call", "-s", o.session, "-b", o.block, "process"]), r.status == 0,
          let p = (try? JSONSerialization.jsonObject(with: r.stdout)) as? [String: Any],
          let fg = p["foreground"] as? [String: Any]
    else { throw Failure("mode_failed", "Couldn't inspect the pane, so nothing was typed.") }
    return fg
}

/// Inspect the target pane. Throws when it must never receive a password
/// (a picker, an unsupported herdr); `atPrompt` says whether it is at a
/// hidden-input prompt. `pinned` is the result of the first check.
func checkTarget(_ rex: String, _ o: PickOptions, pinned: TargetState?) throws -> TargetState {
    // Typing into a picker's query field would show the password in plain text.
    // Picker panes carry this label (set by password.lua); Rex reports their
    // foreground program as `login`, so the label is the reliable signal.
    guard let args = try? JSONSerialization.data(withJSONObject: ["block_id": o.block, "session_id": o.session]),
          let argsJSON = String(data: args, encoding: .utf8),
          let d = try? run(rex, ["api", "call", "-s", o.session, "session.describe_block", argsJSON]), d.status == 0,
          let desc = (try? JSONSerialization.jsonObject(with: d.stdout)) as? [String: Any],
          let block = desc["block"] as? [String: Any]
    else { throw Failure("mode_failed", "Couldn't inspect the pane, so nothing was typed.") }
    if (block["label"] as? String) == pickerLabel { throw pickerTarget }

    let fg = try rexForeground(rex, o)
    let name = (fg["name"] as? String) ?? "?"
    if pickerPrograms.contains(name) { throw pickerTarget }
    guard let pidNumber = fg["pid"] as? NSNumber, CFGetTypeID(pidNumber) != CFBooleanGetTypeID(),
          case let fgPID = pidNumber.int32Value, fgPID > 0
    else { throw Failure("mode_failed", "Couldn't inspect the pane, so nothing was typed.") }
    // The keys must go to the program the picker header named. If it exited
    // meanwhile (sudo finished, an ssh session dropped back to the local
    // shell), refuse, in Send Anyway too.
    if let pinned, pinned.fgPID != fgPID || pinned.fgName != name {
        throw Failure("target_changed",
            "The program in that pane changed while you were choosing; nothing was typed.")
    }
    // Send Anyway skips every prompt check by design (that is its job for
    // panes that can't be checked). Inside herdr it still pins the inner pane
    // and program if the first check can see them; if not, only the refusals
    // above apply, and the picker header says so.
    if !o.guarded {
        if name == "herdr" {
            if let pinned {
                if pinned.herdrPane != nil {
                    return try checkHerdr(fgPID: fgPID, fgName: name, pinned: pinned, guarded: false)
                }
            } else {
                do {
                    return try checkHerdr(fgPID: fgPID, fgName: name, pinned: nil, guarded: false)
                } catch let f as Failure where ["picker_target", "herdr_scrolled"].contains(f.code) {
                    throw f  // herdr could be inspected, and the keys must not go there
                } catch {}
            }
            return TargetState(fgPID: fgPID, fgName: name, reader: "unknown herdr pane", atPrompt: false)
        }
        return TargetState(fgPID: fgPID, fgName: name, reader: name, atPrompt: false)
    }
    if name == "herdr" {
        return try checkHerdr(fgPID: fgPID, fgName: name, pinned: pinned, guarded: true)
    }
    if pinned?.herdrPane != nil {
        throw Failure("target_changed", "The pane changed while you were choosing; nothing was typed.")
    }
    guard let r = try? run(rex, ["block", "call", "-s", o.session, "-b", o.block, "input_mode"]),
          r.status == 0,
          let m = (try? JSONSerialization.jsonObject(with: r.stdout)) as? [String: Any]
    else { throw Failure("mode_failed", "Couldn't read the pane's input mode, so nothing was typed.") }
    let atPrompt = (m["canonical"] as? Bool) == true && (m["echo"] as? Bool) == false
    return TargetState(fgPID: fgPID, fgName: name, reader: name, atPrompt: atPrompt)
}

/// Whether the foreground group still holds the programs the first check saw.
/// We can't tell which of them reads the keys, so for Send Anyway, which has
/// no prompt check to fall back on, nothing may change. For Fill, only the
/// group's leader may exit, as `curl` does in `curl ... | sudo tee` while sudo
/// still waits; new programs may join only while the leader is running. A
/// program that kept its PID must still be the same program (no exec).
func sameHerdrPrograms(leader: Int32, before: [Int32: String], now: [Int32: String], guarded: Bool) -> Bool {
    if now == before { return true }
    guard guarded, !now.isEmpty,
          before.allSatisfy({ now[$0.key] == $0.value || ($0.key == leader && now[leader] == nil) })
    else { return false }
    return now[leader] != nil || now.keys.allSatisfy { before[$0] != nil }
}

/// herdr hides the inner prompt from Rex. Keys written to the Rex pane go
/// to herdr's focused pane, so check that pane's tty directly. `guarded` is
/// false for Send Anyway, which only needs the pane and program pinned.
func checkHerdr(fgPID: Int32, fgName: String, pinned: TargetState?, guarded: Bool) throws -> TargetState {
    let failed = Failure("mode_failed",
        "Couldn't read the focused herdr pane's input mode, so nothing was typed.")
    // Only a plain `herdr` (default local session) is understood: with
    // --session/--remote the herdr CLI below would describe another session.
    // (Started by its path is fine; a path with a space is refused.)
    guard let args = try? run("/bin/ps", ["-o", "args=", "-p", String(fgPID)]), args.status == 0
    else { throw failed }
    let argv = String(decoding: args.stdout, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    guard !argv.contains(where: \.isWhitespace), (argv as NSString).lastPathComponent == "herdr" else {
        throw Failure("herdr_unsupported",
            "This herdr was started with options (e.g. --session or --remote) that Fill can't check.\n" +
            "Nothing was typed. Use Password: Send Anyway if you're sure.")
    }
    guard let herdr = findExecutable("herdr", preferred: brewDirs) else { throw failed }
    func json(_ args: [String]) throws -> [String: Any] {
        guard let r = try? run(herdr, args), r.status == 0,
              let j = (try? JSONSerialization.jsonObject(with: r.stdout)) as? [String: Any],
              let result = j["result"] as? [String: Any] else { throw failed }
        return result
    }
    // A plain herdr can switch its UI to a saved SSH machine without changing
    // its argv, while the herdr CLI below keeps describing the local server:
    // the check would read a local pane while the keys go to a remote one.
    // herdr doesn't report which machine its UI shows, so refuse whenever
    // any machine is saved.
    guard let m = try? run(herdr, ["machine", "list", "--json"]), m.status == 0 else { throw failed }
    guard let machines = (try? JSONSerialization.jsonObject(with: m.stdout)) as? [Any], machines.isEmpty else {
        throw Failure("herdr_machines",
            "herdr has saved SSH machines, so Fill can't tell which machine's pane would get the keys.\n" +
            "Nothing was typed. Use Password: Send Anyway if you're sure.")
    }
    let panes = (try json(["pane", "list"])["panes"] as? [[String: Any]]) ?? []
    let focused = panes.filter { ($0["focused"] as? Bool) == true }
    guard focused.count == 1, let paneID = focused[0]["pane_id"] as? String else { throw failed }
    if let pinned, pinned.herdrPane != paneID {
        throw Failure("target_changed", "herdr's focus moved to another pane while you were choosing; nothing was typed.")
    }
    // A scrolled-back pane sends keys to herdr's scroll/copy mode, not the prompt.
    if let scroll = focused[0]["scroll"] as? [String: Any],
       let offset = (scroll["offset_from_bottom"] as? NSNumber)?.intValue, offset != 0 {
        throw Failure("herdr_scrolled", "The herdr pane is scrolled back; scroll to the bottom and try again.")
    }

    let tty: String
    let shellPID: Int32
    if let pinnedTTY = pinned?.herdrTTY, let pinnedShell = pinned?.herdrShellPID {
        tty = pinnedTTY  // same pane as the first check: skip two lookups
        shellPID = pinnedShell
    } else {
        guard let info = try json(["pane", "process-info", "--pane", paneID])["process_info"] as? [String: Any],
              let pidNumber = info["shell_pid"] as? NSNumber,
              CFGetTypeID(pidNumber) != CFBooleanGetTypeID(),
              case let pid = pidNumber.int32Value, pid > 0,
              let ps = try? run("/bin/ps", ["-o", "tty=", "-p", String(pid)]), ps.status == 0
        else { throw failed }
        shellPID = pid
        tty = String(decoding: ps.stdout, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        let number = tty.dropFirst(4)
        guard tty.hasPrefix("ttys"), !number.isEmpty, number.allSatisfy({ $0.isASCII && $0.isNumber })
        else { throw failed }
    }
    let fd = open("/dev/\(tty)", O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)
    guard fd >= 0 else { throw failed }
    defer { close(fd) }
    var t = termios()
    guard tcgetattr(fd, &t) == 0 else { throw failed }
    let atPrompt = (t.c_lflag & tcflag_t(ICANON)) != 0 && (t.c_lflag & tcflag_t(ECHO)) == 0

    // Who is reading: the tty's foreground process group, as ps reports it
    // for the pane's shell. (tcgetpgrp fails with ENOTTY on macOS for a tty
    // that isn't our controlling terminal.) It must not change between the
    // checks: sudo finishing and another program taking the tty is refused.
    guard let g = try? run("/bin/ps", ["-o", "tpgid=", "-p", String(shellPID)]), g.status == 0,
          let pgid = Int32(String(decoding: g.stdout, as: UTF8.self)
                               .trimmingCharacters(in: .whitespacesAndNewlines)),
          pgid > 0
    else { throw failed }
    if let pinned, pinned.herdrPGID != pgid {
        throw Failure("target_changed",
            "The program at the herdr pane's prompt changed while you were choosing; nothing was typed.")
    }
    // Every live program in that group: any of them may be the one reading.
    guard let l = try? run("/bin/ps", ["-t", tty, "-o", "pid=,pgid=,stat=,comm="]), l.status == 0
    else { throw failed }
    var members: [Int32: String] = [:]
    for line in String(decoding: l.stdout, as: UTF8.self).split(separator: "\n") {
        let f = line.split(separator: " ", maxSplits: 3, omittingEmptySubsequences: true)
        guard f.count == 4, let pid = Int32(f[0]), Int32(f[1]) == pgid, !f[2].hasPrefix("Z") else { continue }
        members[pid] = f[3].trimmingCharacters(in: .whitespaces)
    }
    guard !members.isEmpty else { throw failed }
    if members.values.contains(where: { pickerPrograms.contains(($0 as NSString).lastPathComponent) }) {
        throw pickerTarget  // e.g. `rex-vault edit`, whose search field shows what is typed
    }
    if let pinned, !sameHerdrPrograms(leader: pgid, before: pinned.herdrMembers, now: members, guarded: guarded) {
        throw Failure("target_changed",
            "The program at the herdr pane's prompt changed while you were choosing; nothing was typed.")
    }
    // Name them all in the header ("curl, sudo"), the group's leader first.
    var names: [String] = []
    for (_, comm) in members.sorted(by: { ($0.key == pgid ? 0 : 1, $0.key) < ($1.key == pgid ? 0 : 1, $1.key) }) {
        let name = (comm as NSString).lastPathComponent
        if !names.contains(name) { names.append(name) }
    }
    let reader = names.prefix(4).joined(separator: ", ") + (names.count > 4 ? ", …" : "")
    return TargetState(fgPID: fgPID, fgName: fgName, herdrPane: paneID, herdrShellPID: shellPID, herdrTTY: tty,
                       herdrPGID: pgid, herdrMembers: members, reader: "\(reader) (herdr pane \(paneID))",
                       atPrompt: atPrompt)
}

/// Show `message` and wait for a key so the floating pane doesn't vanish
/// before it can be read. Closes on its own after a while.
func pause(_ message: String) {
    FileHandle.standardError.write(Data("\n\(message)\n\nPress any key to close.".utf8))
    alarm(pauseSeconds)  // the SIGALRM handler exits when no child is running
    var t = termios()
    if tcgetattr(STDIN_FILENO, &t) == 0 {
        tcflush(STDIN_FILENO, TCIFLUSH)  // keys typed earlier must not dismiss the message
        var raw = t
        raw.c_lflag &= ~tcflag_t(ICANON | ECHO | ISIG)  // Ctrl+C is just a key here
        tcsetattr(STDIN_FILENO, TCSANOW, &raw)
        var c: UInt8 = 0
        _ = read(STDIN_FILENO, &c, 1)
        tcsetattr(STDIN_FILENO, TCSANOW, &t)
    }
    alarm(0)
}

let pauseSeconds: UInt32 = 120
let finishSeconds: UInt32 = 20

/// Abort (timeout or Ctrl+C): stop the running child and let the normal
/// path clean up (spawning rex from a signal handler isn't safe). The
/// built-in picker notices `pickAborted` itself and restores the terminal.
/// Otherwise, with no child running (Touch ID wait, pause), just exit.
func installPickAbortHandler() {
    let abort: @convention(c) (Int32) -> Void = { _ in
        pickAborted = 1
        if childPID > 0 { kill(childPID, SIGTERM) } else if builtinPickerActive == 0 { _exit(0) }
    }
    signal(SIGALRM, abort)
    signal(SIGINT, abort)
}

func cmdPick(_ args: [String]) throws {
    installPickAbortHandler()
    alarm(pickIdleSeconds)
    let o = try parsePick(args)
    if let s = env["REX_SERVER"], !s.isEmpty, !isSocketAddress(s) {
        throw Failure("remote_server", "Fill only works with a local Rex server; nothing was typed.")
    }
    pickTarget = o  // only now: refocusing would otherwise run rex for a server we refused
    let rex = try rexPath()
    let notAtPrompt = Failure("not_at_prompt",
        "That pane isn't at a password prompt, so nothing was typed.\n" +
        "(Inside herdr, the focused herdr pane is checked. In tmux, or for sudo inside ssh,\n" +
        "use Password: Send Anyway.)")

    // Check first so a stray keypress doesn't cost a Touch ID prompt.
    let first = try checkTarget(rex, o, pinned: nil)
    if o.guarded && !first.atPrompt { throw notAtPrompt }

    // Vault and wrapper as one snapshot, so a concurrent `passwd` can't pair
    // a new vault with an old wrapper.
    guard FileManager.default.fileExists(atPath: vaultURL.path) else { throw noVault }
    let (file, wrapperData) = try withVaultLock(exclusive: false) {
        (try readVaultUnlocked(), try? Data(contentsOf: wrapperURL))
    }
    guard let wrapper = wrapperData else {
        throw Failure("not_enrolled", "Touch ID isn't set up for Rex yet. In a terminal run:\n  rex-vault enroll")
    }
    FileHandle.standardError.write(Data("Touch ID to unlock the password vault…\n".utf8))
    let key = try unwrapKey(wrapper, vaultSalt: file.salt)
    guard let entries = try openVault(file, key: key) else {
        throw Failure("mismatch", "The vault no longer matches the Touch ID setup. Run: rex-vault enroll")
    }
    guard !entries.isEmpty else {
        throw Failure("empty", "The vault is empty. In a terminal run:\n  rex-vault add")
    }

    let into = "Typing into: \(stripControls(first.reader))"
    let header = o.guarded
        ? "\(into)\nEnter: fill\(o.pressEnter ? " and press Return" : "")   Esc: cancel"
        : "\(into)\nSEND ANYWAY: no prompt check, no Return   Esc: cancel"
    // Drop keys typed while Touch ID was up, so a stray Enter is unlikely to
    // pick an entry before the list is visible.
    tcflush(STDIN_FILENO, TCIFLUSH)
    // Labels and usernames only; the picker never sees a password.
    let shown = entries.map { (label: stripControls($0.label), username: stripControls($0.username)) }
    let chosen = try builtinPick(shown, header: header.components(separatedBy: "\n"))
    // Past the picker: a short limit for the re-check and the write.
    alarm(finishSeconds)
    guard pickAborted == 0, let idx = chosen else {
        throw Failure("canceled", "")  // timeout, Esc or Ctrl+C
    }

    let password = entries[idx].password
    guard !password.isEmpty else { throw Failure("no_password", "That entry has no password.") }
    // Typing a password with control characters stripped would only send a
    // wrong one (and submit it), so refuse instead.
    guard stripControls(password) == password else {
        throw Failure("control_chars",
                      "That password contains control characters (such as a tab), so it wasn't typed.")
    }

    // Re-check right before typing: the prompt may have ended, or herdr's
    // focus moved, while Touch ID or the picker was up.
    let second = try checkTarget(rex, o, pinned: first)
    if o.guarded && !second.atPrompt { throw notAtPrompt }
    let text = (o.guarded && o.pressEnter) ? password + "\r" : password
    var payload = try JSONSerialization.data(withJSONObject: ["data": text])
    defer { payload.resetBytes(in: 0..<payload.count) }
    let w = try run(rex, ["block", "call", "-s", o.session, "-b", o.block, "write", "-"], stdinData: payload)
    alarm(0)
    guard w.status == 0 else {
        throw Failure("write_failed", "Couldn't type into the pane (rex exit \(w.status)).")
    }
}

nonisolated(unsafe) var pickTarget: PickOptions?

/// Test builds can log how `pick` ended (outcome codes only, never secrets).
func debugLog(_ what: String) {
    #if REX_VAULT_TESTING
    guard let path = env["REX_VAULT_DEBUG_LOG"] else { return }
    let fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard fd >= 0 else { return }
    defer { close(fd) }
    let line = Data("\(Date()) \(what)\n".utf8)
    _ = line.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
    #endif
}

/// Give focus back to the pane the picker was opened for. Skipped after a
/// timeout, when the user may well be working in another tab by now.
func refocusTarget() {
    guard pickAborted == 0, let o = pickTarget, let rex = try? rexPath(),
          let focus = try? JSONSerialization.data(withJSONObject: ["block_id": o.block]),
          let focusJSON = String(data: focus, encoding: .utf8)
    else { return }
    _ = try? run(rex, ["api", "call", "-s", o.session, "session.focus_block", focusJSON])
}

// MARK: - Main

var rl = rlimit(rlim_cur: 0, rlim_max: 0)
setrlimit(RLIMIT_CORE, &rl)  // never dump decrypted memory to disk
signal(SIGPIPE, SIG_IGN)      // a child closing its stdin early is an error, not a crash
#if !REX_VAULT_TESTING
// No debugger attaching to read decrypted memory. ptrace isn't exported to
// Swift, so look it up; PT_DENY_ATTACH is 31 in <sys/ptrace.h>.
if let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "ptrace") {  // RTLD_DEFAULT
    typealias PtraceFn = @convention(c) (Int32, pid_t, UnsafeMutableRawPointer?, Int32) -> Int32
    _ = unsafeBitCast(sym, to: PtraceFn.self)(31, 0, nil, 0)
}
#endif

let args = Array(CommandLine.arguments.dropFirst())
let noArgCommands: Set<String> = ["init", "add", "edit", "delete", "list", "passwd", "enroll", "unenroll", "status"]
if let cmd = args.first, noArgCommands.contains(cmd), args.count > 1 {
    FileHandle.standardError.write(Data(
        "rex-vault \(cmd) takes no arguments; it asks for everything it needs.\nNever put a password on the command line.\n".utf8))
    exit(64)
}
do {
    switch args.first {
    case "init": try cmdInit()
    case "add": try cmdAdd()
    case "edit": try cmdEdit()
    case "delete": try cmdDelete()
    case "list": try cmdList()
    case "passwd": try cmdPasswd()
    case "enroll": try cmdEnroll()
    case "unenroll": try cmdUnenroll()
    case "status": cmdStatus()
    #if REX_VAULT_TESTING
    case "ui-test":  // picker check with dummy entries, no vault involved
        installPickAbortHandler()  // kill -ALRM tests the timeout path
        let r = try builtinPick([("Dummy sudo", "tester"), ("Dummy ssh", "deploy"), ("Ünïcödé entry", "😀 user"),
                                 ("長い名前のエントリー、とても長いラベルのテストです", "ユーザー名")],
                                header: ["Typing into: test", "Enter: fill   Esc: cancel"])
        print("ui-test: picked \(r.map(String.init) ?? "nothing")")
        debugLog("ui-test: picked \(r.map(String.init) ?? "nothing")")
    #endif
    #if REX_VAULT_TESTING
    case "check-test":  // pick's two target checks, without the vault or typing
        let o = try parsePick(Array(args.dropFirst()))
        let rex = try rexPath()
        let first = try checkTarget(rex, o, pinned: nil)
        print("first: \(first.reader) prompt=\(first.atPrompt)")
        fflush(stdout)  // the test waits for this line
        _ = readLine()
        let second = try checkTarget(rex, o, pinned: first)
        print("second: \(second.reader) prompt=\(second.atPrompt)")
    case "lookup-test":  // where rex and herdr would be run from, and whether REX_SERVER is local
        print("rex: \((try? rexPath()) ?? "not found")")
        print("herdr: \(findExecutable("herdr", preferred: brewDirs) ?? "not found")")
        print("local: \(isSocketAddress(env["REX_SERVER"] ?? ""))")
    #endif
    case "pick":
        try cmdPick(Array(args.dropFirst()))
        debugLog("pick: typed")
        refocusTarget()
    default:
        print("""
            usage: rex-vault init | add | edit | delete | list | passwd
                   rex-vault enroll | unenroll | status
                   rex-vault pick --session S --block B [--send-anyway] [--no-enter]
            """)
        exit(args.isEmpty ? 0 : 64)
    }
} catch let f as Failure {
    if args.first == "pick" {
        debugLog("pick: \(f.code) \(f.message)")
        // After a timeout nobody is there to dismiss the message.
        if f.code != "canceled" && pickAborted == 0 { pause(f.message) }
        refocusTarget()
        exit(0)  // exit 0 so Rex closes the floating pane
    } else {
        FileHandle.standardError.write(Data("rex-vault: \(f.message)\n".utf8))
    }
    exit(1)
} catch {
    if args.first == "pick" {
        debugLog("pick: error \(error.localizedDescription)")
        if pickAborted == 0 { pause(error.localizedDescription) }
        refocusTarget()
        exit(0)
    }
    FileHandle.standardError.write(Data("rex-vault: \(error.localizedDescription)\n".utf8))
    exit(1)
}
