// Writes a throwaway rex-vault vault (format 1), for testing a test build
// (REX_VAULT_DIR=DIR). `rex-vault add` refuses passwords with control
// characters, so this is the way to test pick's refusal to type one.
// usage: make-test-vault DIR MASTER_PASSWORD
// Entries: "Dummy sudo" (dummy-sudo-pw), "Dummy ssh" (dummy-ssh-pw\twith-tab).
import CommonCrypto
import CryptoKit
import Foundation

let a = CommandLine.arguments
guard a.count == 3 else { print("usage: make-test-vault DIR MASTER_PASSWORD"); exit(64) }
let dir = URL(fileURLWithPath: a[1], isDirectory: true)
try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

struct E: Encodable { let id: UUID; let label: String; let username: String; let password: String }
let entries = [
    E(id: UUID(), label: "Dummy sudo", username: "tester", password: "dummy-sudo-pw"),
    E(id: UUID(), label: "Dummy ssh", username: "deploy", password: "dummy-ssh-pw\twith-tab"),
]

let iterations: UInt32 = 2_000_000
var salt = [UInt8](repeating: 0, count: 16)
_ = SecRandomCopyBytes(kSecRandomDefault, 16, &salt)
var key = [UInt8](repeating: 0, count: 32)
let pw = Array(a[2].utf8)
_ = pw.withUnsafeBufferPointer { p in
    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
        UnsafeRawPointer(p.baseAddress!).assumingMemoryBound(to: Int8.self), p.count,
        salt, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), iterations, &key, 32)
}
var header = Data("REXVAULT".utf8)
header.append(1)
header.append(1)
withUnsafeBytes(of: iterations.bigEndian) { header.append(contentsOf: $0) }
header.append(contentsOf: salt)
let sealed = try AES.GCM.seal(try JSONEncoder().encode(entries), using: SymmetricKey(data: key),
                              authenticating: header).combined!
try (header + sealed).write(to: dir.appendingPathComponent("passwords.vault"))
print("wrote \(dir.path)/passwords.vault")
