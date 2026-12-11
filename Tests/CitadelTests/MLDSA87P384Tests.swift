import Foundation
import Crypto
import NIOCore
@testable import NIOSSH
import XCTest
@testable import Citadel

/// Tests for the ssh-mldsa87-p384 composite scheme against files written by
/// OpenSSH's own ssh-keygen (mldsa87_p384*): a key pair, an SSHSIG signature,
/// and user and host certificates issued by a CA of the same type.
///
/// Signing is randomized, so produced signatures can only be round-trip
/// verified, never byte-compared.
final class MLDSA87P384Tests: XCTestCase {

    static func loadTestData(_ name: String) throws -> String {
        let url = Bundle.module.url(forResource: name, withExtension: nil, subdirectory: "TestData")!
        return try String(contentsOf: url, encoding: .utf8)
    }

    /// The public blob and private field of an unencrypted OpenSSH key file.
    static func loadPrivateKeyFields() throws -> (publicKey: Data, secret: Data) {
        let pem = try loadTestData("mldsa87_p384")
        let base64 = pem.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        var envelope = ByteBuffer(data: try XCTUnwrap(Data(base64Encoded: base64)))
        XCTAssertEqual(envelope.readString(length: 15), "openssh-key-v1\0")
        _ = envelope.readSSHBuffer() // cipher
        _ = envelope.readSSHBuffer() // KDF name
        _ = envelope.readSSHBuffer() // KDF options
        XCTAssertEqual(envelope.readInteger(as: UInt32.self), 1)
        _ = envelope.readSSHBuffer() // public key
        var secret = try XCTUnwrap(envelope.readSSHBuffer())
        XCTAssertEqual(secret.readInteger(as: UInt32.self), secret.readInteger(as: UInt32.self))
        XCTAssertEqual(secret.readSSHString(), MLDSA87P384SSH.algorithmName)
        let publicKey = try XCTUnwrap(secret.readSSHBuffer())
        let secretField = try XCTUnwrap(secret.readSSHBuffer())
        return (Data(publicKey.readableBytesView), Data(secretField.readableBytesView))
    }

    override class func setUp() {
        super.setUp()
        SSHAlgorithms.all.registerPublicKeyAlgorithms()
    }

    // MARK: - Files from OpenSSH

    func testOpenSSHPrivateKeyDerivesItsPublicKey() throws {
        let fields = try Self.loadPrivateKeyFields()
        let key = try MLDSA87P384SSH.PrivateKey(secretRepresentation: fields.secret)
        XCTAssertEqual(key.compositePublicKey.rawRepresentation, fields.publicKey)
        XCTAssertEqual(key.secretRepresentation, fields.secret)

        let line = try Self.loadTestData("mldsa87_p384.pub").split(separator: " ").prefix(2).joined(separator: " ")
        XCTAssertEqual(String(openSSHPublicKey: NIOSSHPrivateKey(custom: key).publicKey), line)
        XCTAssertEqual(String(openSSHPublicKey: try NIOSSHPublicKey(openSSHPublicKey: line)), line)
    }

    func testOpenSSHSignatureVerifies() throws {
        let armored = try Self.loadTestData("mldsa87_p384.sig")
        let base64 = armored.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        var envelope = ByteBuffer(data: try XCTUnwrap(Data(base64Encoded: base64)))
        XCTAssertEqual(envelope.readString(length: 6), "SSHSIG")
        XCTAssertEqual(envelope.readInteger(as: UInt32.self), 1)
        var publicBlob = try XCTUnwrap(envelope.readSSHBuffer())
        let publicKey = try XCTUnwrap(publicBlob.readSSHHostKey())
        let namespace = try XCTUnwrap(envelope.readSSHBuffer())
        let reserved = try XCTUnwrap(envelope.readSSHBuffer())
        let hashAlgorithm = try XCTUnwrap(envelope.readSSHBuffer())
        XCTAssertEqual(String(decoding: hashAlgorithm.readableBytesView, as: UTF8.self), "sha512")
        var signatureBlob = try XCTUnwrap(envelope.readSSHBuffer())
        let signature = try XCTUnwrap(signatureBlob.readSSHSignature())
        var signed = ByteBuffer()
        signed.writeString("SSHSIG")
        for field in [Data(namespace.readableBytesView), Data(reserved.readableBytesView),
                      Data(hashAlgorithm.readableBytesView),
                      Data(SHA512.hash(data: Data("rootshell OpenSSH hybrid interoperability\n".utf8)))] {
            signed.writeInteger(UInt32(field.count))
            signed.writeBytes(field)
        }
        XCTAssertTrue(publicKey.isValidSignature(signature, for: signed))
        signed.writeInteger(UInt8(0))
        XCTAssertFalse(publicKey.isValidSignature(signature, for: signed))
    }

    func testOpenSSHCertificatesValidateAndRoundTrip() throws {
        let ca = try NIOSSHPublicKey(openSSHPublicKey: Self.loadTestData("mldsa87_p384-ca.pub"))
        let publicKey = try NIOSSHPublicKey(openSSHPublicKey: Self.loadTestData("mldsa87_p384.pub"))
        for (kind, principal, type) in [("user", "kit", NIOSSHCertifiedPublicKey.CertificateType.user),
                                        ("host", "localhost", .host)] {
            let line = try Self.loadTestData("mldsa87_p384-" + kind + "-cert.pub")
            XCTAssertTrue(line.hasPrefix(MLDSA87P384SSH.certifiedAlgorithmName + " "))
            let key = try NIOSSHPublicKey(openSSHPublicKey: line)
            var cert = try XCTUnwrap(NIOSSHCertifiedPublicKey(key))
            XCTAssertEqual(cert.key, publicKey)
            XCTAssertEqual(String(openSSHPublicKey: key), line.split(separator: " ").prefix(2).joined(separator: " "))
            _ = try cert.validate(principal: principal, type: type, allowedAuthoritySigningKeys: [ca])
            XCTAssertThrowsError(try cert.validate(principal: "wrong", type: type, allowedAuthoritySigningKeys: [ca]))
            cert.keyID = "tampered"
            XCTAssertThrowsError(try cert.validate(principal: principal, type: type, allowedAuthoritySigningKeys: [ca]))
        }
    }

    // MARK: - Fresh keys, negatives

    func testGeneratedKeySignAndVerify() throws {
        let key = try MLDSA87P384SSH.PrivateKey()
        XCTAssertEqual(key.compositePublicKey.rawRepresentation.count, 2592 + 4 + 97)
        let message = Data("the quick brown fox".utf8)
        let signature = try key.signature(for: message) as! MLDSA87P384SSH.Signature
        XCTAssertTrue(key.compositePublicKey.isValidSignature(signature, for: message))

        // Round-trip through both wire encodings.
        let restored = try MLDSA87P384SSH.PrivateKey(secretRepresentation: key.secretRepresentation)
        XCTAssertEqual(restored.compositePublicKey.rawRepresentation, key.compositePublicKey.rawRepresentation)
        let reparsed = try MLDSA87P384SSH.Signature(rawRepresentation: signature.rawRepresentation)
        XCTAssertEqual(reparsed.rawRepresentation, signature.rawRepresentation)
        XCTAssertTrue(restored.compositePublicKey.isValidSignature(reparsed, for: message))

        // Another key must not verify it.
        XCTAssertFalse(try MLDSA87P384SSH.PrivateKey().compositePublicKey.isValidSignature(signature, for: message))
    }

    func testTamperedSignatureHalvesFail() throws {
        let key = try MLDSA87P384SSH.PrivateKey()
        let message = Data("tamper test".utf8)
        let signature = try key.signature(for: message) as! MLDSA87P384SSH.Signature
        let publicKey = key.compositePublicKey
        let ecdsa = try P384.Signing.ECDSASignature(rawRepresentation: signature.ecdsaSignature)

        // Flip a byte in the ML-DSA half.
        var mldsaTampered = signature.mldsaSignature
        mldsaTampered[100] ^= 0xff
        let badMLDSA = try MLDSA87P384SSH.Signature(mldsaSignature: mldsaTampered, ecdsaSignature: ecdsa)
        XCTAssertFalse(publicKey.isValidSignature(badMLDSA, for: message))

        // Flip a byte in the ECDSA half: proves BOTH halves are checked.
        var ecdsaTampered = signature.ecdsaSignature
        ecdsaTampered[60] ^= 0xff
        let badECDSA = try MLDSA87P384SSH.Signature(
            mldsaSignature: signature.mldsaSignature,
            ecdsaSignature: P384.Signing.ECDSASignature(rawRepresentation: ecdsaTampered)
        )
        XCTAssertFalse(publicKey.isValidSignature(badECDSA, for: message))

        // An ECDSA half over the bare message rather than M' must fail too.
        let bare = try P384.Signing.PrivateKey(rawRepresentation: key.p384Scalar).signature(for: message)
        let unbound = try MLDSA87P384SSH.Signature(mldsaSignature: signature.mldsaSignature, ecdsaSignature: bare)
        XCTAssertFalse(publicKey.isValidSignature(unbound, for: message))

        XCTAssertFalse(publicKey.isValidSignature(signature, for: Data("tamper test!".utf8)))
    }

    func testMalformedEncodingsRejected() throws {
        let key = try MLDSA87P384SSH.PrivateKey()
        let publicKey = key.compositePublicKey.rawRepresentation
        let signature = (try key.signature(for: Data("x".utf8)) as! MLDSA87P384SSH.Signature).rawRepresentation

        // Public key: truncated, trailing bytes, compressed point, point off the curve.
        XCTAssertThrowsError(try MLDSA87P384SSH.PublicKey(rawRepresentation: publicKey.dropLast()))
        XCTAssertThrowsError(try MLDSA87P384SSH.PublicKey(rawRepresentation: publicKey + [0]))
        let p384 = try P384.Signing.PublicKey(x963Representation: key.compositePublicKey.p384X963)
        var compressed = ByteBuffer(bytes: key.compositePublicKey.mldsaPublicKey)
        compressed.writeLengthPrefixed(p384.compressedRepresentation)
        XCTAssertThrowsError(try MLDSA87P384SSH.PublicKey(rawRepresentation: Data(compressed.readableBytesView)))
        var offCurve = publicKey
        offCurve[offCurve.count - 1] ^= 0x01
        XCTAssertThrowsError(try MLDSA87P384SSH.PublicKey(rawRepresentation: offCurve))

        // Signature: truncated, trailing bytes, negative r, oversized r.
        XCTAssertThrowsError(try MLDSA87P384SSH.Signature(rawRepresentation: signature.dropLast()))
        XCTAssertThrowsError(try MLDSA87P384SSH.Signature(rawRepresentation: signature + [0]))
        func signatureBody(r: [UInt8], s: [UInt8]) -> Data {
            var buffer = ByteBuffer(bytes: signature.prefix(MLDSA87P384SSH.mldsaSignatureLength))
            buffer.writeLengthPrefixed(r)
            buffer.writeLengthPrefixed(s)
            return Data(buffer.readableBytesView)
        }
        let one = [UInt8](repeating: 0, count: 47) + [1]
        XCTAssertNoThrow(try MLDSA87P384SSH.Signature(rawRepresentation: signatureBody(r: one, s: one)))
        XCTAssertThrowsError(try MLDSA87P384SSH.Signature(rawRepresentation: signatureBody(r: [0x80] + one.dropFirst(), s: one)))
        XCTAssertThrowsError(try MLDSA87P384SSH.Signature(rawRepresentation: signatureBody(r: [1] + one, s: one)))

        // Private key: short seed, zero scalar, trailing bytes.
        XCTAssertThrowsError(try MLDSA87P384SSH.PrivateKey(secretRepresentation: key.secretRepresentation.dropFirst()))
        var zeroScalar = ByteBuffer(bytes: key.mldsaSeed)
        zeroScalar.writeLengthPrefixed([UInt8]())
        XCTAssertThrowsError(try MLDSA87P384SSH.PrivateKey(secretRepresentation: Data(zeroScalar.readableBytesView)))
        XCTAssertThrowsError(try MLDSA87P384SSH.PrivateKey(secretRepresentation: key.secretRepresentation + [0]))
    }

    /// A short r or s must still be written as a minimal mpint and read back.
    func testShortECDSAValuesRoundTrip() throws {
        let key = try MLDSA87P384SSH.PrivateKey()
        let mldsa = (try key.signature(for: Data("x".utf8)) as! MLDSA87P384SSH.Signature).mldsaSignature
        var raw = Data(count: 96)
        raw[47] = 0x7f          // r = 0x7f: one byte, no sign padding
        raw[48] = 0x80          // s has its top bit set: needs a zero sign byte
        raw[95] = 0x01
        let signature = try MLDSA87P384SSH.Signature(
            mldsaSignature: mldsa,
            ecdsaSignature: P384.Signing.ECDSASignature(rawRepresentation: raw)
        )
        XCTAssertEqual(signature.rawRepresentation.count, 4627 + (4 + 1) + (4 + 49))
        XCTAssertEqual(try MLDSA87P384SSH.Signature(rawRepresentation: signature.rawRepresentation).ecdsaSignature, raw)
    }

    // MARK: - Delegated signing

    /// Signs each half with CryptoKit, an implementation independent of the
    /// one that verifies, the way a hardware-backed key would.
    func testDelegatedKeySignsWithIndependentImplementation() throws {
        guard #available(macOS 26, iOS 26, macCatalyst 26, visionOS 26, *) else { throw XCTSkip("CryptoKit MLDSA requires OS 26") }
        let mldsaKey = try MLDSA87.PrivateKey()
        let p384Key = P384.Signing.PrivateKey()
        let publicKey = try MLDSA87P384SSH.PublicKey(
            mldsaPublicKey: mldsaKey.publicKey.rawRepresentation,
            p384PublicKey: p384Key.publicKey
        )
        let key = MLDSA87P384SSH.DelegatedPrivateKey(
            publicKey: publicKey,
            signMLDSA: { message, context in try mldsaKey.signature(for: message, context: context) },
            signECDSA: { message in try p384Key.signature(for: message) }
        )

        let message = Data("delegated".utf8)
        let nioKey = NIOSSHPrivateKey(custom: key)
        XCTAssertTrue(String(openSSHPublicKey: nioKey.publicKey).hasPrefix("ssh-mldsa87-p384 "))
        let signature = try key.signature(for: message)
        XCTAssertTrue(publicKey.isValidSignature(signature, for: message))
        XCTAssertFalse(publicKey.isValidSignature(signature, for: Data("other".utf8)))

        // The software key built from the same halves is the same identity.
        var secret = ByteBuffer(bytes: mldsaKey.seedRepresentation)
        let scalar = p384Key.rawRepresentation.drop(while: { $0 == 0 })
        secret.writeLengthPrefixed((scalar.first! & 0x80 != 0 ? [0] : []) + scalar)
        let software = try MLDSA87P384SSH.PrivateKey(secretRepresentation: Data(secret.readableBytesView))
        XCTAssertEqual(software.compositePublicKey.rawRepresentation, publicKey.rawRepresentation)
        XCTAssertTrue(publicKey.isValidSignature(try software.signature(for: message), for: message))
    }

    // MARK: - Negotiation

    func testAdvertisedAfterTheOtherHostKeyAlgorithms() {
        NIOSSHAlgorithms.unregisterAlgorithms()
        defer {
            NIOSSHAlgorithms.unregisterAlgorithms()
            SSHAlgorithms.all.registerPublicKeyAlgorithms()
        }
        SSHAlgorithms.all.registerPublicKeyAlgorithms()
        XCTAssertEqual(SSHKeyExchangeStateMachine.supportedServerHostKeyAlgorithms.suffix(2),
                       ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384"])
        XCTAssertEqual(SSHKeyExchangeStateMachine.hostCertificateAlgorithms.suffix(2),
                       ["ssh-mldsa44-ed25519-cert", "ssh-mldsa87-p384-cert"])
    }
}

private extension ByteBuffer {
    /// An SSH string. Local because the NIOSSH and Citadel helpers of the same
    /// name collide when both modules are imported as testable.
    mutating func writeLengthPrefixed(_ bytes: some Collection<UInt8>) {
        writeInteger(UInt32(bytes.count))
        writeBytes(bytes)
    }
}
