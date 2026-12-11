import Foundation
import NIOCore
import NIOSSH
import Crypto
import CMLDSA87

/// Message both halves of a composite signature sign
/// (draft-ietf-lamps-pq-composite-sigs, as used by the OpenSSH composites).
enum CompositeSignatureMessage {
    /// Fixed 32-byte domain separator prepended to every composite message.
    static let domain = Data("CompositeAlgorithmSignatures2025".utf8)

    /// M' = domain || label || uint8(ctxlen) || ctx || SHA-512(message).
    static func make<D: DataProtocol>(label: Data, data: D, context: Data = Data()) -> Data {
        precondition(context.count <= 255, "composite context must fit in one byte")
        var hasher = SHA512()
        hasher.update(data: data)
        let digest = hasher.finalize()

        var mPrime = Data(capacity: domain.count + label.count + 1 + context.count + SHA512.byteCount)
        mPrime.append(domain)
        mPrime.append(label)
        mPrime.append(UInt8(context.count))
        mPrime.append(context)
        mPrime.append(contentsOf: digest)
        return mPrime
    }
}

/// Composite post-quantum user/host key algorithm: ssh-mldsa87-p384
///
/// Implements the ML-DSA-87 + ECDSA P-384 composite added to OpenSSH after
/// 10.6 (draft-ietf-sshm-composite-sigs-01). Both halves sign the derived
/// message M' (see `CompositeSignatureMessage`); the ML-DSA half also uses the
/// label as its FIPS 204 context string, and the ECDSA half hashes M' with
/// SHA-384. A signature is valid only if BOTH halves verify.
///
/// Wire format (NIOSSH handles the algorithm name prefix wrapping):
/// - Public key: one SSH string, mldsaPK(2592) || string(Q), where Q is the
///   97-byte uncompressed P-384 point
/// - Signature: one SSH string, mldsaSig(4627) || mpint(r) || mpint(s)
/// - Private key (OpenSSH key file): one SSH string, mldsaSeed(32) || mpint(d)
///
/// ML-DSA-87 comes from the BoringSSL vendored in swift-crypto, so there is no
/// OS availability gate.
public enum MLDSA87P384SSH {

    public static let algorithmName = "ssh-mldsa87-p384"
    public static let certifiedAlgorithmName = "ssh-mldsa87-p384-cert"

    public static let mldsaPublicKeyLength = 2592
    public static let mldsaSignatureLength = 4627
    public static let mldsaSeedLength = 32
    /// Uncompressed P-384 point: 0x04 || x(48) || y(48).
    static let p384PointLength = 97
    /// One P-384 coordinate or scalar.
    static let p384FieldLength = 48

    /// Algorithm label: second component of M' and the FIPS 204 context for
    /// the ML-DSA half.
    public static let compositeLabel = Data("COMPSIG-MLDSA87-ECDSA-P384-SHA512".utf8)

    /// The message both halves sign for `data`. SSH always uses an empty
    /// application context.
    public static func compositeMessage<D: DataProtocol>(for data: D) -> Data {
        CompositeSignatureMessage.make(label: compositeLabel, data: data)
    }

    // MARK: - Public key

    public struct PublicKey: NIOSSHPublicKeyProtocol, Sendable {
        public static let publicKeyPrefix = MLDSA87P384SSH.algorithmName
        public static var certifiedKeyPrefix: String? { MLDSA87P384SSH.certifiedAlgorithmName }
        public static var defaultHostKeyAlgorithms: [String]? { [MLDSA87P384SSH.algorithmName] }
        public static var supportsHostCertificates: Bool { true }

        /// Raw FIPS 204 public key (2592 bytes).
        public let mldsaPublicKey: Data
        /// Uncompressed P-384 point (97 bytes), validated to be on the curve.
        public let p384X963: Data

        /// mldsaPK(2592) || string(Q): the contents of the public key's SSH string.
        public var rawRepresentation: Data {
            var buffer = ByteBuffer()
            buffer.writeBytes(mldsaPublicKey)
            buffer.writeInteger(UInt32(p384X963.count))
            buffer.writeBytes(p384X963)
            return Data(buffer.readableBytesView)
        }

        public init(mldsaPublicKey: Data, p384PublicKey: P384.Signing.PublicKey) throws {
            guard mldsaPublicKey.count == MLDSA87P384SSH.mldsaPublicKeyLength else {
                throw MLDSAError(message: "Invalid ML-DSA-87 public key length \(mldsaPublicKey.count)")
            }
            self.mldsaPublicKey = Data(mldsaPublicKey)
            self.p384X963 = Data(p384PublicKey.x963Representation)
        }

        public init(rawRepresentation: Data) throws {
            var buffer = ByteBuffer(data: rawRepresentation)
            guard let mldsaPublicKey = buffer.readData(length: MLDSA87P384SSH.mldsaPublicKeyLength),
                  let point = buffer.readSSHBuffer(),
                  buffer.readableBytes == 0 else {
                throw MLDSAError(message: "Invalid ML-DSA-87+P-384 public key format")
            }
            // OpenSSH only accepts the uncompressed form; the initializer
            // below rejects points that are not on the curve.
            guard point.readableBytes == MLDSA87P384SSH.p384PointLength,
                  point.getInteger(at: point.readerIndex, as: UInt8.self) == 0x04 else {
                throw MLDSAError(message: "Invalid ML-DSA-87+P-384 public key point")
            }
            try self.init(
                mldsaPublicKey: mldsaPublicKey,
                p384PublicKey: P384.Signing.PublicKey(x963Representation: Data(point.readableBytesView))
            )
        }

        public func isValidSignature<D: DataProtocol>(_ signature: NIOSSHSignatureProtocol, for data: D) -> Bool {
            guard let signature = signature as? Signature,
                  let p384PublicKey = try? P384.Signing.PublicKey(x963Representation: p384X963),
                  let ecdsaSignature = try? P384.Signing.ECDSASignature(rawRepresentation: signature.ecdsaSignature) else {
                return false
            }
            let mPrime = MLDSA87P384SSH.compositeMessage(for: data)

            // Both halves must verify: ML-DSA with the label as FIPS 204
            // context, ECDSA over SHA-384(M').
            guard MLDSA87Boring.verify(
                signature.mldsaSignature,
                message: mPrime,
                publicKey: mldsaPublicKey,
                context: MLDSA87P384SSH.compositeLabel
            ) else {
                return false
            }
            return p384PublicKey.isValidSignature(ecdsaSignature, for: mPrime)
        }

        public func write(to buffer: inout ByteBuffer) -> Int {
            buffer.writeSSHString(rawRepresentation)
        }

        public static func read(from buffer: inout ByteBuffer) throws -> PublicKey {
            guard let keyBuffer = buffer.readSSHBuffer() else {
                throw MLDSAError(message: "Invalid ML-DSA-87+P-384 public key format")
            }
            return try PublicKey(rawRepresentation: Data(keyBuffer.readableBytesView))
        }
    }

    // MARK: - Signature

    public struct Signature: NIOSSHSignatureProtocol, Sendable {
        public static let signaturePrefix = MLDSA87P384SSH.algorithmName

        /// Raw FIPS 204 signature (4627 bytes).
        public let mldsaSignature: Data
        /// ECDSA r || s, each a fixed 48 bytes.
        public let ecdsaSignature: Data

        /// mldsaSig(4627) || mpint(r) || mpint(s): the contents of the
        /// signature's SSH string.
        public var rawRepresentation: Data {
            var buffer = ByteBuffer()
            buffer.writeBytes(mldsaSignature)
            buffer.writePositiveMPInt(ecdsaSignature.prefix(MLDSA87P384SSH.p384FieldLength))
            buffer.writePositiveMPInt(ecdsaSignature.suffix(MLDSA87P384SSH.p384FieldLength))
            return Data(buffer.readableBytesView)
        }

        /// Assembles a signature from its two halves, for signers that hold
        /// them separately (hardware-backed keys).
        public init(mldsaSignature: Data, ecdsaSignature: P384.Signing.ECDSASignature) throws {
            guard mldsaSignature.count == MLDSA87P384SSH.mldsaSignatureLength else {
                throw MLDSAError(message: "Invalid ML-DSA-87 signature length \(mldsaSignature.count)")
            }
            let rawECDSA = ecdsaSignature.rawRepresentation
            guard rawECDSA.count == 2 * MLDSA87P384SSH.p384FieldLength else {
                throw MLDSAError(message: "Invalid ECDSA P-384 signature length \(rawECDSA.count)")
            }
            self.mldsaSignature = Data(mldsaSignature)
            self.ecdsaSignature = Data(rawECDSA)
        }

        public init(rawRepresentation: Data) throws {
            var buffer = ByteBuffer(data: rawRepresentation)
            guard let mldsaSignature = buffer.readData(length: MLDSA87P384SSH.mldsaSignatureLength),
                  let r = buffer.readP384MPInt(),
                  let s = buffer.readP384MPInt(),
                  buffer.readableBytes == 0 else {
                throw MLDSAError(message: "Invalid ML-DSA-87+P-384 signature format")
            }
            self.mldsaSignature = mldsaSignature
            self.ecdsaSignature = r + s
        }

        public func write(to buffer: inout ByteBuffer) -> Int {
            buffer.writeSSHString(rawRepresentation)
        }

        public static func read(from buffer: inout ByteBuffer) throws -> Signature {
            guard let sigBuffer = buffer.readSSHBuffer() else {
                throw MLDSAError(message: "Invalid ML-DSA-87+P-384 signature format")
            }
            return try Signature(rawRepresentation: Data(sigBuffer.readableBytesView))
        }
    }

    // MARK: - Private key

    public struct PrivateKey: NIOSSHPrivateKeyProtocol, Sendable {
        public static let keyPrefix = MLDSA87P384SSH.algorithmName

        /// 32-byte FIPS 204 keygen seed ξ.
        public let mldsaSeed: Data
        /// 48-byte P-384 private scalar.
        public let p384Scalar: Data
        /// Derived at init so `publicKey` and serialization never re-expand.
        public let compositePublicKey: PublicKey

        public var publicKey: NIOSSHPublicKeyProtocol { compositePublicKey }

        /// The private field of the OpenSSH key format: mldsaSeed(32) || mpint(d).
        public var secretRepresentation: Data {
            var buffer = ByteBuffer()
            buffer.writeBytes(mldsaSeed)
            buffer.writePositiveMPInt(p384Scalar)
            return Data(buffer.readableBytesView)
        }

        /// Generate a new key pair.
        public init() throws {
            let (mldsaPublicKey, mldsaSeed) = try MLDSA87Boring.generateKeyPair()
            let p384Key = P384.Signing.PrivateKey()
            self.mldsaSeed = mldsaSeed
            self.p384Scalar = Data(p384Key.rawRepresentation)
            self.compositePublicKey = try PublicKey(mldsaPublicKey: mldsaPublicKey, p384PublicKey: p384Key.publicKey)
        }

        /// Rebuild a key pair from the private field of an OpenSSH key file.
        public init(secretRepresentation: Data) throws {
            var buffer = ByteBuffer(data: secretRepresentation)
            guard let mldsaSeed = buffer.readData(length: MLDSA87P384SSH.mldsaSeedLength),
                  let scalar = buffer.readP384MPInt(),
                  buffer.readableBytes == 0 else {
                throw MLDSAError(message: "Invalid ML-DSA-87+P-384 private key format")
            }
            // Rejects a zero or out-of-range scalar.
            let p384Key = try P384.Signing.PrivateKey(rawRepresentation: scalar)
            self.mldsaSeed = mldsaSeed
            self.p384Scalar = scalar
            self.compositePublicKey = try PublicKey(
                mldsaPublicKey: MLDSA87Boring.publicKeyFromSeed(mldsaSeed),
                p384PublicKey: p384Key.publicKey
            )
        }

        public func signature<D: DataProtocol>(for data: D) throws -> NIOSSHSignatureProtocol {
            let mPrime = MLDSA87P384SSH.compositeMessage(for: data)
            let mldsaSignature = try MLDSA87Boring.sign(
                mPrime,
                seed: mldsaSeed,
                context: MLDSA87P384SSH.compositeLabel
            )
            let ecdsaSignature = try P384.Signing.PrivateKey(rawRepresentation: p384Scalar)
                .signature(for: mPrime)
            return try Signature(mldsaSignature: mldsaSignature, ecdsaSignature: ecdsaSignature)
        }
    }

    // MARK: - Delegated private key

    /// A key whose two halves are signed elsewhere, such as in a hardware
    /// enclave or token. The composite construction stays here: each closure
    /// only ever sees the message its half signs.
    public struct DelegatedPrivateKey: NIOSSHPrivateKeyProtocol, Sendable {
        public static let keyPrefix = MLDSA87P384SSH.algorithmName

        /// Pure ML-DSA-87 signature (FIPS 204) over `message` with `context`.
        public typealias MLDSASigner = @Sendable (_ message: Data, _ context: Data) throws -> Data
        /// ECDSA P-384 signature over SHA-384(`message`).
        public typealias ECDSASigner = @Sendable (_ message: Data) throws -> P384.Signing.ECDSASignature

        public let compositePublicKey: PublicKey
        private let signMLDSA: MLDSASigner
        private let signECDSA: ECDSASigner

        public var publicKey: NIOSSHPublicKeyProtocol { compositePublicKey }

        public init(publicKey: PublicKey, signMLDSA: @escaping MLDSASigner, signECDSA: @escaping ECDSASigner) {
            self.compositePublicKey = publicKey
            self.signMLDSA = signMLDSA
            self.signECDSA = signECDSA
        }

        public func signature<D: DataProtocol>(for data: D) throws -> NIOSSHSignatureProtocol {
            let mPrime = MLDSA87P384SSH.compositeMessage(for: data)
            return try Signature(
                mldsaSignature: signMLDSA(mPrime, MLDSA87P384SSH.compositeLabel),
                ecdsaSignature: signECDSA(mPrime)
            )
        }
    }
}

private extension ByteBuffer {
    /// Reads an SSH mpint as a fixed 48-byte big-endian P-384 value. Like
    /// OpenSSH, tolerates extra leading zeros but rejects negative values.
    mutating func readP384MPInt() -> Data? {
        guard let value = readSSHBuffer() else {
            return nil
        }
        let bytes = value.readableBytesView
        if let first = bytes.first, first & 0x80 != 0 {
            return nil
        }
        let trimmed = bytes.drop(while: { $0 == 0 })
        guard trimmed.count <= MLDSA87P384SSH.p384FieldLength else {
            return nil
        }
        return Data(repeating: 0, count: MLDSA87P384SSH.p384FieldLength - trimmed.count) + Data(trimmed)
    }
}

// MARK: - BoringSSL ML-DSA-87 wrapper

/// Thin wrapper over the CMLDSA87 shim, which bridges to the ML-DSA-87
/// implementation vendored in swift-crypto's BoringSSL. The expanded private
/// key only ever exists inside a single shim call: the durable representation
/// is always the 32-byte seed, matching OpenSSH.
private enum MLDSA87Boring {

    /// Generate a fresh key pair. Returns the encoded public key (2592 bytes)
    /// and the seed (32 bytes) it can be re-derived from.
    static func generateKeyPair() throws -> (publicKey: Data, seed: Data) {
        var publicKey = [UInt8](repeating: 0, count: MLDSA87P384SSH.mldsaPublicKeyLength)
        var seed = [UInt8](repeating: 0, count: MLDSA87P384SSH.mldsaSeedLength)
        guard cmldsa87_generate_key(&publicKey, &seed) == 1 else {
            throw MLDSAError(message: "ML-DSA-87 key generation failed")
        }
        defer { _ = seed.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) } }
        return (Data(publicKey), Data(seed))
    }

    /// Re-derive the encoded public key (2592 bytes) from a 32-byte seed.
    static func publicKeyFromSeed(_ seed: Data) throws -> Data {
        guard seed.count == MLDSA87P384SSH.mldsaSeedLength else {
            throw MLDSAError(message: "Invalid ML-DSA-87 seed length \(seed.count)")
        }
        var publicKey = [UInt8](repeating: 0, count: MLDSA87P384SSH.mldsaPublicKeyLength)
        let ok = seed.withUnsafeBytes { raw in
            cmldsa87_public_from_seed(&publicKey, raw.baseAddress?.assumingMemoryBound(to: UInt8.self))
        }
        guard ok == 1 else {
            throw MLDSAError(message: "ML-DSA-87 public key derivation failed")
        }
        return Data(publicKey)
    }

    /// FIPS 204 pure ML-DSA.Sign (hedged) over `message` with `context`.
    static func sign(_ message: Data, seed: Data, context: Data) throws -> Data {
        guard seed.count == MLDSA87P384SSH.mldsaSeedLength else {
            throw MLDSAError(message: "Invalid ML-DSA-87 seed length \(seed.count)")
        }
        var signature = [UInt8](repeating: 0, count: MLDSA87P384SSH.mldsaSignatureLength)
        let ok = seed.withUnsafeBytes { raw in
            message.withUnsafeBytes { msg in
                context.withUnsafeBytes { ctx in
                    cmldsa87_sign(
                        &signature,
                        raw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        msg.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        msg.count,
                        ctx.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        ctx.count
                    )
                }
            }
        }
        guard ok == 1 else {
            throw MLDSAError(message: "ML-DSA-87 signing failed")
        }
        return Data(signature)
    }

    /// FIPS 204 pure ML-DSA.Verify over `message` with `context`.
    static func verify(_ signature: Data, message: Data, publicKey: Data, context: Data) -> Bool {
        guard signature.count == MLDSA87P384SSH.mldsaSignatureLength,
              publicKey.count == MLDSA87P384SSH.mldsaPublicKeyLength else {
            return false
        }
        return publicKey.withUnsafeBytes { pub in
            signature.withUnsafeBytes { sig in
                message.withUnsafeBytes { msg in
                    context.withUnsafeBytes { ctx in
                        cmldsa87_verify(
                            pub.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            sig.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            sig.count,
                            msg.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            msg.count,
                            ctx.baseAddress?.assumingMemoryBound(to: UInt8.self),
                            ctx.count
                        ) == 1
                    }
                }
            }
        }
    }
}
