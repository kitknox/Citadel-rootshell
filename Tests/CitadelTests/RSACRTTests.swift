@testable import Citadel
import CCryptoBoringSSL
import Crypto
import Foundation
import XCTest

final class RSACRTTests: XCTestCase {
    private struct Components {
        var n, e, d, p, q, dmp1, dmq1, iqmp: Data
    }

    private func generateComponents(bits: Int32 = 2048) throws -> Components {
        let rsa = try XCTUnwrap(CCryptoBoringSSL_RSA_new())
        defer { CCryptoBoringSSL_RSA_free(rsa) }
        let exponent = try XCTUnwrap(CCryptoBoringSSL_BN_new())
        defer { CCryptoBoringSSL_BN_free(exponent) }
        CCryptoBoringSSL_BN_set_word(exponent, 65537)
        XCTAssertEqual(CCryptoBoringSSL_RSA_generate_key_ex(rsa, bits, exponent, nil), 1)

        func data(_ bn: UnsafePointer<BIGNUM>?) -> Data {
            var bytes = [UInt8](repeating: 0, count: Int(CCryptoBoringSSL_BN_num_bytes(bn)))
            CCryptoBoringSSL_BN_bn2bin(bn, &bytes)
            return Data(bytes)
        }
        return Components(
            n: data(CCryptoBoringSSL_RSA_get0_n(rsa)), e: data(CCryptoBoringSSL_RSA_get0_e(rsa)),
            d: data(CCryptoBoringSSL_RSA_get0_d(rsa)), p: data(CCryptoBoringSSL_RSA_get0_p(rsa)),
            q: data(CCryptoBoringSSL_RSA_get0_q(rsa)), dmp1: data(CCryptoBoringSSL_RSA_get0_dmp1(rsa)),
            dmq1: data(CCryptoBoringSSL_RSA_get0_dmq1(rsa)), iqmp: data(CCryptoBoringSSL_RSA_get0_iqmp(rsa))
        )
    }

    private func crtKey(_ c: Components, coefficient: Data? = nil) throws -> Insecure.RSA.PrivateKey {
        try Insecure.RSA.PrivateKey(
            modulus: c.n, publicExponent: c.e, privateExponent: c.d,
            prime1: c.p, prime2: c.q, exponent1: c.dmp1, exponent2: c.dmq1,
            coefficient: coefficient ?? c.iqmp
        )
    }

    func testCRTKeySignsIdenticallyToPlainKey() throws {
        let c = try generateComponents()
        let plain = Insecure.RSA.PrivateKey(modulus: c.n, publicExponent: c.e, privateExponent: c.d)
        let crt = try crtKey(c)
        XCTAssertTrue(crt.usesCRT)
        XCTAssertFalse(plain.usesCRT)
        let message = Data("rootshell".utf8)

        // PKCS#1 v1.5 is deterministic, so both paths must agree byte for byte.
        for algorithm in [Insecure.RSA.PrivateKey.HashAlgorithm.sha256, .sha512] {
            let expected = try plain.signature(for: message, hashAlgorithm: algorithm)
            let actual = try crt.signature(for: message, hashAlgorithm: algorithm)
            XCTAssertEqual(actual.rawRepresentation, expected.rawRepresentation)
        }
        let digest = Data(Insecure.SHA1.hash(data: message))
        XCTAssertEqual(
            try crt.signature(forPrecomputedDigest: digest, hashAlgorithm: .sha1).rawRepresentation,
            try plain.signature(forPrecomputedDigest: digest, hashAlgorithm: .sha1).rawRepresentation
        )
    }

    func testInconsistentCRTValuesFallBackToPlainSigning() throws {
        let c = try generateComponents()
        let plain = Insecure.RSA.PrivateKey(modulus: c.n, publicExponent: c.e, privateExponent: c.d)
        let message = Data("rootshell".utf8)
        let expected = try plain.signature(for: message, hashAlgorithm: .sha256).rawRepresentation

        for coefficient in [Data([0x01]), Data()] {
            let key = try crtKey(c, coefficient: coefficient)
            XCTAssertFalse(key.usesCRT)
            XCTAssertEqual(try key.signature(for: message, hashAlgorithm: .sha256).rawRepresentation, expected)
        }
    }
}
