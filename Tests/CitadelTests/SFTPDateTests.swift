@testable import Citadel
import Foundation
import NIOCore
import XCTest

final class SFTPDateTests: XCTestCase {
    /// Dates outside UInt32 seconds (before 1970, after 2106) clamp instead of trapping.
    func testDatesClampToUInt32Range() {
        let cases: [(TimeInterval, UInt32)] = [
            (-315_619_200, 0), // 1960
            (-0.5, 0),
            (0, 0),
            (1_700_000_000.9, 1_700_000_000),
            (4_294_967_294, .max - 1),
            (4_294_967_295, .max),
            (4_294_967_296, .max),
            (7_258_118_400, .max), // 2200
            (Date.distantPast.timeIntervalSince1970, 0),
            (Date.distantFuture.timeIntervalSince1970, .max),
            (.nan, 0),
        ]
        for (seconds, expected) in cases {
            var buffer = ByteBuffer()
            buffer.writeSFTPDate(Date(timeIntervalSince1970: seconds))
            XCTAssertEqual(buffer.readInteger(as: UInt32.self), expected, "\(seconds)")
            XCTAssertEqual(buffer.readableBytes, 0)
        }
    }
}
