import Foundation

public enum SSHClientError: Error {
    case unsupportedPasswordAuthentication, unsupportedPrivateKeyAuthentication, unsupportedHostBasedAuthentication
    case unsupportedKeyboardInteractiveAuthentication
    case channelCreationFailed
    case allAuthenticationOptionsFailed
}

public enum SSHChannelError: Error {
    case invalidDataType
}

public enum SSHExecError: Error {
    case commandExecFailed
    case invalidChannelType
    case invalidData
}

public enum SFTPError: Error {
    case unknownMessage
    case invalidPayload(type: SFTPMessageType)
    case invalidResponse
    case noResponseTarget
    case connectionClosed
    case missingResponse
    case fileHandleInvalid
    case errorStatus(SFTPMessage.Status)
    case unsupportedVersion(SFTPProtocolVersion)
    case invalidMessageLength(UInt32)
    /// A folder listing passed the memory `listDirectory` will hold for one.
    case directoryListingTooLarge
}

public enum CitadelError: Error, LocalizedError {
    case invalidKeySize
    case invalidEncryptedPacketLength
    case invalidDecryptedPlaintextLength
    case insufficientPadding, excessPadding
    case invalidMac
    case cryptographicError
    case invalidSignature
    case signingError
    case unsupported
    case unauthorized
    case commandOutputTooLarge
    case channelCreationFailed
    case channelFailure
    case loginTimeout
    case invalidPort

    public var errorDescription: String? {
        switch self {
        case .loginTimeout:
            return "SSH login timed out (handshake and authentication took too long)"
        case .invalidPort:
            return "Invalid port number"
        default:
            return nil
        }
    }
}

public struct AuthenticationFailed: Error, Equatable {}
