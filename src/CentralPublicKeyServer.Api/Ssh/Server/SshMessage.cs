namespace CentralPublicKeyServer.Api.Ssh.Server;

/// <summary>Message numbers from RFC 4253, 4252 and 4254, named rather than written inline.</summary>
internal static class SshMessage
{
    public const byte Disconnect = 1;
    public const byte Ignore = 2;
    public const byte Unimplemented = 3;
    public const byte Debug = 4;
    public const byte ServiceRequest = 5;
    public const byte ServiceAccept = 6;
    public const byte ExtInfo = 7;

    public const byte KexInit = 20;
    public const byte NewKeys = 21;

    /// <summary>Numbered in the key-exchange-specific range: ECDH's init, not a global 30.</summary>
    public const byte KexEcdhInit = 30;
    public const byte KexEcdhReply = 31;

    public const byte UserAuthRequest = 50;
    public const byte UserAuthFailure = 51;
    public const byte UserAuthSuccess = 52;
    public const byte UserAuthBanner = 53;

    public const byte GlobalRequest = 80;
    public const byte RequestFailure = 82;

    public const byte ChannelOpen = 90;
    public const byte ChannelOpenConfirmation = 91;
    public const byte ChannelOpenFailure = 92;
    public const byte ChannelWindowAdjust = 93;
    public const byte ChannelData = 94;
    public const byte ChannelExtendedData = 95;
    public const byte ChannelEof = 96;
    public const byte ChannelClose = 97;
    public const byte ChannelRequest = 98;
    public const byte ChannelSuccess = 99;
    public const byte ChannelFailure = 100;

    /// <summary>Disconnect reasons, of which this server only needs a few.</summary>
    public const uint ByApplication = 11;

    public const uint ProtocolError = 2;

    public const uint KeyExchangeFailed = 3;
}
