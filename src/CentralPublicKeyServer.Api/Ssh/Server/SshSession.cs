using System.Net.Sockets;
using System.Text;
using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Users;
using Microsoft.Extensions.DependencyInjection;

namespace CentralPublicKeyServer.Api.Ssh.Server;

/// <summary>
/// One SSH connection, from the version exchange to the point where somebody's keys are on
/// their account.
///
/// This is not a shell server and runs nothing it is sent. The command in an exec request is
/// noted and ignored: whatever it says, the only thing that happens is that what arrives on
/// standard input is read as an authorized_keys file. That is the whole trick behind
/// <c>ssh-copy-id</c> working here — it believes it is appending to a file, and this end simply
/// takes what it sends.
/// </summary>
internal sealed class SshSession(
    TcpClient client,
    SshHostKey hostKey,
    SshServerOptions options,
    IServiceScopeFactory scopeFactory,
    ILogger logger)
{
    private const string ServerIdentification = "SSH-2.0-CentralPublicKeyServer";

    /// <summary>Advertised to the client as how much it may send before waiting for us.</summary>
    private const uint ChannelWindow = 1024 * 1024;

    private const uint MaxChannelPacket = 32 * 1024;

    private readonly string _client = client.Client.RemoteEndPoint?.ToString() ?? "an unknown address";

    private SshTransport _transport = null!;
    private string _signedInAs = string.Empty;
    private int _signedInUserId;
    private uint _channel;
    private bool _channelOpen;
    private readonly MemoryStream _stdin = new();

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(options.SessionTimeoutSeconds));
        var token = timeout.Token;

        using var stream = client.GetStream();
        using var transport = new SshTransport(stream);
        _transport = transport;

        try
        {
            var clientIdentification = await HandshakeAsync(token);
            logger.LogInformation("SSH connection from {Client} ({Version}).", _client, clientIdentification);

            if (!await AuthenticateAsync(token))
            {
                return;
            }

            await ServeChannelAsync(token);
        }
        catch (SshProtocolException ex)
        {
            logger.LogInformation("SSH connection from {Client} ended: {Reason}", _client, ex.Message);
            await TryDisconnectAsync(SshMessage.ProtocolError, ex.Message);
        }
        catch (OperationCanceledException)
        {
            logger.LogInformation("SSH connection from {Client} timed out.", _client);
        }
        catch (Exception ex) when (ex is IOException or SocketException or EndOfStreamException)
        {
            logger.LogDebug(ex, "SSH connection from {Client} dropped.", _client);
        }
    }

    /// <summary>Version exchange, algorithm negotiation, ECDH, and switching on the new keys.</summary>
    private async Task<string> HandshakeAsync(CancellationToken cancellationToken)
    {
        await _transport.WriteIdentificationAsync(ServerIdentification, cancellationToken);
        var clientIdentification = await _transport.ReadIdentificationAsync(cancellationToken);

        var exchange = new SshKeyExchange(hostKey);
        var serverKexInit = exchange.BuildKexInit();
        await _transport.WritePacketAsync(serverKexInit, cancellationToken);

        var clientKexInit = await ReadPacketAsync(SshMessage.KexInit, cancellationToken);
        exchange.CheckClientKexInit(clientKexInit);

        var ecdhInit = await ReadPacketAsync(SshMessage.KexEcdhInit, cancellationToken);
        var ecdhReader = new SshReader(ecdhInit);
        ecdhReader.Byte();
        var clientPoint = ecdhReader.String().ToArray();

        var (reply, keys) = exchange.Complete(
            clientIdentification,
            ServerIdentification,
            clientKexInit,
            serverKexInit,
            clientPoint);

        await _transport.WritePacketAsync(reply, cancellationToken);
        await _transport.WritePacketAsync([SshMessage.NewKeys], cancellationToken);

        if (exchange.StrictKex)
        {
            _transport.ResetSendSequence();
        }

        // The client's NEWKEYS is still in the clear; only what follows it is encrypted, which
        // is why the keys are switched on after reading it rather than before.
        await ReadPacketAsync(SshMessage.NewKeys, cancellationToken);

        if (exchange.StrictKex)
        {
            _transport.ResetReceiveSequence();
        }

        _transport.EnableEncryption(
            keys.ClientToServerIv,
            keys.ClientToServerCipher,
            keys.ClientToServerMac,
            keys.ServerToClientIv,
            keys.ServerToClientCipher,
            keys.ServerToClientMac);

        return clientIdentification;
    }

    private async Task<bool> AuthenticateAsync(CancellationToken cancellationToken)
    {
        var serviceRequest = await ReadPacketAsync(SshMessage.ServiceRequest, cancellationToken);
        var serviceReader = new SshReader(serviceRequest);
        serviceReader.Byte();

        if (serviceReader.Text() != "ssh-userauth")
        {
            throw new SshProtocolException("The client asked for a service this server does not offer.");
        }

        var accept = new SshWriter();
        accept.Byte(SshMessage.ServiceAccept);
        accept.String("ssh-userauth");
        await _transport.WritePacketAsync(accept.ToArray(), cancellationToken);

        for (var attempt = 0; attempt < options.MaxAuthenticationAttempts; attempt++)
        {
            var packet = await ReadPacketAsync(SshMessage.UserAuthRequest, cancellationToken);
            var reader = new SshReader(packet);
            reader.Byte();

            var username = reader.Text();
            var service = reader.Text();
            var method = reader.Text();

            if (service != "ssh-connection" || method != "password")
            {
                // Everything else, "none" and "publickey" included, is refused with a list
                // naming the one method that works. A client told that will either switch to it
                // or stop, and ssh-copy-id relies on being told plainly.
                await SendAuthFailureAsync(cancellationToken);
                continue;
            }

            if (reader.Boolean())
            {
                // A request to change the password, which is the directory's business.
                await SendAuthFailureAsync(cancellationToken);
                continue;
            }

            var password = reader.Text();

            if (await TrySignInAsync(username, password, cancellationToken))
            {
                await _transport.WritePacketAsync([SshMessage.UserAuthSuccess], cancellationToken);
                return true;
            }

            await SendAuthFailureAsync(cancellationToken);
        }

        logger.LogWarning("SSH connection from {Client} gave up after too many sign-in attempts.", _client);
        await TryDisconnectAsync(SshMessage.ByApplication, "Too many authentication attempts.");
        return false;
    }

    private async Task<bool> TrySignInAsync(string username, string password, CancellationToken cancellationToken)
    {
        using var scope = scopeFactory.CreateScope();
        var signIn = scope.ServiceProvider.GetRequiredService<DirectorySignIn>();

        var result = await signIn.SignInAsync(username, password, cancellationToken);

        if (result.Outcome is not SignInOutcome.Success)
        {
            logger.LogInformation(
                "SSH sign-in for {Username} from {Client} refused: {Outcome}.",
                username,
                _client,
                result.Outcome);

            return false;
        }

        _signedInAs = result.User!.Username;
        _signedInUserId = result.User.Id;

        logger.LogInformation("{Username} signed in over SSH from {Client}.", _signedInAs, _client);
        return true;
    }

    private async Task SendAuthFailureAsync(CancellationToken cancellationToken)
    {
        var failure = new SshWriter();
        failure.Byte(SshMessage.UserAuthFailure);
        failure.NameList(["password"]);
        failure.Boolean(false);
        await _transport.WritePacketAsync(failure.ToArray(), cancellationToken);
    }

    /// <summary>
    /// The session channel. One channel is enough: this endpoint has exactly one thing to do.
    /// </summary>
    private async Task ServeChannelAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            var packet = await ReadPacketAsync(cancellationToken);
            var reader = new SshReader(packet);
            var message = reader.Byte();

            switch (message)
            {
                case SshMessage.ChannelOpen:
                    await OpenChannelAsync(reader, cancellationToken);
                    break;

                case SshMessage.ChannelRequest:
                    if (await HandleChannelRequestAsync(reader, cancellationToken))
                    {
                        return;
                    }

                    break;

                case SshMessage.ChannelData:
                    CollectStandardInput(reader);
                    break;

                case SshMessage.ChannelEof:
                    await FinishAsync(cancellationToken);
                    await PartAsync(cancellationToken);
                    return;

                case SshMessage.ChannelClose:
                    return;

                case SshMessage.ChannelWindowAdjust:
                    break;

                case SshMessage.GlobalRequest:
                    reader.String();
                    if (reader.Boolean())
                    {
                        await _transport.WritePacketAsync([SshMessage.RequestFailure], cancellationToken);
                    }

                    break;

                case SshMessage.Disconnect:
                    return;

                default:
                    await SendUnimplementedAsync(cancellationToken);
                    break;
            }
        }
    }

    private async Task OpenChannelAsync(SshReader reader, CancellationToken cancellationToken)
    {
        var type = reader.Text();
        var senderChannel = reader.UInt32();
        reader.UInt32(); // the client's initial window, which this end never fills
        reader.UInt32(); // the client's maximum packet size

        if (type != "session" || _channelOpen)
        {
            var refusal = new SshWriter();
            refusal.Byte(SshMessage.ChannelOpenFailure);
            refusal.UInt32(senderChannel);
            refusal.UInt32(3); // unknown channel type
            refusal.String("Only one session channel is supported.");
            refusal.String("en");
            await _transport.WritePacketAsync(refusal.ToArray(), cancellationToken);
            return;
        }

        _channel = senderChannel;
        _channelOpen = true;

        var confirmation = new SshWriter();
        confirmation.Byte(SshMessage.ChannelOpenConfirmation);
        confirmation.UInt32(senderChannel);
        confirmation.UInt32(0); // this end's channel number
        confirmation.UInt32(ChannelWindow);
        confirmation.UInt32(MaxChannelPacket);
        await _transport.WritePacketAsync(confirmation.ToArray(), cancellationToken);
    }

    /// <summary>Returns true when the connection is finished and the loop should stop.</summary>
    private async Task<bool> HandleChannelRequestAsync(SshReader reader, CancellationToken cancellationToken)
    {
        reader.UInt32();
        var type = reader.Text();
        var wantReply = reader.Boolean();

        switch (type)
        {
            case "exec":
                // Deliberately read and discarded. ssh-copy-id sends a shell script here; this
                // server does not have a shell, and running what a client sends is the one thing
                // a key service must never do.
                var command = reader.Text();
                logger.LogDebug("SSH exec request from {Client}: {Command}", _client, Shorten(command));

                if (wantReply)
                {
                    await ReplyToChannelRequestAsync(SshMessage.ChannelSuccess, cancellationToken);
                }

                return false;

            case "shell":
                if (wantReply)
                {
                    await ReplyToChannelRequestAsync(SshMessage.ChannelSuccess, cancellationToken);
                }

                // Nothing to wait for: somebody who signed in by hand gets told what this is.
                await WriteAsync(Help(), cancellationToken);
                await CloseAsync(0, cancellationToken);
                await PartAsync(cancellationToken);
                return true;

            default:
                // pty-req, env and the rest. Refusing a pty makes ssh print a note and carry on.
                if (wantReply)
                {
                    await ReplyToChannelRequestAsync(SshMessage.ChannelFailure, cancellationToken);
                }

                return false;
        }
    }

    private async Task ReplyToChannelRequestAsync(byte message, CancellationToken cancellationToken)
    {
        var reply = new SshWriter();
        reply.Byte(message);
        reply.UInt32(_channel);
        await _transport.WritePacketAsync(reply.ToArray(), cancellationToken);
    }

    private void CollectStandardInput(SshReader reader)
    {
        reader.UInt32();
        var data = reader.String();

        if (_stdin.Length + data.Length > SshKeyInstaller.MaxInputBytes)
        {
            throw new SshProtocolException("Far more data arrived than an authorized_keys file holds.");
        }

        _stdin.Write(data);
    }

    /// <summary>The client has finished sending; install whatever it sent and say what happened.</summary>
    private async Task FinishAsync(CancellationToken cancellationToken)
    {
        var text = Encoding.UTF8.GetString(_stdin.ToArray());

        if (text.Trim().Length == 0)
        {
            await WriteAsync(Help(), cancellationToken);
            await CloseAsync(1, cancellationToken);
            return;
        }

        using var scope = scopeFactory.CreateScope();
        var installer = scope.ServiceProvider.GetRequiredService<SshKeyInstaller>();

        var report = await installer.InstallAsync(
            _signedInUserId,
            _signedInAs,
            _client,
            text,
            cancellationToken);

        await WriteAsync(report, cancellationToken);
        await CloseAsync(0, cancellationToken);
    }

    private string Help() =>
        $"""
        This is the key service for {_signedInAs}, not a shell.

        Copy a public key onto your account with:
            ssh-copy-id -p <port> {_signedInAs}@<this host>

        or pipe one in directly:
            cat ~/.ssh/id_ed25519.pub | ssh -p <port> {_signedInAs}@<this host>

        """;

    private async Task WriteAsync(string text, CancellationToken cancellationToken)
    {
        if (!_channelOpen)
        {
            return;
        }

        var data = new SshWriter();
        data.Byte(SshMessage.ChannelData);
        data.UInt32(_channel);
        data.String(Encoding.UTF8.GetBytes(text));
        await _transport.WritePacketAsync(data.ToArray(), cancellationToken);
    }

    /// <summary>
    /// Reports the exit status and shuts the channel down. ssh-copy-id checks the status, so a
    /// failed install has to come back non-zero or it will report success.
    /// </summary>
    private async Task CloseAsync(uint exitStatus, CancellationToken cancellationToken)
    {
        var status = new SshWriter();
        status.Byte(SshMessage.ChannelRequest);
        status.UInt32(_channel);
        status.String("exit-status");
        status.Boolean(false);
        status.UInt32(exitStatus);
        await _transport.WritePacketAsync(status.ToArray(), cancellationToken);

        var eof = new SshWriter();
        eof.Byte(SshMessage.ChannelEof);
        eof.UInt32(_channel);
        await _transport.WritePacketAsync(eof.ToArray(), cancellationToken);

        var close = new SshWriter();
        close.Byte(SshMessage.ChannelClose);
        close.UInt32(_channel);
        await _transport.WritePacketAsync(close.ToArray(), cancellationToken);

        _channelOpen = false;
    }

    /// <summary>
    /// Waits for the client to acknowledge the closed channel before dropping the connection,
    /// then says goodbye properly. Without this the client reports the connection as "closed by
    /// remote host" and turns a clean result into an error, which ssh-copy-id would believe.
    /// </summary>
    private async Task PartAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var brief = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            brief.CancelAfter(TimeSpan.FromSeconds(5));

            while (true)
            {
                var packet = await ReadPacketAsync(brief.Token);

                if (packet[0] is SshMessage.ChannelClose or SshMessage.Disconnect)
                {
                    break;
                }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or EndOfStreamException
            or System.Net.Sockets.SocketException or SshProtocolException)
        {
            // The client left without saying so, which is its right.
            return;
        }

        await TryDisconnectAsync(SshMessage.ByApplication, "Finished.");
    }

    /// <summary>Reads the next packet, quietly passing over the ones that carry no meaning.</summary>
    private async Task<byte[]> ReadPacketAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            var packet = await _transport.ReadPacketAsync(cancellationToken);

            if (packet.Length == 0)
            {
                continue;
            }

            switch (packet[0])
            {
                case SshMessage.Ignore:
                case SshMessage.Debug:
                case SshMessage.Unimplemented:
                case SshMessage.ExtInfo:
                    continue;

                default:
                    return packet;
            }
        }
    }

    private async Task<byte[]> ReadPacketAsync(byte expected, CancellationToken cancellationToken)
    {
        var packet = await ReadPacketAsync(cancellationToken);

        if (packet[0] != expected)
        {
            throw new SshProtocolException($"Expected message {expected} and got {packet[0]}.");
        }

        return packet;
    }

    private async Task SendUnimplementedAsync(CancellationToken cancellationToken)
    {
        var unimplemented = new SshWriter();
        unimplemented.Byte(SshMessage.Unimplemented);
        unimplemented.UInt32(0);
        await _transport.WritePacketAsync(unimplemented.ToArray(), cancellationToken);
    }

    private async Task TryDisconnectAsync(uint reason, string description)
    {
        try
        {
            var disconnect = new SshWriter();
            disconnect.Byte(SshMessage.Disconnect);
            disconnect.UInt32(reason);
            disconnect.String(description);
            disconnect.String("en");

            using var brief = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await _transport.WritePacketAsync(disconnect.ToArray(), brief.Token);
        }
        catch
        {
            // The connection is going away regardless; a failure to say goodbye changes nothing.
        }
    }

    private static string Shorten(string command) =>
        command.Length <= 120 ? command : command[..120] + "...";
}
