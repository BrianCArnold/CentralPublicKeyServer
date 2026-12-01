using System.Net;
using System.Net.Sockets;
using CentralPublicKeyServer.Api.Configuration;
using Microsoft.Extensions.Options;

namespace CentralPublicKeyServer.Api.Ssh.Server;

/// <summary>
/// Listens for SSH connections and gives each one to an <see cref="SshSession"/>.
///
/// Runs beside the web application rather than as a separate process so that it shares the same
/// directory settings, the same database and the same key rules. A key copied over SSH and a key
/// pasted into the page go through identical checks because they are the same checks.
/// </summary>
public sealed class SshServerHostedService(
    IOptions<SshServerOptions> options,
    IServiceScopeFactory scopeFactory,
    ILogger<SshServerHostedService> logger) : BackgroundService
{
    private readonly SshServerOptions _options = options.Value;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Nothing in here may be allowed to escape. An unhandled exception from a background
        // service stops the whole host by default, and this service going wrong is no reason to
        // take the key pages — which SSH servers depend on — down with it.
        try
        {
            await ListenAsync(stoppingToken);
        }
        catch (OperationCanceledException)
        {
            // Shutting down.
        }
        catch (Exception ex)
        {
            logger.LogError(
                ex,
                "The SSH key endpoint has stopped. The rest of the application is unaffected.");
        }
    }

    private async Task ListenAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled)
        {
            logger.LogInformation("The SSH key endpoint is off. Set Ssh:Enabled to turn it on.");
            return;
        }

        using var hostKey = SshHostKey.Load(_options.HostKeyPath, logger);
        using var slots = new SemaphoreSlim(_options.MaxConcurrentSessions);

        var address = IPAddress.Parse(_options.ListenAddress);
        var listener = new TcpListener(address, _options.Port);

        try
        {
            listener.Start();
        }
        catch (SocketException ex)
        {
            // Worth saying loudly: the web application is fine and will keep serving, so a
            // silent failure here would leave ssh-copy-id mysteriously refused.
            logger.LogError(
                ex,
                "The SSH key endpoint could not listen on {Address}:{Port}; it will not be available.",
                _options.ListenAddress,
                _options.Port);
            return;
        }

        logger.LogInformation(
            "The SSH key endpoint is listening on {Address}:{Port} with host key {Fingerprint}.",
            _options.ListenAddress,
            _options.Port,
            hostKey.Fingerprint);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var client = await listener.AcceptTcpClientAsync(stoppingToken);

                // Held until the session finishes, so a burst of connections queues rather than
                // each one getting a thread and a directory lookup of its own.
                await slots.WaitAsync(stoppingToken);

                _ = HandleAsync(client, hostKey, slots, stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
            // Shutting down.
        }
        finally
        {
            listener.Stop();
        }
    }

    private async Task HandleAsync(
        TcpClient client,
        SshHostKey hostKey,
        SemaphoreSlim slots,
        CancellationToken stoppingToken)
    {
        try
        {
            using (client)
            {
                var session = new SshSession(client, hostKey, _options, scopeFactory, logger);
                await session.RunAsync(stoppingToken);
            }
        }
        catch (Exception ex)
        {
            // Nothing above this to catch it: one bad connection must not take the listener down.
            logger.LogError(ex, "An SSH session ended unexpectedly.");
        }
        finally
        {
            slots.Release();
        }
    }
}
