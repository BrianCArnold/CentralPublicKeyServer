using System.ComponentModel.DataAnnotations;

namespace CentralPublicKeyServer.Api.Configuration;

/// <summary>
/// The built-in SSH endpoint, which exists so that <c>ssh-copy-id</c> works against this service
/// the way it works against a normal host.
///
/// It is not a shell server and never runs anything. It understands exactly one thing: somebody
/// signing in with their directory password and sending public keys, which are then added to
/// their own account. Off unless turned on, because it opens a port.
/// </summary>
public sealed class SshServerOptions
{
    public const string SectionName = "Ssh";

    public bool Enabled { get; set; }

    [Range(1, 65535)]
    public int Port { get; set; } = 2222;

    public string ListenAddress { get; set; } = "0.0.0.0";

    /// <summary>
    /// Where the server's own key lives. Clients remember it and warn loudly if it changes, so
    /// this wants to be on storage that outlives the container. Empty means a new key each run,
    /// which works but greets everybody with the warning that usually means an interception.
    /// </summary>
    public string HostKeyPath { get; set; } = string.Empty;

    /// <summary>
    /// How long one connection may last. Copying a key takes under a second; anything still
    /// connected much later is not doing that.
    /// </summary>
    [Range(5, 600)]
    public int SessionTimeoutSeconds { get; set; } = 60;

    /// <summary>Connections handled at once. Beyond this, new ones wait their turn briefly.</summary>
    [Range(1, 1000)]
    public int MaxConcurrentSessions { get; set; } = 16;

    /// <summary>Sign-in attempts allowed within one connection before it is dropped.</summary>
    [Range(1, 20)]
    public int MaxAuthenticationAttempts { get; set; } = 6;
}
