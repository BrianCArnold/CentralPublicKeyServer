using CentralPublicKeyServer.Api.Configuration;
using Novell.Directory.Ldap;

namespace CentralPublicKeyServer.Api.Ldap;

/// <summary>
/// The connection and result-reading details shared by everything that talks to the directory,
/// so that authenticating a user and checking a name for a clash cannot drift apart on TLS
/// settings, referral handling or timeouts.
/// </summary>
internal static class LdapConnections
{
    /// <summary>Opens a connection, upgrading it with StartTLS when that is how TLS is done here.</summary>
    public static async Task<LdapConnection> ConnectAsync(
        LdapOptions options,
        CancellationToken cancellationToken)
    {
        var connectionOptions = new LdapConnectionOptions();

        if (options.UseSsl)
        {
            connectionOptions.UseSsl();
        }

        if (!options.ValidateServerCertificate)
        {
            connectionOptions.ConfigureRemoteCertificateValidationCallback((_, _, _, _) => true);
        }

        var connection = new LdapConnection(connectionOptions)
        {
            ConnectionTimeout = options.ConnectionTimeoutSeconds * 1000,
        };

        try
        {
            await connection.ConnectAsync(options.Host, options.Port, cancellationToken);

            if (options.UseStartTls)
            {
                await connection.StartTlsAsync(cancellationToken);
            }

            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    public static LdapSearchConstraints Constraints() => new()
    {
        // Referrals from a domain root would need a second set of credentials to chase, and the
        // entry we want is always inside the configured search base.
        ReferralFollowing = false,
        MaxResults = 2,
    };

    public static async Task<LdapEntry?> FirstEntryOrDefaultAsync(
        ILdapSearchResults results,
        CancellationToken cancellationToken)
    {
        while (await results.HasMoreAsync(cancellationToken))
        {
            try
            {
                return await results.NextAsync(cancellationToken);
            }
            catch (LdapReferralException)
            {
                // AD reports unchased referrals as entries in the result set; skip past them.
            }
        }

        return null;
    }
}
