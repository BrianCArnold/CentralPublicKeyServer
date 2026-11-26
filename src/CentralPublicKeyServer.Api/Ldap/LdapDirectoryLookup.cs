using System.Security.Authentication;
using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Users;
using Microsoft.Extensions.Options;
using Novell.Directory.Ldap;

namespace CentralPublicKeyServer.Api.Ldap;

/// <summary>
/// Looks a name up in the directory using the read-only lookup account, which is the only
/// credential available when nobody is signing in.
/// </summary>
public sealed class LdapDirectoryLookup(
    IOptions<LdapOptions> options,
    ILogger<LdapDirectoryLookup> logger) : IDirectoryLookup
{
    private readonly LdapOptions _options = options.Value;

    public async Task<DirectoryAccountResult> FindAccountAsync(
        string accountName,
        CancellationToken cancellationToken)
    {
        if (!UsernamePolicy.IsValid(accountName))
        {
            // Nothing the directory could hold under a name this application would not accept.
            return DirectoryAccountResult.NotFound;
        }

        if (string.IsNullOrWhiteSpace(_options.LookupBindDn))
        {
            return DirectoryAccountResult.NotConfigured;
        }

        var account = UsernamePolicy.Normalise(accountName);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(_options.ConnectionTimeoutSeconds));
        var token = timeout.Token;

        try
        {
            using var connection = await LdapConnections.ConnectAsync(_options, token);

            await connection.BindAsync(
                _options.LookupBindDn,
                _options.LookupBindPassword ?? string.Empty,
                token);

            var results = await connection.SearchAsync(
                _options.SearchBase,
                LdapConnection.ScopeSub,
                BuildFilter(account),
                [_options.UsernameAttribute],
                typesOnly: false,
                LdapConnections.Constraints(),
                token);

            var entry = await LdapConnections.FirstEntryOrDefaultAsync(results, token);

            if (entry is null)
            {
                return DirectoryAccountResult.NotFound;
            }

            var found = entry.GetStringValueOrDefault(_options.UsernameAttribute, string.Empty);
            return DirectoryAccountResult.Found(string.IsNullOrWhiteSpace(found) ? account : found);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogError("Directory lookup for {Account} timed out.", account);
            return DirectoryAccountResult.Unavailable;
        }
        catch (LdapException ex)
        {
            logger.LogError(ex, "Directory error while looking up {Account}.", account);
            return DirectoryAccountResult.Unavailable;
        }
        catch (AuthenticationException ex)
        {
            logger.LogError(
                ex,
                "TLS to the directory at {Host}:{Port} failed while looking up {Account}. "
                + "Check the server's certificate.",
                _options.Host,
                _options.Port,
                account);
            return DirectoryAccountResult.Unavailable;
        }
        catch (Exception ex) when (ex is IOException or System.Net.Sockets.SocketException)
        {
            logger.LogError(ex, "Could not reach the directory at {Host}:{Port}.", _options.Host, _options.Port);
            return DirectoryAccountResult.Unavailable;
        }
    }

    /// <summary>
    /// Matches the name against both identities an account can be addressed by, because a name
    /// that is somebody's UPN prefix is just as much theirs as one that is their sAMAccountName.
    /// Both halves are the configured filters, so a directory laid out unusually only has to be
    /// described once.
    /// </summary>
    private string BuildFilter(string account)
    {
        var byAccountName = _options.UserFilter.Replace(
            "{username}",
            LdapFilterEncoder.Escape(account),
            StringComparison.Ordinal);

        if (string.IsNullOrWhiteSpace(_options.DomainName))
        {
            return byAccountName;
        }

        var byUpn = _options.UserPrincipalNameFilter.Replace(
            "{username}",
            LdapFilterEncoder.Escape($"{account}@{_options.DomainName.Trim()}"),
            StringComparison.Ordinal);

        return $"(|{byAccountName}{byUpn})";
    }
}
