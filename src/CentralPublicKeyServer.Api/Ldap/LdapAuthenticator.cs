using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Users;
using Microsoft.Extensions.Options;
using Novell.Directory.Ldap;

namespace CentralPublicKeyServer.Api.Ldap;

/// <summary>
/// Authenticates a user by binding to the directory as that user. No password is ever stored
/// or cached here; a successful bind is the entire proof.
/// </summary>
public sealed class LdapAuthenticator(
    IOptions<LdapOptions> options,
    ILogger<LdapAuthenticator> logger) : ILdapAuthenticator
{
    /// <summary>
    /// AD's LDAP_MATCHING_RULE_IN_CHAIN. Applied to memberOf it walks nested groups, so a user
    /// in a group that is itself a member of the required group still matches.
    /// </summary>
    private const string InChainMatchingRule = ":1.2.840.113556.1.4.1941:";

    private readonly LdapOptions _options = options.Value;

    public async Task<LdapAuthenticationResult> AuthenticateAsync(
        string username,
        string password,
        CancellationToken cancellationToken)
    {
        if (!UsernamePolicy.IsValid(username))
        {
            return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.InvalidCredentials);
        }

        // An empty password turns an LDAP bind into an anonymous bind, which most servers accept.
        // Treating that as a successful login would let anyone in as anyone.
        if (string.IsNullOrEmpty(password))
        {
            return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.InvalidCredentials);
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(_options.ConnectionTimeoutSeconds));
        var token = timeout.Token;

        try
        {
            using var connection = CreateConnection();
            await connection.ConnectAsync(_options.Host, _options.Port, token);

            if (_options.UseStartTls)
            {
                await connection.StartTlsAsync(token);
            }

            var userDn = await ResolveUserDnAsync(connection, username, token);
            if (userDn is null)
            {
                return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.InvalidCredentials);
            }

            try
            {
                await connection.BindAsync(userDn, password, token);
            }
            catch (LdapException ex) when (ex.ResultCode is LdapException.InvalidCredentials)
            {
                logger.LogInformation("Directory rejected credentials for {Username}.", username);
                return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.InvalidCredentials);
            }

            // Everything from here runs as the user, so it can only read what they are allowed to.
            var entry = await FindUserEntryAsync(connection, username, token);
            if (entry is null)
            {
                logger.LogWarning(
                    "User {Username} bound successfully but no directory entry matched the user filter.",
                    username);
                return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.InvalidCredentials);
            }

            if (!string.IsNullOrWhiteSpace(_options.RequiredGroupDn)
                && !await IsMemberOfAsync(connection, entry.Dn, _options.RequiredGroupDn, token))
            {
                logger.LogInformation(
                    "User {Username} authenticated but is not a member of {RequiredGroup}.",
                    username,
                    _options.RequiredGroupDn);
                return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.NotAuthorised);
            }

            // Administrative access is decided here, once, from the directory, rather than being
            // stored locally: there is then no row anywhere in this application that can be
            // edited to make someone an administrator.
            var isDirectoryAdministrator = !string.IsNullOrWhiteSpace(_options.AdminGroupDn)
                && await IsMemberOfAsync(connection, entry.Dn, _options.AdminGroupDn, token);

            return LdapAuthenticationResult.Success(
                BuildDirectoryUser(entry, username, isDirectoryAdministrator));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogError("Directory request for {Username} timed out.", username);
            return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.DirectoryUnavailable);
        }
        catch (LdapException ex)
        {
            logger.LogError(ex, "Directory error while authenticating {Username}.", username);
            return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.DirectoryUnavailable);
        }
        catch (Exception ex) when (ex is IOException or System.Net.Sockets.SocketException)
        {
            logger.LogError(ex, "Could not reach the directory at {Host}:{Port}.", _options.Host, _options.Port);
            return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.DirectoryUnavailable);
        }
    }

    private LdapConnection CreateConnection()
    {
        var connectionOptions = new LdapConnectionOptions();

        if (_options.UseSsl)
        {
            connectionOptions.UseSsl();
        }

        if (!_options.ValidateServerCertificate)
        {
            connectionOptions.ConfigureRemoteCertificateValidationCallback((_, _, _, _) => true);
        }

        return new LdapConnection(connectionOptions)
        {
            ConnectionTimeout = _options.ConnectionTimeoutSeconds * 1000,
        };
    }

    /// <summary>
    /// Works out the DN to bind as. With a lookup account configured the DN comes from the
    /// directory, which keeps the application working regardless of how DNs are laid out;
    /// otherwise it is composed from the configured template.
    /// </summary>
    private async Task<string?> ResolveUserDnAsync(
        LdapConnection connection,
        string username,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(_options.LookupBindDn))
        {
            return _options.BindDnFormat.Replace("{username}", username, StringComparison.Ordinal);
        }

        await connection.BindAsync(_options.LookupBindDn, _options.LookupBindPassword ?? string.Empty, cancellationToken);

        var entry = await FindUserEntryAsync(connection, username, cancellationToken);
        return entry?.Dn;
    }

    private async Task<LdapEntry?> FindUserEntryAsync(
        LdapConnection connection,
        string username,
        CancellationToken cancellationToken)
    {
        var filter = _options.UserFilter.Replace(
            "{username}",
            LdapFilterEncoder.Escape(username),
            StringComparison.Ordinal);

        string[] attributes =
        [
            _options.UsernameAttribute,
            _options.DisplayNameAttribute,
            _options.EmailAttribute,
        ];

        var results = await connection.SearchAsync(
            _options.SearchBase,
            LdapConnection.ScopeSub,
            filter,
            attributes,
            typesOnly: false,
            BuildSearchConstraints(),
            cancellationToken);

        return await FirstEntryOrDefaultAsync(results, cancellationToken);
    }

    /// <summary>Tests one group membership for an already-located entry.</summary>
    private async Task<bool> IsMemberOfAsync(
        LdapConnection connection,
        string userDn,
        string groupDn,
        CancellationToken cancellationToken)
    {
        var matchingRule = _options.UseNestedGroupMatching ? InChainMatchingRule : string.Empty;
        var filter = $"(memberOf{matchingRule}={LdapFilterEncoder.Escape(groupDn)})";

        // Scoped to the user's own entry, so a match means that entry satisfies the filter.
        var results = await connection.SearchAsync(
            userDn,
            LdapConnection.ScopeBase,
            filter,
            [_options.UsernameAttribute],
            typesOnly: false,
            BuildSearchConstraints(),
            cancellationToken);

        return await FirstEntryOrDefaultAsync(results, cancellationToken) is not null;
    }

    private DirectoryUser BuildDirectoryUser(LdapEntry entry, string loginName, bool isDirectoryAdministrator)
    {
        // Prefer the directory's own spelling of the name so the public URL is stable no matter
        // how the user capitalised their login, but fall back to what they typed if the
        // attribute is missing or does not fit the URL character set.
        var directoryName = entry.GetStringValueOrDefault(_options.UsernameAttribute, string.Empty);
        var username = UsernamePolicy.IsValid(directoryName) ? directoryName : loginName;

        return new DirectoryUser(
            Username: UsernamePolicy.Normalise(username),
            DisplayName: NullIfEmpty(entry.GetStringValueOrDefault(_options.DisplayNameAttribute, string.Empty)),
            Email: NullIfEmpty(entry.GetStringValueOrDefault(_options.EmailAttribute, string.Empty)),
            DistinguishedName: entry.Dn,
            IsDirectoryAdministrator: isDirectoryAdministrator);
    }

    private static LdapSearchConstraints BuildSearchConstraints() => new()
    {
        // Referrals from a domain root would need a second set of credentials to chase, and the
        // entry we want is always inside the configured search base.
        ReferralFollowing = false,
        MaxResults = 2,
    };

    private static async Task<LdapEntry?> FirstEntryOrDefaultAsync(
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

    private static string? NullIfEmpty(string value) => string.IsNullOrWhiteSpace(value) ? null : value;
}
