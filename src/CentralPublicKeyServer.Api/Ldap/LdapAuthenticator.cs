using System.Security.Authentication;
using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Users;
using Microsoft.Extensions.Options;
using Novell.Directory.Ldap;

namespace CentralPublicKeyServer.Api.Ldap;

/// <summary>
/// Authenticates a user by binding to the directory as that user. No password is ever stored
/// or cached here; a successful bind is the entire proof.
///
/// Written for Active Directory: accounts are found by sAMAccountName or userPrincipalName,
/// group membership is read from memberOf, and nested groups are walked with AD's own matching
/// rule. Every one of those is a configurable filter or attribute, so a directory that presents
/// the same shapes works too, but the defaults assume AD.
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
        // Accepts the bare account name, CORP\alice, alice@CORP and alice@corp.example.com. A
        // name qualified with a domain this directory does not answer to is refused here rather
        // than having its domain quietly dropped.
        if (!LoginName.TryParse(username, DirectoryDomains.From(_options), out var login))
        {
            return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.InvalidCredentials);
        }

        // An empty password turns an LDAP bind into an anonymous bind, which most servers accept.
        // Treating that as a successful login would let anyone in as anyone.
        if (string.IsNullOrEmpty(password))
        {
            return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.InvalidCredentials);
        }

        var query = LdapUserQuery.For(login, _options);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(_options.ConnectionTimeoutSeconds));
        var token = timeout.Token;

        try
        {
            using var connection = await LdapConnections.ConnectAsync(_options, token);

            var userDn = await ResolveUserDnAsync(connection, query, token);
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
                logger.LogInformation("Directory rejected credentials for {Account}.", login.Account);
                return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.InvalidCredentials);
            }

            // Everything from here runs as the user, so it can only read what they are allowed to.
            var entry = await FindUserEntryAsync(connection, query.Filter, token);
            if (entry is null)
            {
                logger.LogWarning(
                    "Account {Account} bound successfully but no directory entry matched the user filter.",
                    login.Account);
                return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.InvalidCredentials);
            }

            if (!string.IsNullOrWhiteSpace(_options.RequiredGroupDn)
                && !await IsMemberOfAsync(connection, entry.Dn, _options.RequiredGroupDn, token))
            {
                logger.LogInformation(
                    "Account {Account} authenticated but is not a member of {RequiredGroup}.",
                    login.Account,
                    _options.RequiredGroupDn);
                return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.NotAuthorised);
            }

            // Administrative access is decided here, once, from the directory, rather than being
            // stored locally: there is then no row anywhere in this application that can be
            // edited to make someone an administrator.
            var isDirectoryAdministrator = !string.IsNullOrWhiteSpace(_options.AdminGroupDn)
                && await IsMemberOfAsync(connection, entry.Dn, _options.AdminGroupDn, token);

            return LdapAuthenticationResult.Success(
                BuildDirectoryUser(entry, login.Account, isDirectoryAdministrator));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogError("Directory request for {Account} timed out.", login.Account);
            return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.DirectoryUnavailable);
        }
        catch (LdapException ex)
        {
            logger.LogError(ex, "Directory error while authenticating {Account}.", login.Account);
            return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.DirectoryUnavailable);
        }
        catch (AuthenticationException ex)
        {
            // The TLS handshake failed, so nothing was sent and nothing is wrong with the
            // credentials. Worth its own message: an expired or untrusted certificate on the
            // directory is otherwise indistinguishable from the server being down.
            logger.LogError(
                ex,
                "TLS to the directory at {Host}:{Port} failed. Check the server's certificate: "
                + "it must be in date, carry this host name in a subjectAltName, and chain to a "
                + "CA this machine trusts.",
                _options.Host,
                _options.Port);
            return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.DirectoryUnavailable);
        }
        catch (Exception ex) when (ex is IOException or System.Net.Sockets.SocketException)
        {
            logger.LogError(ex, "Could not reach the directory at {Host}:{Port}.", _options.Host, _options.Port);
            return LdapAuthenticationResult.Failure(LdapAuthenticationStatus.DirectoryUnavailable);
        }
    }

    /// <summary>
    /// Works out the name to bind as. With a lookup account configured the DN comes from the
    /// directory, which keeps the application working regardless of how DNs are laid out and is
    /// the only way a UPN whose prefix differs from the account name can be resolved at all;
    /// otherwise it is composed from the configured template.
    /// </summary>
    private async Task<string?> ResolveUserDnAsync(
        LdapConnection connection,
        LdapUserQuery query,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(_options.LookupBindDn))
        {
            return query.BindName;
        }

        await connection.BindAsync(_options.LookupBindDn, _options.LookupBindPassword ?? string.Empty, cancellationToken);

        var entry = await FindUserEntryAsync(connection, query.Filter, cancellationToken);
        return entry?.Dn;
    }

    private async Task<LdapEntry?> FindUserEntryAsync(
        LdapConnection connection,
        string filter,
        CancellationToken cancellationToken)
    {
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
            LdapConnections.Constraints(),
            cancellationToken);

        return await LdapConnections.FirstEntryOrDefaultAsync(results, cancellationToken);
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
            LdapConnections.Constraints(),
            cancellationToken);

        return await LdapConnections.FirstEntryOrDefaultAsync(results, cancellationToken) is not null;
    }

    private DirectoryUser BuildDirectoryUser(LdapEntry entry, string loginAccount, bool isDirectoryAdministrator)
    {
        // The directory's own sAMAccountName is the canonical identity, which is what makes all
        // four spellings of a login name land on one account and one public URL. Falling back to
        // what was typed covers a directory that does not publish the attribute.
        var directoryName = entry.GetStringValueOrDefault(_options.UsernameAttribute, string.Empty);
        var username = UsernamePolicy.IsValid(directoryName) ? directoryName : loginAccount;

        return new DirectoryUser(
            Username: UsernamePolicy.Normalise(username),
            DisplayName: NullIfEmpty(entry.GetStringValueOrDefault(_options.DisplayNameAttribute, string.Empty)),
            Email: NullIfEmpty(entry.GetStringValueOrDefault(_options.EmailAttribute, string.Empty)),
            DistinguishedName: entry.Dn,
            IsDirectoryAdministrator: isDirectoryAdministrator);
    }

    private static string? NullIfEmpty(string value) => string.IsNullOrWhiteSpace(value) ? null : value;
}
