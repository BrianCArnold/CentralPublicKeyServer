using CentralPublicKeyServer.Api.Data;
using CentralPublicKeyServer.Api.Ldap;
using Microsoft.EntityFrameworkCore;

namespace CentralPublicKeyServer.Api.Users;

public enum SignInOutcome
{
    Success,

    /// <summary>Unknown account or wrong password; the two are deliberately not distinguished.</summary>
    InvalidCredentials,

    /// <summary>Good credentials, but the account is outside the group the directory requires.</summary>
    NotAuthorised,

    /// <summary>Good credentials, but an administrator here has disabled the account.</summary>
    Disabled,

    /// <summary>The directory could not be reached.</summary>
    DirectoryUnavailable,
}

/// <param name="User">The local account, created or refreshed from the directory on success.</param>
public sealed record SignInResult(SignInOutcome Outcome, AppUser? User = null, DirectoryUser? Directory = null);

/// <summary>
/// Signing in against the directory, and the bookkeeping that goes with it: refuse disabled
/// accounts, create the local row the first time somebody appears, and keep the details the
/// directory owns up to date.
///
/// Shared by the web sign-in and the SSH endpoint so that the two cannot drift apart. The
/// disabled check in particular is one that must mean the same thing however somebody arrives.
/// </summary>
public sealed class DirectorySignIn(
    ILdapAuthenticator authenticator,
    AppDbContext db,
    ILogger<DirectorySignIn> logger)
{
    public async Task<SignInResult> SignInAsync(
        string username,
        string password,
        CancellationToken cancellationToken)
    {
        var result = await authenticator.AuthenticateAsync(username, password, cancellationToken);

        switch (result.Status)
        {
            case LdapAuthenticationStatus.InvalidCredentials:
                return new SignInResult(SignInOutcome.InvalidCredentials);

            case LdapAuthenticationStatus.NotAuthorised:
                return new SignInResult(SignInOutcome.NotAuthorised);

            case LdapAuthenticationStatus.DirectoryUnavailable:
                return new SignInResult(SignInOutcome.DirectoryUnavailable);
        }

        var directoryUser = result.User!;
        var normalised = UsernamePolicy.Normalise(directoryUser.Username);

        var user = await db.Users
            .Include(u => u.Aliases)
            .FirstOrDefaultAsync(u => u.Username == normalised, cancellationToken);

        if (user is { IsDisabled: true })
        {
            logger.LogWarning("Disabled user {Username} attempted to sign in.", user.Username);
            return new SignInResult(SignInOutcome.Disabled, user, directoryUser);
        }

        var now = DateTime.UtcNow;

        if (user is null)
        {
            user = new AppUser
            {
                Username = normalised,
                CreatedAtUtc = now,
            };

            db.Users.Add(user);
        }

        // The directory is authoritative for these, so refresh them on every sign-in.
        user.DisplayName = directoryUser.DisplayName;
        user.Email = directoryUser.Email;
        user.DistinguishedName = directoryUser.DistinguishedName;
        user.LastLoginAtUtc = now;

        await db.SaveChangesAsync(cancellationToken);

        return new SignInResult(SignInOutcome.Success, user, directoryUser);
    }
}
