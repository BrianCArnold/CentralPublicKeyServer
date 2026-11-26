using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Contracts;
using CentralPublicKeyServer.Api.Data;
using CentralPublicKeyServer.Api.Ldap;
using CentralPublicKeyServer.Api.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace CentralPublicKeyServer.Api.Endpoints;

/// <summary>
/// Administration of other people's accounts: looking at and removing their keys, disabling an
/// account, and managing the extra names an account's keys are published under.
///
/// What is deliberately absent is as much the design as what is here. An administrator cannot
/// add a key to someone else's account, because a key added by someone other than its owner is
/// a credential nobody can account for. Nor can anyone grant administrative access through this
/// API: that comes from configuration and the directory alone.
/// </summary>
public static class AdminEndpoints
{
    public static void MapAdminEndpoints(this IEndpointRouteBuilder routes)
    {
        // Every route below is covered by this one authorization requirement, rather than each
        // handler checking for itself, so a new endpoint cannot be added unguarded by mistake.
        var group = routes.MapGroup("/api/admin")
            .RequireAuthorization(AdministratorPolicy.PolicyName)
            .AddEndpointFilter<AntiforgeryValidationFilter>()
            .AddEndpointFilter<ActiveUserFilter>();

        group.MapGet("/users", ListUsersAsync);
        group.MapGet("/users/{username}", GetUserAsync);
        group.MapPatch("/users/{username}", UpdateUserAsync);
        group.MapDelete("/users/{username}/keys/{id:int}", DeleteKeyAsync);
        group.MapPost("/users/{username}/aliases", AddAliasAsync);
        group.MapDelete("/users/{username}/aliases/{alias}", RemoveAliasAsync);
    }

    private static async Task<IResult> ListUsersAsync(
        HttpContext httpContext,
        AppDbContext db,
        IOptions<AppOptions> appOptions,
        string? query,
        CancellationToken cancellationToken)
    {
        var users = db.Users.AsNoTracking();

        if (!string.IsNullOrWhiteSpace(query))
        {
            var term = query.Trim();
            users = users.Where(u =>
                u.Username.Contains(term)
                || (u.DisplayName != null && u.DisplayName.Contains(term))
                || (u.Email != null && u.Email.Contains(term))
                || u.Aliases.Any(a => a.Alias.Contains(term)));
        }

        // Projected rather than loaded as entities so that the key counts are two columns in one
        // query instead of every key of every account coming back over the wire.
        var rows = await users
            .OrderBy(u => u.Username)
            .Select(u => new UserRow(
                u.Username,
                u.DisplayName,
                u.Email,
                u.IsDisabled,
                u.DisabledAtUtc,
                u.DisabledBy,
                u.Keys.Count,
                u.Keys.Count(k => k.IsEnabled),
                u.Aliases.Select(a => a.Alias).ToList(),
                u.CreatedAtUtc,
                u.LastLoginAtUtc))
            .ToListAsync(cancellationToken);

        return Results.Ok(rows.Select(r => r.ToResponse(appOptions.Value, httpContext)).ToList());
    }

    private static async Task<IResult> GetUserAsync(
        string username,
        HttpContext httpContext,
        AppDbContext db,
        IOptions<AppOptions> appOptions,
        CancellationToken cancellationToken)
    {
        var user = await FindUserAsync(db, username, tracking: false, cancellationToken);
        if (user is null)
        {
            return UserNotFound();
        }

        var keys = await db.SshPublicKeys
            .AsNoTracking()
            .Where(k => k.UserId == user.Id)
            .OrderByDescending(k => k.CreatedAtUtc)
            .ToListAsync(cancellationToken);

        var summary = ToResponse(
            user,
            keys.Count,
            keys.Count(k => k.IsEnabled),
            appOptions.Value,
            httpContext);

        return Results.Ok(new AdminUserDetailResponse(summary, keys.Select(KeyEndpoints.ToResponse).ToList()));
    }

    private static async Task<IResult> UpdateUserAsync(
        string username,
        UpdateUserRequest request,
        HttpContext httpContext,
        AppDbContext db,
        IOptions<AppOptions> appOptions,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        var user = await FindUserAsync(db, username, tracking: true, cancellationToken);
        if (user is null)
        {
            return UserNotFound();
        }

        if (request.IsDisabled is { } isDisabled && isDisabled != user.IsDisabled)
        {
            // Locking yourself out is an easy slip and an awkward one to undo: the only way back
            // in is to edit configuration or the database by hand.
            if (isDisabled && user.Id == httpContext.User.GetUserId())
            {
                return Results.BadRequest(new ErrorResponse("You cannot disable your own account."));
            }

            user.IsDisabled = isDisabled;
            user.DisabledAtUtc = isDisabled ? DateTime.UtcNow : null;
            user.DisabledBy = isDisabled ? httpContext.User.GetUsername() : null;

            await db.SaveChangesAsync(cancellationToken);

            logger.LogWarning(
                "Administrator {Administrator} {Action} account {Username}.",
                httpContext.User.GetUsername(),
                isDisabled ? "disabled" : "re-enabled",
                user.Username);
        }

        var keyCount = await db.SshPublicKeys.CountAsync(k => k.UserId == user.Id, cancellationToken);
        var enabledKeyCount = await db.SshPublicKeys
            .CountAsync(k => k.UserId == user.Id && k.IsEnabled, cancellationToken);

        return Results.Ok(ToResponse(user, keyCount, enabledKeyCount, appOptions.Value, httpContext));
    }

    private static async Task<IResult> DeleteKeyAsync(
        string username,
        int id,
        HttpContext httpContext,
        AppDbContext db,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        var user = await FindUserAsync(db, username, tracking: false, cancellationToken);
        if (user is null)
        {
            return UserNotFound();
        }

        // Matching on UserId as well as Id means a key id from the wrong account is a 404 rather
        // than a deletion, so the URL cannot be walked to delete keys at random.
        var deleted = await db.SshPublicKeys
            .Where(k => k.Id == id && k.UserId == user.Id)
            .ExecuteDeleteAsync(cancellationToken);

        if (deleted == 0)
        {
            return Results.NotFound(new ErrorResponse("That key does not exist."));
        }

        logger.LogWarning(
            "Administrator {Administrator} removed key {KeyId} from account {Username}.",
            httpContext.User.GetUsername(),
            id,
            user.Username);

        return Results.NoContent();
    }

    private static async Task<IResult> AddAliasAsync(
        string username,
        AddAliasRequest request,
        HttpContext httpContext,
        AppDbContext db,
        IOptions<AppOptions> appOptions,
        IDirectoryLookup directory,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        var user = await FindUserAsync(db, username, tracking: true, cancellationToken);
        if (user is null)
        {
            return UserNotFound();
        }

        var alias = (request.Alias ?? string.Empty).Trim();

        if (!UsernamePolicy.IsValid(alias))
        {
            return Results.BadRequest(new ErrorResponse(
                $"An alias may be 1 to {UsernamePolicy.MaxLength} characters of letters, digits, dot, underscore or hyphen."));
        }

        alias = UsernamePolicy.Normalise(alias);

        // An alias that collides with a real login name would shadow that account's own page as
        // soon as they signed in, so the name has to be free of both tables.
        if (await db.Users.AnyAsync(u => u.Username == alias, cancellationToken))
        {
            return Results.Conflict(new ErrorResponse(
                alias == user.Username
                    ? "That is already this account's own name."
                    : "Another account already uses that name."));
        }

        if (await db.UserAliases.AnyAsync(a => a.Alias == alias, cancellationToken))
        {
            return Results.Conflict(new ErrorResponse("That alias is already in use."));
        }

        // The two checks above only see accounts that have signed in here at least once. Most of
        // the directory has not, so the directory itself has to be asked as well: an alias on a
        // name that belongs to somebody in AD would publish one person's keys at another
        // person's address, and would keep doing it until that person first signed in.
        var inDirectory = await directory.FindAccountAsync(alias, cancellationToken);

        switch (inDirectory.Status)
        {
            case DirectoryLookupStatus.Found:
                return Results.Conflict(new ErrorResponse(
                    "That name belongs to a directory account, so it cannot be used as an alias."));

            // Both of the remaining failures are refusals rather than warnings. Letting the alias
            // through unchecked is exactly the collision this lookup exists to prevent, and an
            // alias is rare enough that waiting for the directory costs little.
            case DirectoryLookupStatus.NotConfigured:
                logger.LogError(
                    "Refused alias {Alias} because no directory lookup account is configured.",
                    alias);
                return Results.Json(
                    new ErrorResponse(
                        "Aliases cannot be checked against the directory because no lookup account is "
                        + "configured. Set Ldap:LookupBindDn and Ldap:LookupBindPassword."),
                    statusCode: StatusCodes.Status503ServiceUnavailable);

            case DirectoryLookupStatus.Unavailable:
                return Results.Json(
                    new ErrorResponse(
                        "The directory is not responding, so this name cannot be checked against it. "
                        + "Try again shortly."),
                    statusCode: StatusCodes.Status503ServiceUnavailable);
        }

        var entity = new UserAlias
        {
            Alias = alias,
            CreatedAtUtc = DateTime.UtcNow,
            CreatedBy = httpContext.User.GetUsername(),
        };

        user.Aliases.Add(entity);

        try
        {
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            // Two administrators can race past the checks above; the unique index catches it,
            // and a second look tells us whether that is what happened.
            db.Entry(entity).State = EntityState.Detached;
            user.Aliases.Remove(entity);

            if (await db.UserAliases.AsNoTracking().AnyAsync(a => a.Alias == alias, cancellationToken))
            {
                return Results.Conflict(new ErrorResponse("That alias is already in use."));
            }

            throw;
        }

        logger.LogWarning(
            "Administrator {Administrator} added alias {Alias} to account {Username}.",
            httpContext.User.GetUsername(),
            alias,
            user.Username);

        var keyCount = await db.SshPublicKeys.CountAsync(k => k.UserId == user.Id, cancellationToken);
        var enabledKeyCount = await db.SshPublicKeys
            .CountAsync(k => k.UserId == user.Id && k.IsEnabled, cancellationToken);

        return Results.Ok(ToResponse(user, keyCount, enabledKeyCount, appOptions.Value, httpContext));
    }

    private static async Task<IResult> RemoveAliasAsync(
        string username,
        string alias,
        HttpContext httpContext,
        AppDbContext db,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        var user = await FindUserAsync(db, username, tracking: false, cancellationToken);
        if (user is null)
        {
            return UserNotFound();
        }

        if (!UsernamePolicy.IsValid(alias))
        {
            return Results.NotFound(new ErrorResponse("That alias does not exist."));
        }

        var normalised = UsernamePolicy.Normalise(alias);

        var deleted = await db.UserAliases
            .Where(a => a.UserId == user.Id && a.Alias == normalised)
            .ExecuteDeleteAsync(cancellationToken);

        if (deleted == 0)
        {
            return Results.NotFound(new ErrorResponse("That alias does not exist."));
        }

        logger.LogWarning(
            "Administrator {Administrator} removed alias {Alias} from account {Username}.",
            httpContext.User.GetUsername(),
            normalised,
            user.Username);

        return Results.NoContent();
    }

    private static async Task<AppUser?> FindUserAsync(
        AppDbContext db,
        string username,
        bool tracking,
        CancellationToken cancellationToken)
    {
        if (!UsernamePolicy.IsValid(username))
        {
            return null;
        }

        var normalised = UsernamePolicy.Normalise(username);
        var users = tracking ? db.Users : db.Users.AsNoTracking();

        return await users
            .Include(u => u.Aliases)
            .FirstOrDefaultAsync(u => u.Username == normalised, cancellationToken);
    }

    private static IResult UserNotFound() =>
        Results.NotFound(new ErrorResponse("No such user."));

    /// <summary>One row of the user list, shaped by the database query rather than loaded whole.</summary>
    private sealed record UserRow(
        string Username,
        string? DisplayName,
        string? Email,
        bool IsDisabled,
        DateTime? DisabledAtUtc,
        string? DisabledBy,
        int KeyCount,
        int EnabledKeyCount,
        List<string> Aliases,
        DateTime CreatedAtUtc,
        DateTime LastLoginAtUtc)
    {
        public AdminUserResponse ToResponse(AppOptions options, HttpContext httpContext) =>
            new(
                Username,
                DisplayName,
                Email,
                IsDisabled,
                DisabledAtUtc,
                DisabledBy,
                KeyCount,
                EnabledKeyCount,
                Aliases
                    .OrderBy(a => a, StringComparer.Ordinal)
                    .Select(a => new AliasResponse(a, PublicUrl.ForName(a, options, httpContext)))
                    .ToList(),
                CreatedAtUtc,
                LastLoginAtUtc);
    }

    private static AdminUserResponse ToResponse(
        AppUser user,
        int keyCount,
        int enabledKeyCount,
        AppOptions options,
        HttpContext httpContext) =>
        new(
            user.Username,
            user.DisplayName,
            user.Email,
            user.IsDisabled,
            user.DisabledAtUtc,
            user.DisabledBy,
            keyCount,
            enabledKeyCount,
            user.Aliases
                .OrderBy(a => a.Alias, StringComparer.Ordinal)
                .Select(a => new AliasResponse(a.Alias, PublicUrl.ForName(a.Alias, options, httpContext)))
                .ToList(),
            user.CreatedAtUtc,
            user.LastLoginAtUtc);
}
