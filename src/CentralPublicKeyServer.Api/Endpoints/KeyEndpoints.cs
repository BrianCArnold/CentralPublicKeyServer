using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Contracts;
using CentralPublicKeyServer.Api.Data;
using CentralPublicKeyServer.Api.GitHub;
using CentralPublicKeyServer.Api.Ssh;
using CentralPublicKeyServer.Api.Users;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace CentralPublicKeyServer.Api.Endpoints;

/// <summary>Management of the signed-in user's own keys. Nothing here can reach another account.</summary>
public static class KeyEndpoints
{
    private const int MaxKeyNameLength = 100;

    public static void MapKeyEndpoints(this IEndpointRouteBuilder routes)
    {
        var group = routes.MapGroup("/api/keys")
            .RequireAuthorization()
            .AddEndpointFilter<AntiforgeryValidationFilter>()
            .AddEndpointFilter<ActiveUserFilter>();

        group.MapGet("/", ListKeysAsync);
        group.MapPost("/", AddKeyAsync);
        group.MapPatch("/{id:int}", UpdateKeyAsync);
        group.MapDelete("/{id:int}", DeleteKeyAsync);

        // Imports into the signed-in user's own account and no other, like everything else in
        // this group. There is deliberately no administrative counterpart: a key somebody did
        // not put on their own account themselves is a credential nobody can account for, which
        // is the same reason administrators cannot add keys either.
        group.MapPost("/import/github", ImportFromGitHubAsync)
            .RequireRateLimiting(RateLimitPolicies.Import);
    }

    private static async Task<IResult> ListKeysAsync(
        HttpContext httpContext,
        AppDbContext db,
        CancellationToken cancellationToken)
    {
        var userId = httpContext.User.GetUserId();

        var keys = await db.SshPublicKeys
            .AsNoTracking()
            .Where(k => k.UserId == userId)
            .OrderByDescending(k => k.CreatedAtUtc)
            .ToListAsync(cancellationToken);

        return Results.Ok(keys.Select(ToResponse));
    }

    private static async Task<IResult> AddKeyAsync(
        AddKeyRequest request,
        HttpContext httpContext,
        AppDbContext db,
        SshPublicKeyParser parser,
        IOptions<AppOptions> appOptions,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        var userId = httpContext.User.GetUserId();

        var name = (request.Name ?? string.Empty).Trim();
        if (name.Length is 0 or > MaxKeyNameLength)
        {
            return Results.BadRequest(
                new ErrorResponse($"Give the key a name of 1 to {MaxKeyNameLength} characters."));
        }

        var parsed = parser.Parse(request.PublicKey);
        if (!parsed.Succeeded)
        {
            return Results.BadRequest(new ErrorResponse(parsed.Error!));
        }

        var key = parsed.Key!;
        var maxKeys = appOptions.Value.MaxKeysPerUser;

        var existingCount = await db.SshPublicKeys.CountAsync(k => k.UserId == userId, cancellationToken);
        if (existingCount >= maxKeys)
        {
            return Results.BadRequest(
                new ErrorResponse($"You already have the maximum of {maxKeys} keys. Remove one before adding another."));
        }

        var duplicate = await db.SshPublicKeys
            .AnyAsync(k => k.UserId == userId && k.Fingerprint == key.Fingerprint, cancellationToken);

        if (duplicate)
        {
            return Results.Conflict(new ErrorResponse("You have already added that key."));
        }

        var entity = new SshPublicKey
        {
            UserId = userId,
            Name = name,
            KeyType = key.KeyType,
            KeyData = key.KeyData,
            Comment = key.Comment,
            Fingerprint = key.Fingerprint,
            IsEnabled = true,
            CreatedAtUtc = DateTime.UtcNow,
        };

        db.SshPublicKeys.Add(entity);

        try
        {
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            // Two submissions of the same key can race past the check above; the unique index
            // catches it, and a second look tells us whether that is what happened.
            db.Entry(entity).State = EntityState.Detached;

            if (await IsDuplicateAsync(db, userId, key.Fingerprint, cancellationToken))
            {
                return Results.Conflict(new ErrorResponse("You have already added that key."));
            }

            throw;
        }

        logger.LogInformation(
            "User {UserId} added key {Fingerprint} ({KeyType}).",
            userId,
            entity.Fingerprint,
            entity.KeyType);

        return Results.Created($"/api/keys/{entity.Id}", ToResponse(entity));
    }

    private static async Task<IResult> ImportFromGitHubAsync(
        ImportGitHubKeysRequest request,
        HttpContext httpContext,
        AppDbContext db,
        SshPublicKeyParser parser,
        IGitHubKeySource gitHub,
        IOptions<AppOptions> appOptions,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        // Checked before the name is even looked at, so that a server with this turned off makes
        // no outbound request of any kind on a user's say-so.
        if (!appOptions.Value.AllowGitHubImport)
        {
            return Results.Json(
                new ErrorResponse("Importing keys from GitHub is turned off on this server."),
                statusCode: StatusCodes.Status403Forbidden);
        }

        var userId = httpContext.User.GetUserId();
        var gitHubUsername = (request.Username ?? string.Empty).Trim();

        var fetched = await gitHub.FetchAsync(gitHubUsername, cancellationToken);

        switch (fetched.Status)
        {
            case GitHubKeyFetchStatus.InvalidUsername:
                return Results.BadRequest(new ErrorResponse(
                    "That is not a GitHub username. They are letters, digits and single hyphens, "
                    + $"up to {GitHubUsername.MaxLength} characters."));

            case GitHubKeyFetchStatus.NotFound:
                return Results.NotFound(new ErrorResponse($"GitHub has no account called {gitHubUsername}."));

            case GitHubKeyFetchStatus.Unavailable:
                return Results.Json(
                    new ErrorResponse("GitHub could not be reached. Try again shortly."),
                    statusCode: StatusCodes.Status503ServiceUnavailable);
        }

        if (fetched.Lines.Count == 0)
        {
            return Results.BadRequest(new ErrorResponse(
                $"{gitHubUsername} has no public keys on GitHub."));
        }

        var maxKeys = appOptions.Value.MaxKeysPerUser;
        var existingCount = await db.SshPublicKeys.CountAsync(k => k.UserId == userId, cancellationToken);

        var alreadyHeld = await db.SshPublicKeys
            .Where(k => k.UserId == userId)
            .Select(k => k.Fingerprint)
            .ToListAsync(cancellationToken);

        var seen = new HashSet<string>(alreadyHeld, StringComparer.Ordinal);
        var added = new List<SshPublicKey>();
        var skipped = new List<SkippedKeyResponse>();
        var now = DateTime.UtcNow;

        for (var i = 0; i < fetched.Lines.Count; i++)
        {
            var parsed = parser.Parse(fetched.Lines[i]);

            if (!parsed.Succeeded)
            {
                // One unusable key among several is not a reason to refuse the rest: GitHub
                // holds keys of types this server does not publish, and an account can easily
                // have both.
                skipped.Add(new SkippedKeyResponse($"Key {i + 1}", parsed.Error!));
                continue;
            }

            var key = parsed.Key!;

            if (!seen.Add(key.Fingerprint))
            {
                skipped.Add(new SkippedKeyResponse(key.Fingerprint, "Already on your account."));
                continue;
            }

            if (existingCount + added.Count >= maxKeys)
            {
                skipped.Add(new SkippedKeyResponse(
                    key.Fingerprint,
                    $"You already have the maximum of {maxKeys} keys."));
                continue;
            }

            added.Add(new SshPublicKey
            {
                UserId = userId,
                Name = string.Empty,
                KeyType = key.KeyType,
                KeyData = key.KeyData,
                // GitHub strips the comment, so these arrive bare. Recording where the key came
                // from is more use than a blank field, and it survives into authorized_keys.
                Comment = $"github.com/{gitHubUsername}",
                Fingerprint = key.Fingerprint,
                IsEnabled = true,
                CreatedAtUtc = now,
            });
        }

        // Named only once the final count is known, so a single key is not called "#1".
        for (var i = 0; i < added.Count; i++)
        {
            var suffix = added.Count > 1 ? $" #{i + 1}" : string.Empty;
            added[i].Name = Truncate($"GitHub {gitHubUsername}{suffix}", MaxKeyNameLength);
        }

        if (added.Count > 0)
        {
            db.SshPublicKeys.AddRange(added);

            try
            {
                await db.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException)
            {
                // Two imports at once can race past the duplicate check; the unique index
                // catches it. Nothing was written, so say so rather than report a partial import.
                foreach (var entity in added)
                {
                    db.Entry(entity).State = EntityState.Detached;
                }

                return Results.Conflict(new ErrorResponse(
                    "Those keys changed while they were being imported. Try again."));
            }

            logger.LogInformation(
                "User {UserId} imported {Count} key(s) from github.com/{GitHubUsername}.",
                userId,
                added.Count,
                gitHubUsername);
        }

        return Results.Ok(new ImportKeysResponse(
            $"github.com/{gitHubUsername}",
            added.Count,
            [.. added.Select(ToResponse)],
            skipped));
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength];

    private static async Task<IResult> UpdateKeyAsync(
        int id,
        UpdateKeyRequest request,
        HttpContext httpContext,
        AppDbContext db,
        CancellationToken cancellationToken)
    {
        var userId = httpContext.User.GetUserId();

        // Filtering on UserId as well as Id is what stops one user editing another user's key.
        var key = await db.SshPublicKeys
            .FirstOrDefaultAsync(k => k.Id == id && k.UserId == userId, cancellationToken);

        if (key is null)
        {
            return Results.NotFound(new ErrorResponse("That key does not exist."));
        }

        if (request.Name is not null)
        {
            var name = request.Name.Trim();
            if (name.Length is 0 or > MaxKeyNameLength)
            {
                return Results.BadRequest(
                    new ErrorResponse($"Give the key a name of 1 to {MaxKeyNameLength} characters."));
            }

            key.Name = name;
        }

        if (request.IsEnabled is not null)
        {
            key.IsEnabled = request.IsEnabled.Value;
        }

        await db.SaveChangesAsync(cancellationToken);
        return Results.Ok(ToResponse(key));
    }

    private static async Task<IResult> DeleteKeyAsync(
        int id,
        HttpContext httpContext,
        AppDbContext db,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        var userId = httpContext.User.GetUserId();

        var deleted = await db.SshPublicKeys
            .Where(k => k.Id == id && k.UserId == userId)
            .ExecuteDeleteAsync(cancellationToken);

        if (deleted == 0)
        {
            return Results.NotFound(new ErrorResponse("That key does not exist."));
        }

        logger.LogInformation("User {UserId} removed key {KeyId}.", userId, id);
        return Results.NoContent();
    }

    private static Task<bool> IsDuplicateAsync(
        AppDbContext db,
        int userId,
        string fingerprint,
        CancellationToken cancellationToken) =>
        db.SshPublicKeys
            .AsNoTracking()
            .AnyAsync(k => k.UserId == userId && k.Fingerprint == fingerprint, cancellationToken);

    /// <summary>Shared with the administrative endpoints so a key looks the same wherever it is listed.</summary>
    internal static KeyResponse ToResponse(SshPublicKey key) =>
        new(
            key.Id,
            key.Name,
            key.KeyType,
            key.Fingerprint,
            key.Comment,
            key.IsEnabled,
            key.CreatedAtUtc,
            key.ToAuthorizedKeysLine());
}
