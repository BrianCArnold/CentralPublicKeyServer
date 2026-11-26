using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Contracts;
using CentralPublicKeyServer.Api.Data;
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
