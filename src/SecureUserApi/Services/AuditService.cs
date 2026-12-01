using Microsoft.EntityFrameworkCore;
using SecureUserApi.Data;
using SecureUserApi.DTOs;
using SecureUserApi.Entities;
using SecureUserApi.Security;

namespace SecureUserApi.Services;

public interface IAuditService
{
    Task LogAsync(
        Guid? userId,
        string? rawEmail,
        string eventType,
        bool isSuccess,
        string? details,
        string? ipAddress,
        string? userAgent,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<AuditLogResponse>> GetRecentAsync(int take = 50, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<AuditLogResponse>> GetForUserAsync(Guid userId, int take = 30, CancellationToken cancellationToken = default);
}

public sealed class AuditService(AppDbContext db, ILogger<AuditService> logger) : IAuditService
{
    public async Task LogAsync(
        Guid? userId,
        string? rawEmail,
        string eventType,
        bool isSuccess,
        string? details,
        string? ipAddress,
        string? userAgent,
        CancellationToken cancellationToken = default)
    {
        string maskedEmail = SensitiveDataRedactor.MaskEmail(rawEmail);
        string? safeUserAgent = userAgent is { Length: > 256 } ? userAgent[..256] : userAgent;
        string? safeDetails = details is { Length: > 512 } ? details[..512] : details;

        var entry = new AuditLog
        {
            UserId = userId,
            MaskedEmail = maskedEmail,
            EventType = eventType,
            IsSuccess = isSuccess,
            Details = safeDetails,
            IpAddress = ipAddress,
            UserAgent = safeUserAgent,
            CreatedAtUtc = DateTimeOffset.UtcNow
        };

        db.AuditLogs.Add(entry);
        await db.SaveChangesAsync(cancellationToken);

        logger.LogInformation(
            "SecurityAudit Event={EventType} Success={IsSuccess} UserId={UserId} Email={MaskedEmail} Ip={IpAddress} Details={Details}",
            eventType, isSuccess, userId, maskedEmail, ipAddress ?? "unknown", safeDetails);
    }

    public async Task<IReadOnlyList<AuditLogResponse>> GetRecentAsync(int take = 50, CancellationToken cancellationToken = default)
    {
        int bounded = Math.Clamp(take, 1, 200);
        return await db.AuditLogs
            .AsNoTracking()
            .OrderByDescending(a => a.CreatedAtUtc)
            .Take(bounded)
            .Select(a => new AuditLogResponse(
                a.Id,
                a.MaskedEmail,
                a.EventType,
                a.IsSuccess,
                a.Details,
                a.IpAddress,
                a.CreatedAtUtc))
            .ToListAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<AuditLogResponse>> GetForUserAsync(Guid userId, int take = 30, CancellationToken cancellationToken = default)
    {
        int bounded = Math.Clamp(take, 1, 100);
        return await db.AuditLogs
            .AsNoTracking()
            .Where(a => a.UserId == userId)
            .OrderByDescending(a => a.CreatedAtUtc)
            .Take(bounded)
            .Select(a => new AuditLogResponse(
                a.Id,
                a.MaskedEmail,
                a.EventType,
                a.IsSuccess,
                a.Details,
                a.IpAddress,
                a.CreatedAtUtc))
            .ToListAsync(cancellationToken);
    }
}
