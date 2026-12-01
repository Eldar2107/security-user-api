using System.Collections.Concurrent;
using Microsoft.Extensions.Options;
using SecureUserApi.Configuration;
using SecureUserApi.Security;

namespace SecureUserApi.Services;

public sealed record SimulatedResetMessage(
    string MaskedEmail,
    string NormalizedEmail,
    string ResetToken,
    DateTimeOffset ExpiresAtUtc,
    DateTimeOffset SentAtUtc);

public interface IPasswordResetDeliveryService
{
    Task SendResetTokenAsync(string email, string resetToken, DateTimeOffset expiresAtUtc, CancellationToken cancellationToken = default);
    SimulatedResetMessage? GetLatestForEmail(string email);
    IReadOnlyList<SimulatedResetMessage> GetAllMessages();
}

public sealed class DevSandboxResetDeliveryService(
    IOptions<SecurityOptions> securityOptions,
    ILogger<DevSandboxResetDeliveryService> logger) : IPasswordResetDeliveryService
{
    private readonly ConcurrentQueue<SimulatedResetMessage> _outbox = new();
    private readonly SecurityOptions _options = securityOptions.Value;

    public Task SendResetTokenAsync(string email, string resetToken, DateTimeOffset expiresAtUtc, CancellationToken cancellationToken = default)
    {
        string normalized = email.Trim().ToLowerInvariant();
        string masked = SensitiveDataRedactor.MaskEmail(normalized);

        // Log ONLY masked email and NEVER log the raw reset token
        logger.LogInformation(
            "Password reset delivery queued for {MaskedEmail}, expires at {ExpiresAtUtc}. Token={Token}",
            masked, expiresAtUtc, SensitiveDataRedactor.RedactedValue);

        if (_options.EnableDevSandboxOutbox)
        {
            _outbox.Enqueue(new SimulatedResetMessage(
                masked,
                normalized,
                resetToken,
                expiresAtUtc,
                DateTimeOffset.UtcNow));

            while (_outbox.Count > 50 && _outbox.TryDequeue(out _)) { }
        }

        return Task.CompletedTask;
    }

    public SimulatedResetMessage? GetLatestForEmail(string email)
    {
        if (!_options.EnableDevSandboxOutbox)
        {
            return null;
        }

        string normalized = email.Trim().ToLowerInvariant();
        return _outbox
            .Where(m => m.NormalizedEmail == normalized)
            .OrderByDescending(m => m.SentAtUtc)
            .FirstOrDefault();
    }

    public IReadOnlyList<SimulatedResetMessage> GetAllMessages()
    {
        if (!_options.EnableDevSandboxOutbox)
        {
            return Array.Empty<SimulatedResetMessage>();
        }

        return _outbox.OrderByDescending(m => m.SentAtUtc).ToList();
    }
}
