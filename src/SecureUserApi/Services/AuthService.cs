using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using SecureUserApi.Configuration;
using SecureUserApi.Data;
using SecureUserApi.DTOs;
using SecureUserApi.Entities;
using SecureUserApi.Security;

namespace SecureUserApi.Services;

public sealed record ServiceResult<T>(bool Success, int StatusCode, T? Data = default, string? ErrorMessage = null)
{
    public static ServiceResult<T> Ok(T data, int statusCode = StatusCodes.Status200OK) => new(true, statusCode, data);
    public static ServiceResult<T> Fail(int statusCode, string message) => new(false, statusCode, default, message);
}

public sealed record RequestContextInfo(string? IpAddress, string? UserAgent);

public interface IAuthService
{
    Task<ServiceResult<UserProfileResponse>> RegisterAsync(RegisterRequest request, RequestContextInfo ctx, CancellationToken ct = default);
    Task<ServiceResult<AuthResponse>> LoginAsync(LoginRequest request, RequestContextInfo ctx, CancellationToken ct = default);
    Task<ServiceResult<MessageResponse>> ChangePasswordAsync(Guid userId, ChangePasswordRequest request, RequestContextInfo ctx, CancellationToken ct = default);
    Task<ServiceResult<MessageResponse>> ForgotPasswordAsync(ForgotPasswordRequest request, RequestContextInfo ctx, CancellationToken ct = default);
    Task<ServiceResult<MessageResponse>> ResetPasswordAsync(ResetPasswordRequest request, RequestContextInfo ctx, CancellationToken ct = default);
    Task<ServiceResult<UserProfileResponse>> GetProfileAsync(Guid userId, CancellationToken ct = default);
    Task<ServiceResult<MessageResponse>> LogoutAllSessionsAsync(Guid userId, RequestContextInfo ctx, CancellationToken ct = default);
}

public sealed class AuthService(
    AppDbContext db,
    IPasswordHasher passwordHasher,
    ITokenService tokenService,
    IAuditService auditService,
    IPasswordResetDeliveryService resetDelivery,
    IOptions<SecurityOptions> securityOptions,
    ILogger<AuthService> logger) : IAuthService
{
    private const string GenericForgotPasswordMessage =
        "Əgər daxil etdiyiniz e-poçt ünvanı sistemdə qeydiyyatdan keçibsə, parol bərpa təlimatı göndərildi.";

    private const string GenericInvalidCredentialsMessage = "E-poçt ünvanı və ya parol yanlışdır.";

    private readonly SecurityOptions _security = securityOptions.Value;

    public async Task<ServiceResult<UserProfileResponse>> RegisterAsync(
        RegisterRequest request,
        RequestContextInfo ctx,
        CancellationToken ct = default)
    {
        string normalizedEmail = NormalizeEmail(request.Email);

        // Log DTO through Serilog destructuring policy (Password is automatically [REDACTED])
        logger.LogInformation("Registration attempt received: {@RegisterRequest}", request);

        bool exists = await db.Users.AnyAsync(u => u.Email == normalizedEmail, ct);
        if (exists)
        {
            await auditService.LogAsync(
                null, normalizedEmail, "REGISTER_FAILED", false,
                "E-poçt artıq qeydiyyatdadır", ctx.IpAddress, ctx.UserAgent, ct);

            return ServiceResult<UserProfileResponse>.Fail(
                StatusCodes.Status409Conflict,
                "Qeydiyyat tamamlanmadı. Zəhmət olmasa məlumatları yoxlayın.");
        }

        var user = new User
        {
            FullName = request.FullName.Trim(),
            Email = normalizedEmail,
            PasswordHash = passwordHasher.HashPassword(request.Password),
            Role = "User",
            CreatedAtUtc = DateTimeOffset.UtcNow
        };

        db.Users.Add(user);
        await db.SaveChangesAsync(ct);

        await auditService.LogAsync(
            user.Id, user.Email, "REGISTER_SUCCESS", true,
            "Yeni istifadəçi hesabı yaradıldı", ctx.IpAddress, ctx.UserAgent, ct);

        return ServiceResult<UserProfileResponse>.Ok(ToProfile(user), StatusCodes.Status201Created);
    }

    public async Task<ServiceResult<AuthResponse>> LoginAsync(
        LoginRequest request,
        RequestContextInfo ctx,
        CancellationToken ct = default)
    {
        string normalizedEmail = NormalizeEmail(request.Email);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        logger.LogInformation("Login attempt received: {@LoginRequest}", request);

        User? user = await db.Users.FirstOrDefaultAsync(u => u.Email == normalizedEmail, ct);
        if (user is null)
        {
            // Timing attack mitigation: spend equivalent Argon2id CPU time even if user doesn't exist
            passwordHasher.VerifyDummy(request.Password);

            await auditService.LogAsync(
                null, normalizedEmail, "LOGIN_FAILED", false,
                "Yanlış giriş məlumatları", ctx.IpAddress, ctx.UserAgent, ct);

            return ServiceResult<AuthResponse>.Fail(StatusCodes.Status401Unauthorized, GenericInvalidCredentialsMessage);
        }

        if (user.IsLockedOut(now))
        {
            int remainingSeconds = Math.Max(1, (int)Math.Ceiling((user.LockoutEndUtc!.Value - now).TotalSeconds));
            await auditService.LogAsync(
                user.Id, user.Email, "LOGIN_BLOCKED_LOCKOUT", false,
                $"Hesab blokludur. Qalan müddət: {remainingSeconds} san", ctx.IpAddress, ctx.UserAgent, ct);

            return ServiceResult<AuthResponse>.Fail(
                StatusCodes.Status423Locked,
                $"Ardıcıl uğursuz cəhdlərə görə hesab müvəqqəti bloklanıb. {remainingSeconds} saniyə sonra yenidən cəhd edin.");
        }

        // Clear expired lockout automatically before verifying password
        if (user.LockoutEndUtc.HasValue && user.LockoutEndUtc.Value <= now)
        {
            user.LockoutEndUtc = null;
            user.FailedLoginAttempts = 0;
        }

        bool validPassword = passwordHasher.VerifyPassword(request.Password, user.PasswordHash);
        if (!validPassword)
        {
            user.FailedLoginAttempts++;

            if (user.FailedLoginAttempts >= _security.MaxFailedLoginAttempts)
            {
                user.LockoutEndUtc = now.AddMinutes(_security.LockoutMinutes);
                await db.SaveChangesAsync(ct);

                await auditService.LogAsync(
                    user.Id, user.Email, "ACCOUNT_LOCKED", false,
                    $"{user.FailedLoginAttempts} ardıcıl uğursuz cəhddən sonra hesab {_security.LockoutMinutes} dəq bloklandı",
                    ctx.IpAddress, ctx.UserAgent, ct);

                return ServiceResult<AuthResponse>.Fail(
                    StatusCodes.Status423Locked,
                    $"Ardıcıl {_security.MaxFailedLoginAttempts} uğursuz giriş cəhdinə görə hesab {_security.LockoutMinutes} dəqiqəlik bloklandı.");
            }

            await db.SaveChangesAsync(ct);
            await auditService.LogAsync(
                user.Id, user.Email, "LOGIN_FAILED", false,
                $"Uğursuz cəhd ({user.FailedLoginAttempts}/{_security.MaxFailedLoginAttempts})",
                ctx.IpAddress, ctx.UserAgent, ct);

            return ServiceResult<AuthResponse>.Fail(StatusCodes.Status401Unauthorized, GenericInvalidCredentialsMessage);
        }

        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;
        user.LastLoginAtUtc = now;
        await db.SaveChangesAsync(ct);

        (string accessToken, DateTimeOffset expiresAt) = tokenService.CreateAccessToken(user);

        await auditService.LogAsync(
            user.Id, user.Email, "LOGIN_SUCCESS", true,
            "JWT token yaradıldı", ctx.IpAddress, ctx.UserAgent, ct);

        return ServiceResult<AuthResponse>.Ok(
            new AuthResponse(accessToken, "Bearer", expiresAt, ToProfile(user)));
    }

    public async Task<ServiceResult<MessageResponse>> ChangePasswordAsync(
        Guid userId,
        ChangePasswordRequest request,
        RequestContextInfo ctx,
        CancellationToken ct = default)
    {
        logger.LogInformation("ChangePassword attempt for UserId={UserId}: {@ChangePasswordRequest}", userId, request);

        User? user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
        {
            return ServiceResult<MessageResponse>.Fail(StatusCodes.Status401Unauthorized, "İstifadəçi tapılmadı.");
        }

        if (!passwordHasher.VerifyPassword(request.CurrentPassword, user.PasswordHash))
        {
            await auditService.LogAsync(
                user.Id, user.Email, "PASSWORD_CHANGE_FAILED", false,
                "Cari parol yanlışdır", ctx.IpAddress, ctx.UserAgent, ct);

            return ServiceResult<MessageResponse>.Fail(StatusCodes.Status400BadRequest, "Cari parol yanlışdır.");
        }

        if (passwordHasher.VerifyPassword(request.NewPassword, user.PasswordHash))
        {
            return ServiceResult<MessageResponse>.Fail(
                StatusCodes.Status400BadRequest,
                "Yeni parol cari parolla eyni ola bilməz.");
        }

        user.PasswordHash = passwordHasher.HashPassword(request.NewPassword);
        user.PasswordChangedAtUtc = DateTimeOffset.UtcNow;
        user.TokenVersion++; // Immediately invalidates all previously issued JWTs
        await db.SaveChangesAsync(ct);

        await auditService.LogAsync(
            user.Id, user.Email, "PASSWORD_CHANGED", true,
            "Parol yeniləndi və bütün köhnə sessiyalar ləğv edildi", ctx.IpAddress, ctx.UserAgent, ct);

        return ServiceResult<MessageResponse>.Ok(
            new MessageResponse("Parol uğurla dəyişdirildi. Təhlükəsizlik üçün yenidən daxil olun."));
    }

    public async Task<ServiceResult<MessageResponse>> ForgotPasswordAsync(
        ForgotPasswordRequest request,
        RequestContextInfo ctx,
        CancellationToken ct = default)
    {
        string normalizedEmail = NormalizeEmail(request.Email);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        logger.LogInformation("ForgotPassword attempt: {@ForgotPasswordRequest}", request);

        User? user = await db.Users.FirstOrDefaultAsync(u => u.Email == normalizedEmail, ct);
        if (user is null)
        {
            // Timing normalization + identical response prevents User Enumeration
            _ = tokenService.ComputeSha256Hex(tokenService.GenerateOpaqueResetToken());

            await auditService.LogAsync(
                null, normalizedEmail, "FORGOT_PASSWORD_NONEXISTENT", true,
                "Mövcud olmayan hesab üçün bərpa sorğusu (uniform cavab qaytarıldı)",
                ctx.IpAddress, ctx.UserAgent, ct);

            return ServiceResult<MessageResponse>.Ok(new MessageResponse(GenericForgotPasswordMessage));
        }

        // Revoke any previously unused reset tokens for this user
        List<PasswordResetToken> activeTokens = await db.PasswordResetTokens
            .Where(t => t.UserId == user.Id && !t.IsRevoked && t.UsedAtUtc == null && t.ExpiresAtUtc > now)
            .ToListAsync(ct);

        foreach (PasswordResetToken oldToken in activeTokens)
        {
            oldToken.IsRevoked = true;
        }

        string rawResetToken = tokenService.GenerateOpaqueResetToken();
        string tokenHash = tokenService.ComputeSha256Hex(rawResetToken);
        DateTimeOffset expiresAt = now.AddMinutes(_security.ResetTokenExpiryMinutes);

        db.PasswordResetTokens.Add(new PasswordResetToken
        {
            UserId = user.Id,
            TokenHash = tokenHash,
            CreatedAtUtc = now,
            ExpiresAtUtc = expiresAt,
            RequestIpAddress = ctx.IpAddress
        });

        await db.SaveChangesAsync(ct);

        await resetDelivery.SendResetTokenAsync(user.Email, rawResetToken, expiresAt, ct);

        await auditService.LogAsync(
            user.Id, user.Email, "FORGOT_PASSWORD_ISSUED", true,
            $"Birdəfəlik bərpa tokeni yaradıldı (etibarlılıq: {_security.ResetTokenExpiryMinutes} dəq)",
            ctx.IpAddress, ctx.UserAgent, ct);

        return ServiceResult<MessageResponse>.Ok(new MessageResponse(GenericForgotPasswordMessage));
    }

    public async Task<ServiceResult<MessageResponse>> ResetPasswordAsync(
        ResetPasswordRequest request,
        RequestContextInfo ctx,
        CancellationToken ct = default)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;

        logger.LogInformation("ResetPassword attempt: {@ResetPasswordRequest}", request);

        string incomingHash = tokenService.ComputeSha256Hex(request.Token.Trim());

        PasswordResetToken? resetToken = await db.PasswordResetTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == incomingHash, ct);

        if (resetToken is null || !resetToken.IsActive(now))
        {
            string reason = resetToken switch
            {
                null => "Token tapılmadı",
                { UsedAtUtc: not null } => "Token artıq istifadə olunub (replay cəhdi)",
                { IsRevoked: true } => "Token ləğv edilib",
                _ => "Tokenin vaxtı bitib"
            };

            await auditService.LogAsync(
                resetToken?.UserId, resetToken?.User.Email, "PASSWORD_RESET_FAILED", false,
                reason, ctx.IpAddress, ctx.UserAgent, ct);

            return ServiceResult<MessageResponse>.Fail(
                StatusCodes.Status400BadRequest,
                "Parol bərpa tokeni etibarsızdır, istifadə olunub və ya vaxtı bitib.");
        }

        // Single-use enforcement: mark UsedAtUtc immediately
        resetToken.UsedAtUtc = now;

        User user = resetToken.User;
        user.PasswordHash = passwordHasher.HashPassword(request.NewPassword);
        user.PasswordChangedAtUtc = now;
        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;
        user.TokenVersion++; // Invalidate any active JWTs after password reset

        await db.SaveChangesAsync(ct);

        await auditService.LogAsync(
            user.Id, user.Email, "PASSWORD_RESET_SUCCESS", true,
            "Parol birdəfəlik tokenlə bərpa edildi və token deaktivləşdirildi",
            ctx.IpAddress, ctx.UserAgent, ct);

        return ServiceResult<MessageResponse>.Ok(
            new MessageResponse("Parol uğurla bərpa edildi. İndi yeni parolunuzla daxil ola bilərsiniz."));
    }

    public async Task<ServiceResult<UserProfileResponse>> GetProfileAsync(Guid userId, CancellationToken ct = default)
    {
        User? user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
        {
            return ServiceResult<UserProfileResponse>.Fail(StatusCodes.Status404NotFound, "İstifadəçi tapılmadı.");
        }

        return ServiceResult<UserProfileResponse>.Ok(ToProfile(user));
    }

    public async Task<ServiceResult<MessageResponse>> LogoutAllSessionsAsync(
        Guid userId,
        RequestContextInfo ctx,
        CancellationToken ct = default)
    {
        User? user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
        {
            return ServiceResult<MessageResponse>.Fail(StatusCodes.Status401Unauthorized, "İstifadəçi tapılmadı.");
        }

        user.TokenVersion++;
        await db.SaveChangesAsync(ct);

        await auditService.LogAsync(
            user.Id, user.Email, "SESSIONS_REVOKED", true,
            "Bütün aktiv JWT sessiyaları ləğv edildi", ctx.IpAddress, ctx.UserAgent, ct);

        return ServiceResult<MessageResponse>.Ok(new MessageResponse("Bütün aktiv sessiyalar təhlükəsiz şəkildə sonlandırıldı."));
    }

    private static string NormalizeEmail(string email) => email.Trim().ToLowerInvariant();

    private static UserProfileResponse ToProfile(User user) => new(
        user.Id,
        user.FullName,
        user.Email,
        user.Role,
        user.CreatedAtUtc,
        user.LastLoginAtUtc,
        user.PasswordChangedAtUtc);
}
