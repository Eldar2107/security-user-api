using System.ComponentModel.DataAnnotations;
using SecureUserApi.Security;

namespace SecureUserApi.DTOs;

public sealed record RegisterRequest
{
    [Required(ErrorMessage = "Ad və soyad tələb olunur.")]
    [StringLength(100, MinimumLength = 2, ErrorMessage = "Ad və soyad 2-100 simvol arası olmalıdır.")]
    public string FullName { get; init; } = string.Empty;

    [Required(ErrorMessage = "E-poçt ünvanı tələb olunur.")]
    [EmailAddress(ErrorMessage = "Düzgün e-poçt ünvanı daxil edin.")]
    [StringLength(255)]
    public string Email { get; init; } = string.Empty;

    [Required(ErrorMessage = "Parol tələb olunur.")]
    [StrongPassword]
    public string Password { get; init; } = string.Empty;
}

public sealed record LoginRequest
{
    [Required(ErrorMessage = "E-poçt ünvanı tələb olunur.")]
    [EmailAddress(ErrorMessage = "Düzgün e-poçt ünvanı daxil edin.")]
    [StringLength(255)]
    public string Email { get; init; } = string.Empty;

    [Required(ErrorMessage = "Parol tələb olunur.")]
    [StringLength(128, MinimumLength = 1)]
    public string Password { get; init; } = string.Empty;
}

public sealed record ChangePasswordRequest
{
    [Required(ErrorMessage = "Cari parol tələb olunur.")]
    [StringLength(128, MinimumLength = 1)]
    public string CurrentPassword { get; init; } = string.Empty;

    [Required(ErrorMessage = "Yeni parol tələb olunur.")]
    [StrongPassword]
    public string NewPassword { get; init; } = string.Empty;
}

public sealed record ForgotPasswordRequest
{
    [Required(ErrorMessage = "E-poçt ünvanı tələb olunur.")]
    [EmailAddress(ErrorMessage = "Düzgün e-poçt ünvanı daxil edin.")]
    [StringLength(255)]
    public string Email { get; init; } = string.Empty;
}

public sealed record ResetPasswordRequest
{
    [Required(ErrorMessage = "Bərpa tokeni tələb olunur.")]
    [StringLength(256, MinimumLength = 16)]
    public string Token { get; init; } = string.Empty;

    [Required(ErrorMessage = "Yeni parol tələb olunur.")]
    [StrongPassword]
    public string NewPassword { get; init; } = string.Empty;
}

public sealed record AuthResponse(
    string AccessToken,
    string TokenType,
    DateTimeOffset ExpiresAtUtc,
    UserProfileResponse User);

public sealed record MessageResponse(string Message);
