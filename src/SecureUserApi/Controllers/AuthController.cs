using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using SecureUserApi.DTOs;
using SecureUserApi.Security;
using SecureUserApi.Services;

namespace SecureUserApi.Controllers;

[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public sealed class AuthController(IAuthService authService) : ControllerBase
{
    /// <summary>Yeni istifadəçi hesabının təhlükəsiz qeydiyyatı (Argon2id parol heşləməsi).</summary>
    [HttpPost("register")]
    [AllowAnonymous]
    [EnableRateLimiting("auth-register")]
    [ProducesResponseType(typeof(UserProfileResponse), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Register([FromBody] RegisterRequest request, CancellationToken ct)
    {
        ServiceResult<UserProfileResponse> result = await authService.RegisterAsync(request, GetContextInfo(), ct);
        return ToActionResult(result);
    }

    /// <summary>Sistemə giriş (JWT token, Brute Force hesab bloklaması və Rate Limiting ilə).</summary>
    [HttpPost("login")]
    [AllowAnonymous]
    [EnableRateLimiting("auth-login")]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status423Locked)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status429TooManyRequests)]
    public async Task<IActionResult> Login([FromBody] LoginRequest request, CancellationToken ct)
    {
        ServiceResult<AuthResponse> result = await authService.LoginAsync(request, GetContextInfo(), ct);
        if (result.Success && result.Data is not null)
        {
            Response.Cookies.Append(
                AuthCookie.Name,
                result.Data.AccessToken,
                AuthCookie.CreateOptions(Request.IsHttps, result.Data.ExpiresAtUtc));
        }

        return ToActionResult(result);
    }

    /// <summary>Autentifikasiya olunmuş istifadəçinin parolunu dəyişdirməsi (bütün köhnə JWT-ləri ləğv edir).</summary>
    [HttpPost("change-password")]
    [Authorize]
    [ProducesResponseType(typeof(MessageResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> ChangePassword([FromBody] ChangePasswordRequest request, CancellationToken ct)
    {
        if (!TryGetUserId(out Guid userId))
        {
            return Unauthorized();
        }

        ServiceResult<MessageResponse> result = await authService.ChangePasswordAsync(userId, request, GetContextInfo(), ct);
        if (result.Success)
        {
            ClearAuthCookie();
        }

        return ToActionResult(result);
    }

    /// <summary>Parol bərpası sorğusu (User Enumeration-a qarşı vahid cavab və birdəfəlik token).</summary>
    [HttpPost("forgot-password")]
    [AllowAnonymous]
    [EnableRateLimiting("auth-forgot")]
    [ProducesResponseType(typeof(MessageResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status429TooManyRequests)]
    public async Task<IActionResult> ForgotPassword([FromBody] ForgotPasswordRequest request, CancellationToken ct)
    {
        ServiceResult<MessageResponse> result = await authService.ForgotPasswordAsync(request, GetContextInfo(), ct);
        return ToActionResult(result);
    }

    /// <summary>Birdəfəlik bərpa tokeni ilə parolun yenilənməsi.</summary>
    [HttpPost("reset-password")]
    [AllowAnonymous]
    [EnableRateLimiting("auth-forgot")]
    [ProducesResponseType(typeof(MessageResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> ResetPassword([FromBody] ResetPasswordRequest request, CancellationToken ct)
    {
        ServiceResult<MessageResponse> result = await authService.ResetPasswordAsync(request, GetContextInfo(), ct);
        if (result.Success)
        {
            ClearAuthCookie();
        }

        return ToActionResult(result);
    }

    /// <summary>Bütün aktiv JWT sessiyalarını ləğv edir.</summary>
    [HttpPost("logout-all")]
    [Authorize]
    [ProducesResponseType(typeof(MessageResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> LogoutAll(CancellationToken ct)
    {
        if (!TryGetUserId(out Guid userId))
        {
            return Unauthorized();
        }

        ServiceResult<MessageResponse> result = await authService.LogoutAllSessionsAsync(userId, GetContextInfo(), ct);
        if (result.Success)
        {
            ClearAuthCookie();
        }

        return ToActionResult(result);
    }

    private void ClearAuthCookie() =>
        Response.Cookies.Delete(AuthCookie.Name, AuthCookie.CreateOptions(Request.IsHttps));

    private bool TryGetUserId(out Guid userId)
    {
        string? raw = User.FindFirstValue(ClaimTypes.NameIdentifier);
        return Guid.TryParse(raw, out userId);
    }

    private RequestContextInfo GetContextInfo()
    {
        string? ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        string? ua = Request.Headers.UserAgent.ToString();
        return new RequestContextInfo(ip, ua);
    }

    private IActionResult ToActionResult<T>(ServiceResult<T> result)
    {
        if (result.Success)
        {
            return StatusCode(result.StatusCode, result.Data);
        }

        return Problem(
            statusCode: result.StatusCode,
            title: "Əməliyyat yerinə yetirilmədi",
            detail: result.ErrorMessage,
            instance: HttpContext.Request.Path);
    }
}
