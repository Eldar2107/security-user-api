using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SecureUserApi.DTOs;
using SecureUserApi.Services;

namespace SecureUserApi.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
[Produces("application/json")]
public sealed class UsersController(IAuthService authService, IAuditService auditService) : ControllerBase
{
    /// <summary>Cari autentifikasiya olunmuş istifadəçinin profil məlumatlarını qaytarır.</summary>
    [HttpGet("me")]
    [ProducesResponseType(typeof(UserProfileResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> GetProfile(CancellationToken ct)
    {
        if (!TryGetUserId(out Guid userId))
        {
            return Unauthorized();
        }

        ServiceResult<UserProfileResponse> result = await authService.GetProfileAsync(userId, ct);
        return result.Success
            ? Ok(result.Data)
            : Problem(statusCode: result.StatusCode, detail: result.ErrorMessage);
    }

    /// <summary>Cari istifadəçinin son təhlükəsizlik audit jurnallarını qaytarır.</summary>
    [HttpGet("me/audit-logs")]
    [ProducesResponseType(typeof(IReadOnlyList<AuditLogResponse>), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> GetMyAuditLogs([FromQuery] int take = 20, CancellationToken ct = default)
    {
        if (!TryGetUserId(out Guid userId))
        {
            return Unauthorized();
        }

        IReadOnlyList<AuditLogResponse> logs = await auditService.GetForUserAsync(userId, take, ct);
        return Ok(logs);
    }

    private bool TryGetUserId(out Guid userId)
    {
        string? raw = User.FindFirstValue(ClaimTypes.NameIdentifier);
        return Guid.TryParse(raw, out userId);
    }
}
