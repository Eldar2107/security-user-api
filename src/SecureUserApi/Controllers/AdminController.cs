using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureUserApi.Data;
using SecureUserApi.DTOs;
using SecureUserApi.Entities;
using SecureUserApi.Services;

namespace SecureUserApi.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize(Roles = "Admin")]
[Produces("application/json")]
public sealed class AdminController(AppDbContext db, IAuditService auditService) : ControllerBase
{
    /// <summary>Bütün sistem üzrə son təhlükəsizlik audit jurnallarını görüntüləyir (yalnız Admin).</summary>
    [HttpGet("audit-logs")]
    [ProducesResponseType(typeof(IReadOnlyList<AuditLogResponse>), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    public async Task<IActionResult> GetAuditLogs([FromQuery] int take = 50, CancellationToken ct = default)
    {
        IReadOnlyList<AuditLogResponse> logs = await auditService.GetRecentAsync(take, ct);
        return Ok(logs);
    }

    /// <summary>Bloklanmış istifadəçi hesabının kilidini inzibati qaydada açır (yalnız Admin).</summary>
    [HttpPost("unlock/{userId:guid}")]
    [ProducesResponseType(typeof(MessageResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> UnlockUser(Guid userId, CancellationToken ct)
    {
        User? user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
        {
            return NotFound(new ProblemDetails { Detail = "İstifadəçi tapılmadı." });
        }

        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;
        await db.SaveChangesAsync(ct);

        await auditService.LogAsync(
            user.Id, user.Email, "ADMIN_UNLOCK", true,
            "Hesab bloklaması Admin tərəfindən açıldı",
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            Request.Headers.UserAgent.ToString(),
            ct);

        return Ok(new MessageResponse("İstifadəçi hesabının bloklaması uğurla açıldı."));
    }
}
