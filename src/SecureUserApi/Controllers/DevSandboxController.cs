using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using SecureUserApi.Configuration;
using SecureUserApi.Services;

namespace SecureUserApi.Controllers;

/// <summary>
/// Yalnız Development/Sandbox rejimində simulyasiya edilmiş e-poçt qutusunu göstərir.
/// Production mühitində tamamilə deaktivdir (404 qaytarır).
/// </summary>
[ApiController]
[Route("api/dev-sandbox")]
[AllowAnonymous]
public sealed class DevSandboxController(
    IPasswordResetDeliveryService deliveryService,
    IOptions<SecurityOptions> securityOptions) : ControllerBase
{
    [HttpGet("outbox")]
    public IActionResult GetOutbox([FromQuery] string? email = null)
    {
        if (!securityOptions.Value.EnableDevSandboxOutbox)
        {
            return NotFound();
        }

        if (!string.IsNullOrWhiteSpace(email))
        {
            SimulatedResetMessage? latest = deliveryService.GetLatestForEmail(email);
            return Ok(latest is null ? Array.Empty<SimulatedResetMessage>() : new[] { latest });
        }

        return Ok(deliveryService.GetAllMessages());
    }
}
