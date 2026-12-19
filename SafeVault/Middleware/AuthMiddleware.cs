using SafeVault.Data;
using SafeVault.Services;

namespace SafeVault.Middleware;

/// <summary>Resolves the bearer token into HttpContext.Items["User"].</summary>
public class AuthMiddleware
{
    private readonly RequestDelegate _next;

    public AuthMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext context, AppDbContext db, TokenService tokens)
    {
        var header = context.Request.Headers.Authorization.ToString();
        if (header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            var result = tokens.Validate(header["Bearer ".Length..]);
            if (result is (int userId, string role))
            {
                var user = db.Users.FirstOrDefault(u => u.Id == userId);
                if (user is not null && user.Role == role)
                {
                    context.Items["User"] = user;
                }
            }
        }
        await _next(context);
    }
}
