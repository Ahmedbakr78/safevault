using System.Security.Cryptography;
using System.Text;

namespace SafeVault.Services;

/// <summary>
/// Minimal HMAC-signed bearer tokens: payload "userId:role:expiry" + HMAC-SHA256 signature.
/// Signed tokens cannot be tampered with (the signature check fails on any change).
/// </summary>
public class TokenService
{
    private readonly byte[] _key;

    public TokenService(IConfiguration config)
    {
        var secret = config["TokenSecret"] ?? "dev-only-secret-change-me-in-production-0123456789";
        _key = Encoding.UTF8.GetBytes(secret);
    }

    public string Create(int userId, string role, TimeSpan lifetime)
    {
        var expiry = DateTimeOffset.UtcNow.Add(lifetime).ToUnixTimeSeconds();
        var payload = $"{userId}:{role}:{expiry}";
        var payloadB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(payload));
        var signature = Sign(payloadB64);
        return $"{payloadB64}.{signature}";
    }

    public (int UserId, string Role)? Validate(string token)
    {
        var parts = token.Split('.');
        if (parts.Length != 2)
        {
            return null;
        }
        var expected = Sign(parts[0]);
        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(parts[1])))
        {
            return null;
        }
        var payload = Encoding.UTF8.GetString(Convert.FromBase64String(parts[0]));
        var fields = payload.Split(':');
        if (fields.Length != 3 || !int.TryParse(fields[0], out var userId))
        {
            return null;
        }
        if (long.TryParse(fields[2], out var expiry) && DateTimeOffset.UtcNow.ToUnixTimeSeconds() > expiry)
        {
            return null; // expired
        }
        return (userId, fields[1]);
    }

    private string Sign(string payloadB64)
    {
        using var hmac = new HMACSHA256(_key);
        return Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(payloadB64)));
    }
}
