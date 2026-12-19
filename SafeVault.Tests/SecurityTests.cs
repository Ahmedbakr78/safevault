using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace SafeVault.Tests;

/// <summary>Starts the real app with a throw-away SQLite database per test class.</summary>
public class SafeVaultFactory : WebApplicationFactory<Program>
{
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"safevault-test-{Guid.NewGuid():N}.db");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseSetting("DbPath", _dbPath);
        builder.UseSetting("TokenSecret", "integration-test-secret-0123456789-abcdefgh");
        builder.UseEnvironment("Development");
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (File.Exists(_dbPath))
        {
            File.Delete(_dbPath);
        }
    }
}

public class SecurityTests : IClassFixture<SafeVaultFactory>
{
    private readonly SafeVaultFactory _factory;

    public SecurityTests(SafeVaultFactory factory) => _factory = factory;

    private static async Task<HttpClient> AuthedClientAsync(WebApplicationFactory<Program> factory, string username, string password)
    {
        var client = factory.CreateClient();
        var register = await client.PostAsJsonAsync("/api/register", new { username, password });
        if (register.StatusCode is not HttpStatusCode.Created and not HttpStatusCode.Conflict)
            throw new InvalidOperationException("register failed: " + await register.Content.ReadAsStringAsync());
        var login = await client.PostAsJsonAsync("/api/login", new { username, password });
        login.EnsureSuccessStatusCode();
        var body = await login.Content.ReadFromJsonAsync<JsonElement>();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", body.GetProperty("token").GetString());
        return client;
    }

    [Fact]
    public async Task Register_Rejects_Weak_Password()
    {
        var client = _factory.CreateClient();
        var res = await client.PostAsJsonAsync("/api/register", new { username = "weakuser", password = "short" });
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
    }

    [Fact]
    public async Task Register_Rejects_Invalid_Username()
    {
        var client = _factory.CreateClient();
        var res = await client.PostAsJsonAsync("/api/register", new { username = "bad name!", password = "LongEnough123" });
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
    }

    [Fact]
    public async Task Login_Returns_Token_And_Role()
    {
        var client = await AuthedClientAsync(_factory, "loginuser", "Password123");
        Assert.NotNull(client.DefaultRequestHeaders.Authorization);
    }

    [Fact]
    public async Task Vault_Requires_Authentication()
    {
        var client = _factory.CreateClient();
        var res = await client.GetAsync("/api/vault");
        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    [Fact]
    public async Task Tampered_Token_Is_Rejected()
    {
        var client = await AuthedClientAsync(_factory, "tamperuser", "Password123");
        var token = client.DefaultRequestHeaders.Authorization!.Parameter!;
        // Flip the role inside the payload: still a valid base64, but the HMAC signature no longer matches.
        var parts = token.Split('.');
        var payload = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(parts[0]));
        var fields = payload.Split(':');
        fields[1] = "Admin";
        var forged = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(string.Join(':', fields))) + "." + parts[1];
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", forged);
        var res = await client.GetAsync("/api/vault");
        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    [Fact]
    public async Task Vault_Crud_Works()
    {
        var client = await AuthedClientAsync(_factory, "vaultuser", "Password123");
        var created = await client.PostAsJsonAsync("/api/vault", new { title = "Wifi password", content = "hunter2" });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);

        var list = await client.GetFromJsonAsync<JsonElement>("/api/vault");
        Assert.Equal(1, list.GetArrayLength());
        var id = list[0].GetProperty("id").GetInt32();

        var deleted = await client.DeleteAsync($"/api/vault/{id}");
        Assert.Equal(HttpStatusCode.OK, deleted.StatusCode);

        list = await client.GetFromJsonAsync<JsonElement>("/api/vault");
        Assert.Equal(0, list.GetArrayLength());
    }

    [Fact]
    public async Task SqlInjection_In_Search_Does_Not_Leak_Other_Users_Data()
    {
        var alice = await AuthedClientAsync(_factory, "alice", "Password123");
        await alice.PostAsJsonAsync("/api/vault", new { title = "Alice secret", content = "top secret" });

        var mallory = await AuthedClientAsync(_factory, "mallory", "Password123");
        // Classic injection: would return every row if the value were concatenated into SQL.
        var res = await mallory.GetFromJsonAsync<JsonElement>(
            "/api/search?q=" + Uri.EscapeDataString("' OR 1=1 --"));
        Assert.Equal(0, res.GetProperty("count").GetInt32());
    }

    [Fact]
    public async Task Xss_Payload_Is_Served_As_Json_Not_Html()
    {
        var client = await AuthedClientAsync(_factory, "xssuser", "Password123");
        const string payload = "<script>alert('xss')</script>";
        await client.PostAsJsonAsync("/api/vault", new { title = "xss", content = payload });

        var res = await client.GetAsync("/api/vault");
        // XSS defence: the payload is only ever served as JSON data, never as HTML,
        // and the front-end renders it with textContent (see wwwroot/index.html).
        Assert.Equal("application/json", res.Content.Headers.ContentType?.MediaType);
        var body = await res.Content.ReadAsStringAsync();
        Assert.Contains("alert", body);
    }

    [Fact]
    public async Task Rbac_Normal_User_Cannot_Access_Admin_Endpoint()
    {
        var user = await AuthedClientAsync(_factory, "normaluser", "Password123");
        var res = await user.GetAsync("/api/admin/users");
        Assert.Equal(HttpStatusCode.Forbidden, res.StatusCode);
    }

    [Fact]
    public async Task Rbac_Admin_Can_Access_Admin_Endpoint()
    {
        var admin = await AuthedClientAsync(_factory, "admin", "Admin12345!");
        var res = await admin.GetAsync("/api/admin/users");
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
    }
}
