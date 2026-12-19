using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Middleware;
using SafeVault.Models;
using SafeVault.Services;

var builder = WebApplication.CreateBuilder(args);

var dbPath = builder.Configuration["DbPath"]
             ?? Path.Combine(builder.Environment.ContentRootPath, "safevault.db");
builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlite($"Data Source={dbPath}"));
builder.Services.AddSingleton<TokenService>();
builder.Services.AddResponseCompression();

var app = builder.Build();

app.UseResponseCompression();
app.UseDefaultFiles();
app.UseStaticFiles();
app.UseMiddleware<AuthMiddleware>();

// Create the database and seed an admin account on first run.
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    db.Database.EnsureCreated();
    if (!db.Users.Any(u => u.Username == "admin"))
    {
        var (hash, salt) = PasswordHasher.Hash("Admin12345!");
        db.Users.Add(new User { Username = "admin", PasswordHash = hash, Salt = salt, Role = "Admin" });
        db.SaveChanges();
    }
}

static User? CurrentUser(HttpContext http) => http.Items["User"] as User;

var api = app.MapGroup("/api");

// ---------- Authentication ----------

api.MapPost("/register", (AuthInput input, AppDbContext db) =>
{
    var errors = input.Validate();
    if (errors.Count > 0)
    {
        return Results.BadRequest(new { error = string.Join(" ", errors) });
    }
    if (db.Users.Any(u => u.Username == input.Username))
    {
        return Results.Conflict(new { error = "That username is already taken." });
    }
    var (hash, salt) = PasswordHasher.Hash(input.Password);
    var user = new User { Username = input.Username, PasswordHash = hash, Salt = salt, Role = "User" };
    db.Users.Add(user);
    db.SaveChanges();
    return Results.Created("/api/login", new { user.Id, user.Username, user.Role });
});

api.MapPost("/login", (AuthInput input, AppDbContext db, TokenService tokens) =>
{
    var user = db.Users.FirstOrDefault(u => u.Username == input.Username);
    // The same generic error for unknown user and bad password avoids user enumeration.
    if (user is null || !PasswordHasher.Verify(input.Password, user.PasswordHash, user.Salt))
    {
        return Results.Unauthorized();
    }
    var token = tokens.Create(user.Id, user.Role, TimeSpan.FromHours(2));
    return Results.Ok(new { token, user.Username, user.Role });
});

// ---------- Vault (authenticated) ----------

api.MapGet("/vault", (HttpContext http, AppDbContext db) =>
{
    if (CurrentUser(http) is not User user)
    {
        return Results.Unauthorized();
    }
    var items = db.VaultItems
        .Where(v => user.Role == "Admin" || v.OwnerId == user.Id)
        .OrderByDescending(v => v.CreatedAt)
        .Select(v => new { v.Id, v.Title, v.Content, v.CreatedAt })
        .ToList();
    return Results.Ok(items);
});

api.MapPost("/vault", (VaultInput input, HttpContext http, AppDbContext db) =>
{
    if (CurrentUser(http) is not User user)
    {
        return Results.Unauthorized();
    }
    var errors = input.Validate();
    if (errors.Count > 0)
    {
        return Results.BadRequest(new { error = string.Join(" ", errors) });
    }
    var item = new VaultItem { OwnerId = user.Id, Title = input.Title, Content = input.Content };
    db.VaultItems.Add(item);
    db.SaveChanges();
    return Results.Created($"/api/vault/{item.Id}", new { item.Id, item.Title, item.Content });
});

api.MapDelete("/vault/{id:int}", (int id, HttpContext http, AppDbContext db) =>
{
    if (CurrentUser(http) is not User user)
    {
        return Results.Unauthorized();
    }
    var item = db.VaultItems.FirstOrDefault(v => v.Id == id && (user.Role == "Admin" || v.OwnerId == user.Id));
    if (item is null)
    {
        return Results.NotFound(new { error = "Item not found." });
    }
    db.VaultItems.Remove(item);
    db.SaveChanges();
    return Results.Ok(new { deleted = id });
});

// ---------- Search (SQL injection safe) ----------

api.MapGet("/search", (string q, HttpContext http, AppDbContext db) =>
{
    if (CurrentUser(http) is not User user)
    {
        return Results.Unauthorized();
    }
    // SAFE: FromSqlInterpolated sends q as a SQL parameter. Concatenating q into
    // the SQL string (e.g. "... LIKE '%" + q + "%'") would be injectable.
    var items = db.VaultItems
        .FromSqlInterpolated($"SELECT * FROM VaultItems WHERE OwnerId = {user.Id} AND Title LIKE '%' || {q} || '%'")
        .Select(v => new { v.Id, v.Title, v.Content })
        .ToList();
    return Results.Ok(new { query = q, count = items.Count, items });
});

// ---------- Admin (RBAC) ----------

api.MapGet("/admin/users", (HttpContext http, AppDbContext db) =>
{
    if (CurrentUser(http) is not User user)
    {
        return Results.Unauthorized();
    }
    if (user.Role != "Admin")
    {
        return Results.Json(new { error = "Forbidden: the Admin role is required." },
            statusCode: StatusCodes.Status403Forbidden);
    }
    var users = db.Users.Select(u => new { u.Id, u.Username, u.Role }).ToList();
    return Results.Ok(users);
});

app.Run();

// Exposes the entry point to the integration tests.
public partial class Program { }
