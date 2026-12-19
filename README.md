# SafeVault

A secure ASP.NET Core (.NET 8) vault application built for the **Security and
Authentication** project: input validation, SQL-injection prevention,
authentication, role-based access control (RBAC), XSS-safe output and an
automated security test suite.

## Features

- **Authentication**: register/login with PBKDF2-HMAC-SHA256 password hashing
  (100k iterations, per-user salt, constant-time comparison) and HMAC-signed
  bearer tokens with expiry.
- **Authorization / RBAC**: `User` and `Admin` roles. `/api/admin/users` is
  Admin-only (403 for normal users); the vault is per-owner (admins can see all).
- **Input validation**: username regex `^[a-zA-Z0-9_]{3,30}$`, minimum password
  length, title/content length limits via DataAnnotations.
- **SQL injection prevention**: all queries go through EF Core parameterisation;
  the search endpoint uses `FromSqlInterpolated` (parameterised) and never string
  concatenation.
- **XSS prevention**: the API only returns JSON, and the front-end renders all
  server data with `textContent` (never `innerHTML`).
- **Data layer**: EF Core + SQLite (swap the provider for SQL Server/MySQL in one line).

## API

| Method | Route | Access | Purpose |
| --- | --- | --- | --- |
| POST | `/api/register` | public | create an account (validated) |
| POST | `/api/login` | public | returns a signed token |
| GET | `/api/vault` | authenticated | list your items |
| POST | `/api/vault` | authenticated | add an item |
| DELETE | `/api/vault/{id}` | authenticated | delete your item |
| GET | `/api/search?q=` | authenticated | parameterised search |
| GET | `/api/admin/users` | Admin only | list all users |

## Run

```bash
dotnet run --project SafeVault --urls http://127.0.0.1:5000
```

Open http://127.0.0.1:5000 - demo admin account: `admin / Admin12345!`.

## Tests

```bash
dotnet test
```

10 security tests (xUnit + WebApplicationFactory against the real app):
weak password rejected, invalid username rejected, login issues a token,
vault requires auth, tampered token rejected, vault CRUD, SQL injection in
search does not leak other users' rows, XSS payload only served as JSON,
RBAC 403 for users and 200 for admins. **Result: 10/10 passing.**

## Vulnerabilities identified, fixes applied, and how Copilot assisted

1. **SQL injection** (search endpoint): the risky pattern is concatenating the
   query into SQL. Fix: EF Core parameterisation (`FromSqlInterpolated`).
   Copilot helped draft the parameterised query and a regression test sending
   `' OR 1=1 --`, which now returns 0 rows.
2. **XSS**: the API could serve attacker HTML. Fix: JSON-only responses and a
   front-end that uses `textContent`. Copilot suggested the safe rendering
   helper and the test asserting the `application/json` content type.
3. **Broken RBAC**: `Results.Forbid()` threw a 500 because no auth scheme was
   registered. Copilot's suggestion led to returning an explicit 403 JSON
   response. The RBAC tests (user -> 403, admin -> 200) now pass.
4. **Token tampering**: tokens are HMAC-signed; a test flips the role in the
   payload and confirms the request is rejected with 401.
5. **User enumeration**: login returns the same error for unknown user and
   wrong password.

## Structure

```
SafeVault/
  Program.cs              # endpoints, auth middleware wiring, seeding
  Data/AppDbContext.cs    # EF Core context with a unique username index
  Models/Models.cs        # User, VaultItem, AuthInput, VaultInput (validation)
  Services/PasswordHasher.cs
  Services/TokenService.cs
  Middleware/AuthMiddleware.cs
  wwwroot/index.html      # XSS-safe front-end
SafeVault.Tests/SecurityTests.cs
```
