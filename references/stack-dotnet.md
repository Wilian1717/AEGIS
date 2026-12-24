# ASP.NET Core: short notes

Short notes: read them together with the core rules in SKILL.md and the topic guides. Facts were checked on 2026-12-24 against learn.microsoft.com, dotnet.microsoft.com, and the dotnet GitHub sources.

- **Versions:** .NET 10 (LTS, 10.0.16) and .NET 11 (STS, 11.0.1), both patched 8 December 2026 and supported until 14 November 2028. .NET 8 and .NET 9 stopped getting fixes on 10 November 2026. LTS gets three years, STS two. `scripts/aegis_scan.py` reads `<TargetFramework>` in the `.csproj` and flags old targets (rules named `dotnet.*`).

## Who can do what

```csharp
builder.Services.AddAuthorization(o =>
    o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
```

- With the fallback policy every endpoint needs a login unless it says otherwise. "Apply `[AllowAnonymous]` to an endpoint that is intentionally public."
- Check ownership for each record (resource-based authorization with `IAuthorizationService`, or a query filtered by the user's ID), not only roles.
- Rate limits: `builder.Services.AddRateLimiter(...)`, `app.UseRateLimiter()`, and `.RequireRateLimiting("login")` on login and reset. The middleware "keeps its counters in memory in each app instance", so use the proxy or a shared store across servers.

## CSRF and CORS

- "MVC and Razor Pages validate tokens with built-in filters." Minimal APIs and Blazor need `app.UseAntiforgery()`. .NET 11 adds automatic CSRF protection middleware, on by default with `WebApplication.CreateBuilder`. `DisableAntiforgery()` and `[IgnoreAntiforgeryToken]` turn off both, so use them only for endpoints without cookie logins (token APIs, signed webhooks).
- CORS: "Specifying `AllowAnyOrigin` and `AllowCredentials` is an insecure configuration" (ASP.NET Core then returns an invalid CORS response). `SetIsOriginAllowed(_ => true)` with `AllowCredentials()` reflects every origin and does work, so it is worse: use `WithOrigins("https://your.site")`.

## Data and output

- EF Core: "`FromSql` and `FromSqlInterpolated` methods are safe against SQL injection". `FromSqlRaw` and `ExecuteSqlRaw` "can be vulnerable to SQL injection attacks" when you build the string. With ADO.NET and Dapper, pass parameters (`@id`, `new { id }`), never `$"..."` or `+`.
- Razor "automatically encodes all output sourced from variables". `Html.Raw`, `HtmlString`, and Blazor's `(MarkupString)` skip that; sanitize HTML first.
- Bind requests to DTOs with validation attributes, never straight to EF entities (overposting).
- `BinaryFormatter` was removed in .NET 9 ("We strongly recommend against using BinaryFormatter"). With Json.NET, `TypeNameHandling` "should be used with caution" with outside JSON; keep it `None`. Use System.Text.Json into fixed types.

## Configuration

- The Developer Exception Page turns on by itself in Development. Microsoft: "Don't enable the Developer Exception Page unless the app is running in the `Development` environment." Use `UseExceptionHandler` and `UseHsts` in production, with `UseHttpsRedirection`.
- Secrets: "Never store secrets in a configuration file such as `appsettings.json`". The Secret Manager is for development (it "doesn't encrypt the stored secrets"); production secrets come from environment variables or a key vault.
- TLS: never `ServerCertificateCustomValidationCallback = (...) => true` or `DangerousAcceptAnyServerCertificateValidator`.
- Add a CSP and the other headers in middleware or at the proxy (`assets/nginx/`).

## Danger patterns to search for

```
FromSqlRaw($"   ExecuteSqlRaw("..." +   new SqlCommand($"   CommandText = $"   Query<T>($"SELECT
Html.Raw(   new HtmlString(   (MarkupString)
[IgnoreAntiforgeryToken]   DisableAntiforgery()   [AllowAnonymous]   (meant to be public?)
SetIsOriginAllowed(_ => true) + AllowCredentials()   AllowAnyOrigin()
UseDeveloperExceptionPage()   (outside IsDevelopment?)   Password= in appsettings.json
BinaryFormatter   TypeNameHandling.All   => true (certificate callbacks)
<TargetFramework>net8.0   net9.0   (out of support)
```
