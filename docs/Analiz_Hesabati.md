# SecureUserApi — Layihə Analizi və Təhlükəsizlik Hesabatı

**Tarix:** 2026-12-08
**Repo:** https://github.com/Eldar2107/security-user-api (branch: `main`)
**Mühit:** .NET 10.0.401, ASP.NET Core 10, PostgreSQL 18, Windows x64

---

## 1. Xülasə

`SecureUserApi` istifadəçi qeydiyyatı, JWT autentifikasiyası, parol dəyişdirmə və bərpa axınlarını
təhlükəsiz şəkildə həyata keçirən ASP.NET Core 10 Web API-sidir. Layihəyə həm server tərəfi
(EF Core + PostgreSQL), həm CSP-uyğun veb portal (`wwwroot/`), həm Swagger/OpenAPI sənədləşməsi,
həm də "Before/After" xUnit təhlükəsizlik testləri daxildir.

**Yekun vəziyyət:**

| Yoxlama | Nəticə |
|---|---|
| `dotnet build` | Uğurlu (xəta/xəbərdarlıq yoxdur) |
| `dotnet test` | **13/13 test keçdi** (0 uğursuz) |
| Veb portal `/` | `HTTP 200` |
| Swagger UI `/swagger` | `HTTP 200` |
| Dev-sandbox (lokal) | `HTTP 200` (boş qutu) |
| Təhlükəsizlik başlıqları | CSP, X-Frame-Options, X-Content-Type-Options aktiv |
| Log redaksiyası | Token/parol loglarda `[REDACTED]` |

---

## 2. Layihə Strukturu

```
src/SecureUserApi/
├─ Program.cs                    # Pipeline: Serilog, JWT, RateLimit, Swagger, headers
├─ Configuration/SecurityOptions.cs
├─ Controllers/                  # Auth, Users, Admin, DevSandbox
├─ Data/AppDbContext.cs          # EF Core (Users, AuditLogs, PasswordResetTokens)
├─ DTOs/                         # DataAnnotations + StrongPassword
├─ Entities/                     # User, AuditLog, PasswordResetToken
├─ Middleware/                   # GlobalExceptionHandler, SecurityHeaders
├─ Migrations/                   # InitialCreate (PostgreSQL)
├─ Security/                     # Argon2id, JWT, redaksiya, parol atributu
├─ Services/                     # AuthService, AuditService, reset delivery
└─ wwwroot/                      # index.html, app.js, styles.css (portal)

tests/SecureUserApi.Tests/       # Before/After təhlükəsizlik testləri
docs/                            # Word/PPT hesabat, DFD/ER diaqramları, screenshot-lar
```

---

## 3. Təhlükəsizlik Mexanizmləri (mövcud vəziyyət)

| Mexanizm | Tətbiq |
|---|---|
| Parol heşləməsi | Argon2id (m=19456 KB, t=2, p=1, 16-byte CSPRNG salt, `FixedTimeEquals`) |
| Brute Force | 5 ardıcıl səhv cəhddən sonra 15 dəq blok (`HTTP 423 Locked`) |
| Rate Limiting | `FixedWindowLimiter`: `auth-login`, `auth-register`, `auth-forgot` (`HTTP 429` + `Retry-After`) |
| Anti-User Enumeration | Eyni status/JSON cavabı + `VerifyDummy()` ilə timing normallaşdırması |
| Bərpa tokeni | 256-bit random token, DB-də yalnız SHA-256 hash, birdəfəlik (`UsedAtUtc`), 15 dəq TTL |
| JWT | HS256, ≥256-bit açar, `ClockSkew = Zero`, DB `TokenVersion` yoxlaması ilə ləğv |
| Hibrid autentifikasiya | Portal → `HttpOnly; SameSite=Strict` cookie; Swagger/API → `Bearer` header; cookie sorğuları üçün CSRF `X-Requested-With` yoxlaması |
| SQL Injection | 100% parametrləşdirilmiş EF Core LINQ |
| Log təhlükəsizliyi | Serilog destructuring policy → parol/token `[REDACTED]`, e-poçt maskalanır |
| Konfiqurasiya | Real secret-lər yalnız user-secrets/env; `appsettings.json`-da placeholder |
| Xəta emalı | RFC 7807 `ProblemDetails`, stack trace gizli |
| Başlıqlar | CSP, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `Cache-Control: no-store` |

---

## 4. Aşkar Edilmiş Problemlər və Düzəlişlər

### 4.1. Bərpa tokenlərinin veb səhifədə açıq göstərilməsi — Yüksək

- **Problem:** Development sandbox e-poçt qutusu (`/api/dev-sandbox/outbox`) yaradılan
  parol bərpa tokenini birbaşa `index.html` səhifəsində `<code>` içində çap edirdi. Token
  həmçinin `type="text"` input-da açıq görünürdü.
- **Düzəliş:**
  - `app.js`-ə `maskToken()` / `redactForDisplay()` əlavə edildi; tokenlər `abc123…xyzw`
    formasında maskalanır, tam dəyər heç vaxt DOM-a yazılmır.
  - Bərpa tokeni inputu `type="password"` edildi; "İstifadə et" düyməsi tokeni gizli
    sahəyə yazır.
- **Fayllar:** `wwwroot/app.js`, `wwwroot/index.html`

### 4.2. JWT-nin login cavabında səhifədə açıq görünməsi — Orta

- **Problem:** Uğurlu login-dən sonra `accessToken` bütün JSON cavabı ilə birlikdə
  `<pre>` blokunda ekrana yazılırdı.
- **Düzəliş:** Bütün API nəticələri render-dən əvvəl `redactForDisplay()` ilə keçir;
  `accessToken`/`token`/`resetToken` sahələri maskalanır.
- **Fayl:** `wwwroot/app.js` (`showResult`)

### 4.3. Dev-sandbox-ın mühitdən asılı olmaması — Orta

- **Problem:** Endpoint yalnız `EnableDevSandboxOutbox` konfiqurasiya bayrağına baxırdı.
  Səhv konfiqurasiya ilə Production-da token siyahısı əlçatan ola bilərdi.
- **Düzəliş:** `DevSandboxController` üç qat müdafiə ilə məhdudlaşdırıldı:
  1. `IWebHostEnvironment.IsDevelopment()`,
  2. `EnableDevSandboxOutbox == true`,
  3. sorğunun lokal (loopback) IP-dən gəlməsi.
  Şərtlərdən biri ödənməzsə → `404 Not Found`.
- **Fayl:** `Controllers/DevSandboxController.cs`
- **Test:** `DevSandboxOutbox_IsNotExposedOutsideDevelopment` (Production-da bayraq
  aktiv olsa belə `404` yoxlanılır).

### 4.4. Köhnəlmiş `.http` faylı — Aşağı

- **Problem:** `SecureUserApi.http` hələ şablon `GET /weatherforecast/` sorğusunu saxlayırdı.
- **Düzəliş:** Real `register`, `login`, `users/me` sorğuları ilə əvəz edildi.
- **Fayl:** `SecureUserApi.http`

### 4.5. Portal üçün hibrid HttpOnly cookie autentifikasiyası — Təkmilləşdirmə

- **Problem:** Portal JWT-ni `sessionStorage`-da saxlayırdı; XSS zamanı token oxuna bilərdi.
- **Düzəliş:** Login zamanı server `access_token` cookie-sini `HttpOnly; SameSite=Strict; Path=/`
  parametrləri ilə qoyur; JS tokeni ümumiyyətlə görmür. Swagger/CLI isə `Bearer` header ilə
  dəyişməz işləyir. Cookie ilə gələn dəyişiklik sorğuları üçün CSRF middleware
  `X-Requested-With: XMLHttpRequest` başlığını tələb edir (əks halda `403`).
- **Fayllar:** `Security/AuthCookie.cs`, `Middleware/CsrfProtectionMiddleware.cs`, `Program.cs`,
  `Controllers/AuthController.cs`, `wwwroot/app.js`
- **Test:** `Login_SetsHttpOnlyCookie_...`, `CookieAuthenticatedUnsafeRequest_RequiresCsrfHeader`

---

## 5. Gizli Məlumat (Secret) Yoxlaması

- `git grep` ilə JWT/parol nümunələri axtarıldı: kodda yalnız test dummy tokeni var
  (`eyJhbGci...SecretResetToken` — funksional deyil).
- `appsettings.json` yalnız placeholder-lər saxlayır (`SET_VIA_USER_SECRETS_...`, `CHANGE_ME`).
- Real `Jwt:Key` və connection string `dotnet user-secrets`-də saxlanılır (repo-ya daxil deyil).
- `bin/`, `obj/`, `logs/`, `.env` `.gitignore` ilə istisna edilib; heç biri izlənilmir.
- Serilog jurnalında token axtarışı: `eyJ` üçün 0 uyğunluq; token sətirləri `[REDACTED]`.

---

## 6. Test və İşə Salma Nəticələri

```
dotnet test
  Başarılı! - Başarısız: 0, Başarılı: 13, Toplam: 13
```

Test əhatəsi: brute force lockout, rate limiting, Argon2id duzlama, user enumeration,
birdəfəlik token + JWT ləğvi, log redaksiyası, SQL injection, RBAC, güclü parol validasiyası,
vaxtı keçmiş token, sandbox məhdudiyyəti, HttpOnly cookie autentifikasiyası və CSRF yoxlaması.

**Runtime smoke test** (Development, `http://localhost:5083`):
`/` → 200, `/swagger` → 200, `/app.js` maskalama funksiyası mövcud, `/api/dev-sandbox/outbox`
→ 200 (lokal), təhlükəsizlik başlıqları aktiv.

> **Qeyd:** Tam auth axınının canlı yoxlanması üçün PostgreSQL 18 servisi işlək olmalıdır.
> Hazırda `postgresql-x64-18` servisi dayanıb və başlatmaq administrasiya hüququ tələb edir.
> Auth axını avtomatlaşdırılmış testlərdə (in-memory DB) tam yoxlanılır.

---

## 7. Tövsiyələr

1. PostgreSQL servisini admin hüququ ilə işə salın və miqrasiyanı tətbiq edin:
   `dotnet ef database update`.
2. Production deployment-də `Jwt:Key` və DB parolunu unikal/uzun secret-lərlə verin;
   heç bir halda repoya yazmayın.
3. CI-a `dotnet test` və `dotnet list package --vulnerable --include-transitive` əlavə edin.
4. Public deployment zamanı yalnız HTTPS + HSTS istifadə edin (kod artıq dəstəkləyir).
5. Bərpa tokenlərinin real e-poçtla göndərilməsi üçün SMTP provayderi inteqrasiya edin
   (hazırda Development üçün simulyasiya edilmiş outbox istifadə olunur).
