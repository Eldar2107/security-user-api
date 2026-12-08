# Təhlükəsiz İstifadəçi Hesablarının İdarə Edilməsi API-si (`SecureUserApi`)

C#, **ASP.NET Core 10 Web API**, **PostgreSQL 18** və **Entity Framework Core** əsasında hazırlanmış müəssisə səviyyəli təhlükəsiz istifadəçi qeydiyyatı, autentifikasiyası, parol dəyişdirmə və parol bərpası sistemi. Layihəyə həm **Swagger/OpenAPI** sənədləşməsi, həm **CSP-uyğun Veb Portal (`wwwroot/`)**, həm də **Before/After** avtomatlaşdırılmış təhlükəsizlik testləri daxildir.

---

## Mündəricat
- [Problemin Təsviri](#problemin-təsviri)
- [Təhlükəsizlik Mexanizmləri](#təhlükəsizlik-mexanizmləri)
- [Memarlıq və DFD Diaqramları](#memarlıq-və-dfd-diaqramları)
- [STRIDE Təhlükə Analizi](#stride-təhlükə-analizi)
- [Quraşdırma və İşə Salma Qaydaları](#quraşdırma-və-işə-salma-qaydaları)
- [API Endpointləri](#api-endpointləri)
- [Before / After Təhlükəsizlik Testləri və Asılılıq Auditi](#before--after-təhlükəsizlik-testləri-və-asılılıq-auditi)
- [Sənədlər (Word & PowerPoint) və Ekran Görüntüləri](#sənədlər-word--powerpoint-və-ekran-görüntüləri)

---

## Problemin Təsviri

Müəssisədə istifadəçi qeydiyyatı, sistemə giriş, parol dəyişdirmə və parol bərpası zamanı məhdudiyyətsiz giriş cəhdləri (**Brute Force**), parolların zəif saxlanılması, **User Enumeration**, parol bərpa tokenlərinin sui-istifadəsi, **SQL Injection** və məxfi məlumatların loglara düşməsi kimi risklər hesabların ələ keçirilməsinə (**Account Takeover**) səbəb ola bilər.

**Praktiki nümunə tələbləri:**
1. Ardıcıl **5 uğursuz giriş cəhdindən** sonra hesab **15 dəqiqəlik** müvəqqəti bloklanır (`HTTP 423 Locked`).
2. Parol bərpa tokeni **15 dəqiqə** ərzində **yalnız 1 dəfə** istifadə edilə bilər (DB-də yalnız SHA-256 hash saxlanılır).
3. Mövcud olmayan hesab üçün `/forgot-password` və `/login` cavabları hesabın mövcudluğunu ifşa etmir (**Anti-User Enumeration**).

---

## Təhlükəsizlik Mexanizmləri

| Mexanizm | Tətbiq Detalı |
|---|---|
| **Brute Force & Account Lockout** | Ardıcıl 5 səhv cəhddən sonra `LockoutEndUtc = +15 dəq` (`HTTP 423 Locked`). Uğurlu girişdə sayğac sıfırlanır. |
| **Rate Limiting** | ASP.NET Core `FixedWindowLimiter` (`auth-login`, `auth-forgot`, `auth-register` siyasətləri; limit aşımında `HTTP 429` + `Retry-After`). |
| **Təhlükəsiz Parol Heşləmə** | **Argon2id** (`m=19456 KB`, `t=2`, `p=1`, unikal 16-byte CSPRNG salt, `CryptographicOperations.FixedTimeEquals`). |
| **Anti-User Enumeration** | Eyni HTTP status/JSON mesajları + mövcud olmayan istifadəçi üçün `VerifyDummy()` ilə timing attack normallaşdırması. |
| **Birdəfəlik Bərpa Tokenləri** | 256-bit `RandomNumberGenerator` tokeni, DB-də yalnız SHA-256 `TokenHash`, `UsedAtUtc` kilidi, yeni sorğuda köhnə tokenlərin `IsRevoked = true` edilməsi. |
| **JWT & Sessiya Ləğvi** | HS256 (≥256-bit key), `ClockSkew = TimeSpan.Zero`, `OnTokenValidated`-də DB `TokenVersion` yoxlaması. Portal üçün JWT **HttpOnly cookie** kimi saxlanılır (JS oxuya bilmir), Swagger/API müştəriləri `Bearer` header ilə işləyir. |
| **CSRF Müdafiəsi** | Cookie ilə autentifikasiya olunan dəyişiklik sorğularında `SameSite=Strict` + `X-Requested-With` başlıq yoxlaması (`HTTP 403`); Bearer header ilə gələn API müştəriləri təsirlənmir. |
| **Log Redaction** | Serilog `SensitiveDataDestructuringPolicy` — `Password`, `NewPassword`, `Token` sahələri `[REDACTED]`, e-poçtlar maskalanmış (`el***@...`). |
| **SQL Injection Müdafiəsi** | 100% EF Core parametrləşdirilmiş LINQ sorğuları. |
| **Giriş Validasiyası & DTO** | `DataAnnotations` + `StrongPasswordAttribute` (≥10 simvol, A-Z, a-z, 0-9, xüsusi simvol); DTO-da client `Role` injection bloklanır. |
| **Token İfşasının Qarşısı** | JWT və bərpa tokenləri veb səhifədə açıq göstərilmir (`app.js` maskalayır). Portal autentifikasiyası HttpOnly cookie ilə aparılır — JavaScript JWT-ni oxuya bilmir; Swagger isə `Bearer` ilə test üçün istifadə olunur. Dev-sandbox qutusu yalnız `Development` + lokal (loopback) sorğular üçün əlçatandır, digər hallarda `404`. |
| **Təhlükəsiz Xəta Emalı** | `GlobalExceptionHandler` (`RFC 7807 ProblemDetails` — stack trace gizlidir). |
| **Məxfi Konfiqurasiya & HTTPS** | DB ConnectionString və `Jwt:Key` yalnız `dotnet user-secrets` / env dəyişənlərində saxlanılır; Production-da HSTS + HTTPS Redirection + CSP/X-Frame-Options başlıqları aktivdir. |

---

## Memarlıq və DFD Diaqramları

| DFD Level 0 (Kontekst) | DFD Level 1 (Detallı Axın) |
|---|---|
| ![DFD Level 0](docs/diagrams/dfd_level0.png) | ![DFD Level 1](docs/diagrams/dfd_level1.png) |

| Defense-in-Depth Pipeline | PostgreSQL ER Diaqramı |
|---|---|
| ![Architecture](docs/diagrams/security_architecture.png) | ![ER Diagram](docs/diagrams/er_diagram.png) |

---

## STRIDE Təhlükə Analizi

- **S — Spoofing:** Brute Force & saxta JWT -> 5-cəhd Lockout (`423`), Argon2id, HS256 + DB `TokenVersion`.
- **T — Tampering:** SQL Injection & Mass Assignment -> EF Core parametrləşdirmə, DTO ayrılığı, SHA-256 `TokenHash`.
- **R — Repudiation:** İzlənməyən əməliyyatlar -> PostgreSQL `audit_logs` cədvəli + Serilog struktur jurnallaşdırma.
- **I — Information Disclosure:** User Enumeration, logda parol, stack trace -> Uniform cavab + timing normallaşdırma, `[REDACTED]`, `ProblemDetails`, `user-secrets`.
- **D — Denial of Service:** Login/Forgot sorğu seli -> `FixedWindowRateLimiter` (`HTTP 429`).
- **E — Elevation of Privilege:** Adi istifadəçinin Admin endpointinə girişi -> `[Authorize(Roles = "Admin")]` (`HTTP 403`).

---

## Quraşdırma və İşə Salma Qaydaları

### Tələblər
- [.NET 10 SDK](https://dotnet.microsoft.com/download)
- [PostgreSQL 16/18](https://www.postgresql.org/download/)

### 1. Repozitoriyanı klonlayın
```bash
git clone https://github.com/Eldar2107/security-user-api.git
cd security-user-api
```

### 2. PostgreSQL bazasını yaradın
```sql
CREATE DATABASE secure_user_db;
```

### 3. Məxfi konfiqurasiyaları (`dotnet user-secrets`) təyin edin
Heç vaxt real parol və ya JWT açarını `appsettings.json` faylına yazmayın:
```bash
dotnet user-secrets init --project src/SecureUserApi/SecureUserApi.csproj
dotnet user-secrets set "ConnectionStrings:DefaultConnection" "Host=localhost;Port=5432;Database=secure_user_db;Username=postgres;Password=YOUR_POSTGRES_PASSWORD" --project src/SecureUserApi/SecureUserApi.csproj
dotnet user-secrets set "Jwt:Key" "YOUR_RANDOM_AT_LEAST_32_CHARS_SECRET_KEY_HERE" --project src/SecureUserApi/SecureUserApi.csproj
```

### 4. EF Core miqrasiyasını tətbiq edin
```bash
dotnet tool restore
dotnet ef database update --project src/SecureUserApi/SecureUserApi.csproj --startup-project src/SecureUserApi/SecureUserApi.csproj
```

### 5. API və Veb Portalı işə salın
```bash
dotnet run --project src/SecureUserApi/SecureUserApi.csproj --launch-profile https
```
Açılan ünvanlar:
- **Veb Portal (Frontend):** `http://localhost:5083/` (və ya `https://localhost:7225/`)
- **Swagger / OpenAPI:** `http://localhost:5083/swagger`

---

## API Endpointləri

| Metod | Yol | Autentifikasiya | Təsvir |
|---|---|---|---|
| `POST` | `/api/auth/register` | İcazəli | Yeni istifadəçi qeydiyyatı (`User` rolu, Argon2id) |
| `POST` | `/api/auth/login` | İcazəli | Sistemə giriş, JWT token, 5-cəhd Lockout (`423`), Rate Limit (`429`) |
| `POST` | `/api/auth/change-password` | JWT (`Bearer`) | Cari parolu dəyişir və bütün köhnə JWT-ləri ləğv edir |
| `POST` | `/api/auth/forgot-password` | İcazəli | Anti-User Enumeration uniform `200 OK`, birdəfəlik token yaradır |
| `POST` | `/api/auth/reset-password` | İcazəli | Birdəfəlik tokenlə parol bərpası (`UsedAtUtc` kilidi) |
| `POST` | `/api/auth/logout-all` | JWT (`Bearer`) | `TokenVersion++` ilə bütün aktiv sessiyaları sonlandırır |
| `GET` | `/api/users/me` | JWT (`Bearer`) | Cari istifadəçi profilini qaytarır |
| `GET` | `/api/users/me/audit-logs` | JWT (`Bearer`) | İstifadəçinin şəxsi təhlükəsizlik audit jurnalı |
| `GET` | `/api/admin/audit-logs` | JWT (`Admin`) | Qlobal audit jurnalları |
| `POST` | `/api/admin/unlock/{userId}` | JWT (`Admin`) | Bloklanmış hesabın kilidini açır |
| `GET` | `/api/dev-sandbox/outbox` | Yalnız Dev + lokal (loopback) | Test üçün simulyasiya edilmiş bərpa qutusu; tokenlər UI-da maskalanır, digər mühitlərdə `404` |

---

## Before / After Təhlükəsizlik Testləri və Asılılıq Auditi

Avtomatlaşdırılmış xUnit testlərini işə salmaq üçün:
```bash
dotnet test --verbosity normal
```
NuGet paketlərinin təhlükəsizlik yoxlaması:
```bash
dotnet list package --vulnerable --include-transitive
```

| 10/10 Before / After Test Nəticəsi | Paket Auditi & Serilog `[REDACTED]` |
|---|---|
| ![xUnit Tests](docs/screenshots/06_xunit_tests_passed.png) | ![Audit & Logs](docs/screenshots/08_serilog_redaction_and_vuln_audit.png) |

---

## Sənədlər (Word & PowerPoint) və Ekran Görüntüləri

- **Word Hesabatı:** [docs/Hesabat_Tehlukesiz_Istifadeci_API.docx](docs/Hesabat_Tehlukesiz_Istifadeci_API.docx)
- **PowerPoint Təqdimatı:** [docs/Teqdimat_Tehlukesiz_Istifadeci_API.pptx](docs/Teqdimat_Tehlukesiz_Istifadeci_API.pptx)
- **Analiz və Təhlükəsizlik Hesabatı (Markdown):** [docs/Analiz_Hesabati.md](docs/Analiz_Hesabati.md)

| Swagger / OpenAPI | Veb Portal (Qeydiyyat & Giriş) |
|---|---|
| ![Swagger UI](docs/screenshots/01_swagger_ui.png) | ![Frontend Auth](docs/screenshots/02_frontend_auth.png) |

| Təhlükəsizlik Laboratoriyası (423 Lockout) | Parol Bərpası (Anti-Enum & Replay Bloku) |
|---|---|
| ![Security Lab](docs/screenshots/04_frontend_security_lab.png) | ![Recovery](docs/screenshots/05_frontend_recovery.png) |

| İstifadəçi Paneli & Audit Jurnalı | PostgreSQL 18 Canlı Cədvəl Məlumatları |
|---|---|
| ![Dashboard](docs/screenshots/03_frontend_dashboard.png) | ![PostgreSQL](docs/screenshots/07_postgresql_tables_argon2id.png) |
