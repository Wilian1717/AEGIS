# Spring Boot and Spring Security: short notes

Short notes: read them together with the core rules in SKILL.md and the topic guides. Facts were checked on 2026-12-24 against spring.io, docs.spring.io, and the Spring projects' GitHub sources.

- **Versions:** Spring Boot 4.2.1 (18 December 2026) with Spring Framework 7.1.1 and Spring Security 7.2.1. Free support: major releases "for up to 3 years", minor releases "for a minimum of 13 months". Boot 4 renamed `server.error.*` to `spring.web.error.*`.
- `scripts/aegis_scan.py` checks the patterns below (rules named `spring.*` and `java.*`), in Java, Kotlin, `application*.properties`, and `application*.yml`. Dev and test profiles are skipped.

## Who can do what

```java
http.authorizeHttpRequests(a -> a
        .requestMatchers("/", "/products/**").permitAll()
        .requestMatchers("/admin/**").hasRole("ADMIN")
        .anyRequest().authenticated());
```

- End the rules with `anyRequest().authenticated()`, never `anyRequest().permitAll()`, so a new endpoint is private until opened.
- Check ownership in the service layer too (`@PreAuthorize` with method security, or a query scoped to the current user), not only by URL.
- Passwords: `PasswordEncoderFactories.createDelegatingPasswordEncoder()` (stores `{bcrypt}` hashes) or `Argon2PasswordEncoder`. Before Spring Security 5.0 the default was `NoOpPasswordEncoder`, "which required plain-text passwords". Never use it.
- Add rate limits to login and reset (Bucket4j, a gateway, or the proxy).

## CSRF, CORS, and headers

- CSRF protection is on by default for unsafe methods such as POST. Spring's docs: "If you are creating a service that is used only by non-browser clients, you likely want to disable CSRF protection." Keep it on for anything a browser logs into with a cookie; "Applications that use basic authentication are also vulnerable to CSRF attacks."
- CORS: `allowedOrigins` can't be `"*"` with credentials. `allowedOriginPatterns("*")` with `allowCredentials(true)` reflects every origin, which is the same hole: list exact origins.
- Spring Security sends `Cache-Control`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`, and `X-Frame-Options: DENY` by default. It sends no CSP: add one with `headers(h -> h.contentSecurityPolicy(...))`.

## Data

- JdbcTemplate: `jdbcTemplate.query("SELECT * FROM orders WHERE id = ?", mapper, id)`. JPA: `:name` parameters. Never build SQL with `+` or Kotlin `$var` templates. Spring Data's docs on LIKE input: "the values should be sanitized so they can't contain any wildcards".
- Bind requests to DTOs with `@Valid` and Jakarta Bean Validation, never straight to JPA entities (mass assignment).
- Never `new ObjectInputStream(...).readObject()` on outside data, and don't turn on Jackson default typing (`activateDefaultTyping`). Read JSON into fixed classes.

## Configuration

- Actuator: "By default, only the health endpoint is exposed over HTTP and JMX." `management.endpoints.web.exposure.include=*` exposes env, heapdump, loggers, and more. List what you need, move it to `management.server.port`, and secure it.
- Error pages: `spring.web.error.include-stacktrace` defaults to `never`; keep it. (DevTools turns it on in development only.)
- The H2 console is off by default and "only intended for use during development".
- TLS: never `NoopHostnameVerifier` or a trust manager whose `checkServerTrusted` does nothing.
- Secrets come from environment variables or a vault, not `application.properties` in git.

## Danger patterns to search for

```
"SELECT ... " + x   createNativeQuery("..." +   "... $id" in a query string (Kotlin)
anyRequest().permitAll()   csrf(AbstractHttpConfigurer::disable)   csrf { disable() }
allowedOriginPatterns("*") + allowCredentials(true)   NoOpPasswordEncoder
management.endpoints.web.exposure.include=*   include-stacktrace=always   h2.console.enabled=true
ObjectInputStream   activateDefaultTyping   NoopHostnameVerifier   checkServerTrusted(...) {}
```
