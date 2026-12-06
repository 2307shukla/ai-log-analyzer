package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.security.CurrentUser;
import com.abhijeet.loganalyzer.security.PasswordResetService;
import com.abhijeet.loganalyzer.security.SessionTracker;
import com.abhijeet.loganalyzer.security.SignInChecks;
import com.abhijeet.loganalyzer.service.LogStore;
import com.abhijeet.loganalyzer.service.ReportCache;
import com.abhijeet.loganalyzer.team.SecurityRepository;
import com.abhijeet.loganalyzer.team.TeamRepository;
import com.abhijeet.loganalyzer.team.WorkspaceAccess;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Email-and-password accounts. Accounts are only needed for team workspaces; the analyzer works
 * without one. Passwords are stored as BCrypt hashes. A new account gets its own workspace.
 */
@Tag(name = "Accounts", description = "Sign up, sign in and out")
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    public record Credentials(String email, String password, String name, String code) {
    }

    public record Forgot(String email) {
    }

    public record Reset(String token, String password) {
    }

    /** Wrong passwords or codes for one account within the window before it is locked for a while. */
    static final int MAX_FAILURES = 10;
    static final Duration LOCK_WINDOW = Duration.ofMinutes(15);

    static final int MIN_PASSWORD = 10;
    static final int MAX_PASSWORD = 128;
    private static final Pattern EMAIL = Pattern.compile("^[^@\\s]{1,64}@[^@\\s]+\\.[^@\\s]{2,}$");

    private final TeamRepository team;
    private final PasswordEncoder passwords;
    private final HttpSessionSecurityContextRepository contexts;
    private final WorkspaceAccess access;
    private final LogStore store;
    private final ReportCache reports;
    private final SecurityRepository security;
    private final SessionTracker sessions;
    private final SignInChecks checks;
    private final PasswordResetService resets;
    private final org.springframework.beans.factory.ObjectProvider<
            org.springframework.security.oauth2.client.registration.ClientRegistrationRepository> ssoRegistrations;
    /** Compared against when the email is unknown, so a wrong email takes as long as a wrong password. */
    private final String dummyHash;

    public AuthController(TeamRepository team, PasswordEncoder passwords, HttpSessionSecurityContextRepository contexts,
                          WorkspaceAccess access, LogStore store, ReportCache reports, SecurityRepository security,
                          SessionTracker sessions, SignInChecks checks, PasswordResetService resets,
                          org.springframework.beans.factory.ObjectProvider<
                                  org.springframework.security.oauth2.client.registration.ClientRegistrationRepository> ssoRegistrations) {
        this.security = security;
        this.sessions = sessions;
        this.checks = checks;
        this.resets = resets;
        this.ssoRegistrations = ssoRegistrations;
        this.team = team;
        this.passwords = passwords;
        this.contexts = contexts;
        this.access = access;
        this.store = store;
        this.reports = reports;
        this.dummyHash = passwords.encode("not-a-real-password-" + System.nanoTime());
    }

    @Operation(summary = "Create an account (and a first workspace) and sign in")
    @PostMapping("/register")
    public ResponseEntity<Map<String, Object>> register(@RequestBody Credentials body, HttpServletRequest request,
                                                        HttpServletResponse response) {
        String email = email(body);
        String password = body.password();
        checkPassword(password);
        String name = body.name() == null || body.name().isBlank() ? email.substring(0, email.indexOf('@')) : body.name().trim();
        if (name.length() > 80) {
            throw ApiException.badRequest("Your name can be at most 80 characters.");
        }
        if (team.findUserByEmail(email).isPresent()) {
            throw new ApiException(HttpStatus.CONFLICT, "An account with this email already exists. Sign in instead.");
        }
        long id;
        try {
            id = team.createUser(email, name, passwords.encode(password));
        } catch (org.springframework.dao.DuplicateKeyException e) {
            throw new ApiException(HttpStatus.CONFLICT, "An account with this email already exists. Sign in instead.");
        }
        long workspace = team.createWorkspace(name + "'s workspace", id);
        team.audit(workspace, id, "workspace.created", "First workspace for a new account");
        signIn(new CurrentUser(id, email, name), request, response);
        access.select(request, workspace);
        return ResponseEntity.status(HttpStatus.CREATED).body(me(request));
    }

    @Operation(summary = "Sign in with email and password, plus a 6-digit code (or recovery code) when 2FA is on")
    @PostMapping("/login")
    public ResponseEntity<Map<String, Object>> login(@RequestBody Credentials body, HttpServletRequest request,
                                                     HttpServletResponse response) {
        String email = body == null || body.email() == null ? "" : body.email().trim().toLowerCase(Locale.ROOT);
        String password = body == null || body.password() == null ? "" : body.password();
        String ip = access.clientIp(request);
        String agent = request.getHeader("User-Agent");
        var user = team.findUserByEmail(email);
        if (security.recentFailures(email, Instant.now().minus(LOCK_WINDOW)) >= MAX_FAILURES) {
            security.recordLogin(user.map(TeamRepository.AppUser::id).orElse(null), email, ip, agent, false, "locked");
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "Too many failed attempts. Wait 15 minutes and try again.");
        }
        boolean ok = passwords.matches(password, user.map(TeamRepository.AppUser::passwordHash).orElse(dummyHash));
        if (user.isEmpty() || !ok) {
            security.recordLogin(user.map(TeamRepository.AppUser::id).orElse(null), email, ip, agent, false, "wrong password");
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Email or password is wrong.");
        }
        long id = user.get().id();
        if (security.security(id).totpEnabled()) {
            if (body.code() == null || body.code().isBlank()) {
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of("error", "Enter the 6-digit code from your authenticator app.", "twoFactorRequired", true));
            }
            if (!checks.secondFactor(id, body.code())) {
                security.recordLogin(id, email, ip, agent, false, "wrong code");
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of("error", "That code is wrong or already used.", "twoFactorRequired", true));
            }
        }
        security.recordLogin(id, email, ip, agent, true, null);
        signIn(new CurrentUser(id, user.get().email(), user.get().displayName()), request, response);
        team.workspacesOf(id).stream().findFirst().ifPresent(w -> access.select(request, w.id()));
        return ResponseEntity.ok(me(request));
    }

    @Operation(summary = "Email a password-reset link (needs SMTP on the server). The answer never says whether the account exists.")
    @PostMapping("/forgot")
    public Map<String, Object> forgot(@RequestBody Forgot body) {
        resets.request(body == null || body.email() == null ? "" : body.email().trim().toLowerCase(Locale.ROOT));
        return Map.of("message", resets.available()
                ? "If that account exists, a reset link is on its way."
                : "This server has no email set up, so it cannot send reset links.");
    }

    @Operation(summary = "Set a new password with a reset token; signs out every session")
    @PostMapping("/reset")
    public Map<String, Object> reset(@RequestBody Reset body) {
        checkPassword(body == null ? null : body.password());
        resets.reset(body.token(), body.password());
        return Map.of("message", "Password changed. Sign in with the new password.");
    }

    static void checkPassword(String password) {
        if (password == null || password.length() < MIN_PASSWORD || password.length() > MAX_PASSWORD) {
            throw ApiException.badRequest("Choose a password of " + MIN_PASSWORD + " to " + MAX_PASSWORD + " characters.");
        }
    }

    @Operation(summary = "Sign out (ends the session, including any loaded log)")
    @PostMapping("/logout")
    public Map<String, Object> logout(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            sessions.end(session);
            session.invalidate();
        }
        SecurityContextHolder.clearContext();
        return Map.of("authenticated", false);
    }

    @Operation(summary = "Configured SSO providers (empty unless an OIDC provider is set up on the server)")
    @GetMapping("/sso")
    public java.util.List<Map<String, String>> sso() {
        var repo = ssoRegistrations.getIfAvailable();
        if (!(repo instanceof Iterable<?> iterable)) {
            return java.util.List.of();
        }
        java.util.List<Map<String, String>> out = new java.util.ArrayList<>();
        for (Object r : iterable) {
            if (r instanceof org.springframework.security.oauth2.client.registration.ClientRegistration reg) {
                String name = reg.getClientName() == null ? reg.getRegistrationId() : reg.getClientName();
                out.add(Map.of("id", reg.getRegistrationId(), "name", name,
                        "url", "/oauth2/authorization/" + reg.getRegistrationId()));
            }
        }
        return out;
    }

    @Operation(summary = "Who is signed in, their workspaces and the selected one")
    @GetMapping("/me")
    public Map<String, Object> me(HttpServletRequest request) {
        Map<String, Object> body = new LinkedHashMap<>();
        var user = CurrentUser.get();
        body.put("authenticated", user.isPresent());
        if (user.isEmpty()) {
            return body;
        }
        body.put("user", Map.of("id", user.get().id(), "email", user.get().email(), "name", user.get().name()));
        body.put("workspaces", team.workspacesOf(user.get().id()).stream()
                .map(w -> Map.of("id", w.id(), "name", w.name(), "role", w.role().name().toLowerCase(Locale.ROOT)))
                .toList());
        access.current(request).ifPresent(c -> body.put("currentWorkspace", c.workspaceId()));
        return body;
    }

    /** Stores the user in a fresh session id (against session fixation), keeping any loaded log. */
    private void signIn(CurrentUser user, HttpServletRequest request, HttpServletResponse response) {
        HttpSession existing = request.getSession(false);
        if (existing != null) {
            String old = existing.getId();
            String fresh = request.changeSessionId();
            store.rename(old, fresh);
            reports.rename(old, fresh);
        } else {
            request.getSession(true);
        }
        var token = new UsernamePasswordAuthenticationToken(user, null, AuthorityUtils.createAuthorityList("ROLE_USER"));
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(token);
        SecurityContextHolder.setContext(context);
        contexts.saveContext(context, request, response);
        sessions.start(user.id(), request, access.clientIp(request));
    }

    private static String email(Credentials body) {
        String email = body == null || body.email() == null ? "" : body.email().trim().toLowerCase(Locale.ROOT);
        if (email.length() > 254 || !EMAIL.matcher(email).matches()) {
            throw ApiException.badRequest("Enter a valid email address.");
        }
        return email;
    }
}
