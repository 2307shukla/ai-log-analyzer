package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.security.CurrentUser;
import com.abhijeet.loganalyzer.security.SessionTracker;
import com.abhijeet.loganalyzer.security.SignInChecks;
import com.abhijeet.loganalyzer.security.Tokens;
import com.abhijeet.loganalyzer.security.Totp;
import com.abhijeet.loganalyzer.team.SecurityRepository;
import com.abhijeet.loganalyzer.team.TeamRepository;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** The signed-in person's own account: profile, preferences, password, 2FA, sessions and sign-in history. */
@Tag(name = "Account", description = "Profile, password, two-factor authentication, sessions and sign-in history")
@RestController
@RequestMapping("/api/account")
public class AccountController {

    public record Profile(String name, String theme, String dashboardLayout) {
    }

    public record PasswordChange(String current, String password) {
    }

    public record CodeBody(String password, String code) {
    }

    static final int RECOVERY_CODES = 8;

    private final SecurityRepository security;
    private final TeamRepository team;
    private final PasswordEncoder passwords;
    private final SessionTracker sessions;
    private final SignInChecks checks;

    public AccountController(SecurityRepository security, TeamRepository team, PasswordEncoder passwords,
                             SessionTracker sessions, SignInChecks checks) {
        this.security = security;
        this.team = team;
        this.passwords = passwords;
        this.sessions = sessions;
        this.checks = checks;
    }

    @Operation(summary = "Your profile and preferences")
    @GetMapping("/profile")
    public Map<String, Object> profile() {
        TeamRepository.AppUser user = user();
        SecurityRepository.Security s = security.security(user.id());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("name", user.displayName());
        out.put("email", user.email());
        out.put("theme", s.theme());
        out.put("dashboardLayout", s.dashboardLayout());
        out.put("twoFactorEnabled", s.totpEnabled());
        out.put("createdAt", user.createdAt());
        return out;
    }

    @Operation(summary = "Change your name, theme (light or dark) or saved dashboard layout")
    @PutMapping("/profile")
    public Map<String, Object> update(@RequestBody Profile body) {
        TeamRepository.AppUser user = user();
        SecurityRepository.Security s = security.security(user.id());
        String name = body.name() == null ? user.displayName() : body.name().trim();
        if (name.isEmpty() || name.length() > 80) {
            throw ApiException.badRequest("Your name must be 1 to 80 characters.");
        }
        String theme = body.theme() == null ? s.theme() : body.theme();
        if (!theme.equals("light") && !theme.equals("dark")) {
            throw ApiException.badRequest("Theme must be light or dark.");
        }
        String layout = body.dashboardLayout() == null ? s.dashboardLayout() : body.dashboardLayout();
        if (layout != null && (layout.length() > 2000 || !layout.matches("[a-zA-Z0-9_,:-]*"))) {
            throw ApiException.badRequest("The dashboard layout is not valid.");
        }
        security.updateProfile(user.id(), name, theme, layout);
        return profile();
    }

    @Operation(summary = "Change your password; every other session is signed out")
    @PostMapping("/password")
    public Map<String, Object> password(@RequestBody PasswordChange body, HttpServletRequest request) {
        TeamRepository.AppUser user = user();
        requirePassword(user, body.current());
        AuthController.checkPassword(body.password());
        security.setPassword(user.id(), passwords.encode(body.password()));
        int ended = security.deleteSessionsExcept(user.id(), sessions.tokenHash(request));
        return Map.of("message", "Password changed.", "otherSessionsEnded", ended);
    }

    @Operation(summary = "Start setting up two-factor authentication: returns a secret for an authenticator app")
    @PostMapping("/2fa/setup")
    public Map<String, Object> setup(@RequestBody CodeBody body) {
        TeamRepository.AppUser user = user();
        requirePassword(user, body.password());
        if (security.security(user.id()).totpEnabled()) {
            throw new ApiException(HttpStatus.CONFLICT, "Two-factor authentication is already on.");
        }
        String secret = Totp.newSecret();
        security.setTotpSecret(user.id(), secret);
        String label = java.net.URLEncoder.encode(user.email(), java.nio.charset.StandardCharsets.UTF_8);
        return Map.of("secret", secret,
                "uri", "otpauth://totp/AI%20Log%20Analyzer:" + label + "?secret=" + secret + "&issuer=AI%20Log%20Analyzer");
    }

    @Operation(summary = "Confirm 2FA with a code from the app; returns single-use recovery codes, shown once")
    @PostMapping("/2fa/enable")
    public Map<String, Object> enable(@RequestBody CodeBody body) {
        TeamRepository.AppUser user = user();
        SecurityRepository.Security s = security.security(user.id());
        if (s.totpEnabled() || s.totpSecret() == null) {
            throw ApiException.badRequest("Start the setup first.");
        }
        long step = Totp.verify(s.totpSecret(), body.code(), Instant.now().getEpochSecond(), 0);
        if (step < 0) {
            throw ApiException.badRequest("That code is not right. Check the clock on your phone and try the next one.");
        }
        List<String> codes = new ArrayList<>();
        for (int i = 0; i < RECOVERY_CODES; i++) {
            codes.add(Tokens.random("", 6));
        }
        security.enableTotp(user.id(), step, String.join(",", codes.stream().map(Tokens::sha256).toList()));
        return Map.of("enabled", true, "recoveryCodes", codes);
    }

    @Operation(summary = "Turn 2FA off; needs your password and a current code")
    @PostMapping("/2fa/disable")
    public Map<String, Object> disable(@RequestBody CodeBody body) {
        TeamRepository.AppUser user = user();
        requirePassword(user, body.password());
        if (!security.security(user.id()).totpEnabled() || !checks.secondFactor(user.id(), body.code())) {
            throw ApiException.badRequest("That code is wrong or already used.");
        }
        security.disableTotp(user.id());
        return Map.of("enabled", false);
    }

    @Operation(summary = "Where you are signed in")
    @GetMapping("/sessions")
    public List<Map<String, Object>> sessions(HttpServletRequest request) {
        long current = sessions.current(request).map(SecurityRepository.Session::id).orElse(-1L);
        return security.sessions(user().id()).stream().map(s -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", s.id());
            m.put("ip", s.ip());
            m.put("userAgent", s.userAgent());
            m.put("createdAt", s.createdAt());
            m.put("lastSeen", s.lastSeen());
            m.put("current", s.id() == current);
            return m;
        }).toList();
    }

    @Operation(summary = "End one session")
    @DeleteMapping("/sessions/{id}")
    public ResponseEntity<Void> endSession(@PathVariable long id) {
        if (!security.deleteSession(user().id(), id)) {
            throw ApiException.notFound("Session not found.");
        }
        return ResponseEntity.noContent().build();
    }

    @Operation(summary = "End every session except this one")
    @DeleteMapping("/sessions")
    public Map<String, Object> endOthers(HttpServletRequest request) {
        return Map.of("ended", security.deleteSessionsExcept(user().id(), sessions.tokenHash(request)));
    }

    @Operation(summary = "Your recent sign-ins and failed attempts")
    @GetMapping("/logins")
    public List<SecurityRepository.Login> logins() {
        return security.logins(user().id());
    }

    private TeamRepository.AppUser user() {
        return team.findUser(CurrentUser.required().id()).orElseThrow(ApiException::unauthorized);
    }

    private void requirePassword(TeamRepository.AppUser user, String password) {
        if (password == null || !passwords.matches(password, user.passwordHash())) {
            throw ApiException.badRequest("Your current password is wrong.");
        }
    }
}
