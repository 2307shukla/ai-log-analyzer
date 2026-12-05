package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.security.CurrentUser;
import com.abhijeet.loganalyzer.service.LogStore;
import com.abhijeet.loganalyzer.service.ReportCache;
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

    public record Credentials(String email, String password, String name) {
    }

    static final int MIN_PASSWORD = 10;
    static final int MAX_PASSWORD = 128;
    private static final Pattern EMAIL = Pattern.compile("^[^@\\s]{1,64}@[^@\\s]+\\.[^@\\s]{2,}$");

    private final TeamRepository team;
    private final PasswordEncoder passwords;
    private final HttpSessionSecurityContextRepository contexts;
    private final WorkspaceAccess access;
    private final LogStore store;
    private final ReportCache reports;
    /** Compared against when the email is unknown, so a wrong email takes as long as a wrong password. */
    private final String dummyHash;

    public AuthController(TeamRepository team, PasswordEncoder passwords, HttpSessionSecurityContextRepository contexts,
                          WorkspaceAccess access, LogStore store, ReportCache reports) {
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
        if (password == null || password.length() < MIN_PASSWORD || password.length() > MAX_PASSWORD) {
            throw ApiException.badRequest("Choose a password of " + MIN_PASSWORD + " to " + MAX_PASSWORD + " characters.");
        }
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

    @Operation(summary = "Sign in with email and password")
    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Credentials body, HttpServletRequest request, HttpServletResponse response) {
        String email = body == null || body.email() == null ? "" : body.email().trim().toLowerCase(Locale.ROOT);
        String password = body == null || body.password() == null ? "" : body.password();
        var user = team.findUserByEmail(email);
        boolean ok = passwords.matches(password, user.map(TeamRepository.AppUser::passwordHash).orElse(dummyHash));
        if (user.isEmpty() || !ok) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Email or password is wrong.");
        }
        signIn(new CurrentUser(user.get().id(), user.get().email(), user.get().displayName()), request, response);
        team.workspacesOf(user.get().id()).stream().findFirst().ifPresent(w -> access.select(request, w.id()));
        return me(request);
    }

    @Operation(summary = "Sign out (ends the session, including any loaded log)")
    @PostMapping("/logout")
    public Map<String, Object> logout(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        SecurityContextHolder.clearContext();
        return Map.of("authenticated", false);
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
    }

    private static String email(Credentials body) {
        String email = body == null || body.email() == null ? "" : body.email().trim().toLowerCase(Locale.ROOT);
        if (email.length() > 254 || !EMAIL.matcher(email).matches()) {
            throw ApiException.badRequest("Enter a valid email address.");
        }
        return email;
    }
}
