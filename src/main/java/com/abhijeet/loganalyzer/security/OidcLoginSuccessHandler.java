package com.abhijeet.loganalyzer.security;

import com.abhijeet.loganalyzer.service.LogStore;
import com.abhijeet.loganalyzer.service.ReportCache;
import com.abhijeet.loganalyzer.team.Role;
import com.abhijeet.loganalyzer.team.SecurityRepository;
import com.abhijeet.loganalyzer.team.TeamRepository;
import com.abhijeet.loganalyzer.team.WorkspaceAccess;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.util.Locale;

/**
 * After a successful SSO (OIDC/OAuth2) sign-in, links the external identity to an app account by email —
 * creating the account and a first workspace the first time — and then establishes the same session the
 * password sign-in uses, so the rest of the app sees an ordinary {@link CurrentUser}. Registered on the
 * security chain only when an OIDC provider is configured (see SecurityConfig).
 */
@Component
public class OidcLoginSuccessHandler implements AuthenticationSuccessHandler {

    private static final Logger log = LoggerFactory.getLogger(OidcLoginSuccessHandler.class);

    private final TeamRepository team;
    private final PasswordEncoder passwords;
    private final HttpSessionSecurityContextRepository contexts;
    private final WorkspaceAccess access;
    private final SessionTracker sessions;
    private final SecurityRepository security;
    private final LogStore store;
    private final ReportCache reports;

    public OidcLoginSuccessHandler(TeamRepository team, PasswordEncoder passwords,
                                   HttpSessionSecurityContextRepository contexts, WorkspaceAccess access,
                                   SessionTracker sessions, SecurityRepository security, LogStore store,
                                   ReportCache reports) {
        this.team = team;
        this.passwords = passwords;
        this.contexts = contexts;
        this.access = access;
        this.sessions = sessions;
        this.security = security;
        this.store = store;
        this.reports = reports;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                        Authentication authentication) throws IOException {
        String email = null;
        String name = null;
        if (authentication.getPrincipal() instanceof OAuth2User user) {
            email = email(user);
            Object n = user.getAttributes().get("name");
            name = n != null ? n.toString() : null;
        }
        if (email == null || email.isBlank()) {
            // Without a verified email we can't link to an account safely.
            response.sendRedirect("/login.html#sso_no_email");
            return;
        }
        String ip = access.clientIp(request);
        CurrentUser current;
        try {
            current = findOrCreate(email.trim().toLowerCase(Locale.ROOT), name);
        } catch (Exception e) {
            log.warn("SSO account linking failed: {}", e.getMessage());
            response.sendRedirect("/login.html#sso_error");
            return;
        }
        signIn(current, request, response);
        security.recordLogin(current.id(), current.email(), ip, request.getHeader("User-Agent"), true, "sso");
        team.workspacesOf(current.id()).stream().findFirst().ifPresent(w -> access.select(request, w.id()));
        response.sendRedirect("/dashboard.html");
    }

    /** OIDC gives "email"; GitHub may only give a "login", so fall back to its noreply address. */
    private static String email(OAuth2User user) {
        Object email = user.getAttributes().get("email");
        if (email != null && !email.toString().isBlank()) {
            return email.toString();
        }
        Object login = user.getAttributes().get("login");
        return login == null ? null : login + "@users.noreply.github.com";
    }

    @Transactional
    protected CurrentUser findOrCreate(String email, String name) {
        TeamRepository.AppUser existing = team.findUserByEmail(email).orElse(null);
        if (existing != null) {
            return new CurrentUser(existing.id(), existing.email(), existing.displayName());
        }
        String displayName = name == null || name.isBlank() ? email.substring(0, email.indexOf('@')) : name.trim();
        if (displayName.length() > 80) {
            displayName = displayName.substring(0, 80);
        }
        // No password is set for SSO-only accounts: store an unusable random hash so form login can't match.
        long id = team.createUser(email, displayName, passwords.encode(Tokens.random("sso-", 24)));
        long workspace = team.createWorkspace(displayName + "'s workspace", id);
        team.audit(workspace, id, "account.sso_create", "First workspace for an SSO account");
        return new CurrentUser(id, email, displayName);
    }

    /** Mirrors AuthController.signIn: fresh session id, our principal in the context, a tracked session. */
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
        var token = new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(
                user, null, AuthorityUtils.createAuthorityList("ROLE_USER"));
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(token);
        SecurityContextHolder.setContext(context);
        contexts.saveContext(context, request, response);
        sessions.start(user.id(), request, access.clientIp(request));
    }
}
