package com.abhijeet.loganalyzer.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Signs a request out when its session was ended elsewhere (revoked, or the password changed). Not a
 * Spring bean: SecurityConfig adds it to the security chain once.
 */
public class SessionGuardFilter extends OncePerRequestFilter {

    private final SessionTracker sessions;

    public SessionGuardFilter(SessionTracker sessions) {
        this.sessions = sessions;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        CurrentUser user = CurrentUser.get().orElse(null);
        if (user != null && CurrentUser.apiScope().isEmpty() && !sessions.stillValid(request, user.id())) {
            HttpSession session = request.getSession(false);
            if (session != null) {
                session.invalidate();
            }
            SecurityContextHolder.clearContext();
        }
        chain.doFilter(request, response);
    }
}
