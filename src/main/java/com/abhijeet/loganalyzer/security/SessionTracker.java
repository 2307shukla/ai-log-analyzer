package com.abhijeet.loganalyzer.security;

import com.abhijeet.loganalyzer.team.SecurityRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Remembers each sign-in in the database so people can see where they are signed in and end any of
 * those sessions. A signed-in session without a matching row is no longer valid.
 */
@Service
public class SessionTracker {

    static final String TOKEN = "sessionToken";

    private final SecurityRepository repository;

    public SessionTracker(SecurityRepository repository) {
        this.repository = repository;
    }

    public void start(long userId, HttpServletRequest request, String ip) {
        HttpSession session = request.getSession(true);
        end(session);
        String token = Tokens.random("", 24);
        session.setAttribute(TOKEN, token);
        repository.createSession(userId, Tokens.sha256(token), ip, request.getHeader("User-Agent"));
    }

    public void end(HttpSession session) {
        if (session != null && session.getAttribute(TOKEN) instanceof String token) {
            repository.deleteSessionByToken(Tokens.sha256(token));
        }
    }

    public String tokenHash(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        return session != null && session.getAttribute(TOKEN) instanceof String token ? Tokens.sha256(token) : null;
    }

    public Optional<SecurityRepository.Session> current(HttpServletRequest request) {
        String hash = tokenHash(request);
        return hash == null ? Optional.empty() : repository.session(hash);
    }

    /** True while this session is still listed for the user; also notes that it was just used. */
    boolean stillValid(HttpServletRequest request, long userId) {
        SecurityRepository.Session s = current(request).orElse(null);
        if (s == null || s.userId() != userId) {
            return false;
        }
        if (Duration.between(s.lastSeen(), Instant.now()).toSeconds() >= 60) {
            repository.touchSession(s.id());
        }
        return true;
    }
}
