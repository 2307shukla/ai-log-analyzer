package com.abhijeet.loganalyzer.security;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Optional;

/** The signed-in user, as stored in the session at sign-in. */
public record CurrentUser(long id, String email, String name) {

    public static Optional<CurrentUser> get() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.isAuthenticated() && auth.getPrincipal() instanceof CurrentUser user) {
            return Optional.of(user);
        }
        return Optional.empty();
    }

    /** Set when the caller is an API key: it works in one workspace only, with at most this role. */
    public record ApiScope(long workspaceId, String role) {
    }

    public static Optional<ApiScope> apiScope() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth != null && auth.getDetails() instanceof ApiScope scope ? Optional.of(scope) : Optional.empty();
    }

    public static CurrentUser required() {
        return get().orElseThrow(ApiException::unauthorized);
    }
}
