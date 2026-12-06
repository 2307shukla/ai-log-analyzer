package com.abhijeet.loganalyzer.security;

import com.abhijeet.loganalyzer.team.SecurityRepository;
import com.abhijeet.loganalyzer.team.TeamRepository;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Lets scripts call a workspace's REST API with {@code Authorization: Bearer lap_…}. A key works only
 * under /api/workspaces/{its workspace}, is limited to {@value #PER_MINUTE} requests a minute, and is
 * never stored in a session. Not a Spring bean: SecurityConfig adds it to the security chain once.
 */
public class ApiKeyAuthFilter extends OncePerRequestFilter {

    static final int PER_MINUTE = 60;

    private final SecurityRepository keys;
    private final TeamRepository team;
    private final Map<Long, Bucket> buckets = new ConcurrentHashMap<>();

    public ApiKeyAuthFilter(SecurityRepository keys, TeamRepository team) {
        this.keys = keys;
        this.team = team;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String auth = request.getHeader("Authorization");
        if (auth == null || !auth.startsWith("Bearer lap_")) {
            chain.doFilter(request, response);
            return;
        }
        SecurityRepository.ApiKey key = auth.length() > 200 ? null
                : keys.apiKeyByHash(Tokens.sha256(auth.substring(7).trim())).orElse(null);
        if (key == null) {
            refuse(response, 401, "Unknown or revoked API key.");
            return;
        }
        String base = "/api/workspaces/" + key.workspaceId();
        String path = request.getRequestURI().substring(request.getContextPath().length());
        if (!(path.equals(base) || path.startsWith(base + "/")) || path.contains("..") || path.contains(";")) {
            refuse(response, 403, "This API key only works under " + base + ".");
            return;
        }
        Bucket bucket = buckets.computeIfAbsent(key.id(), k -> Bucket.builder()
                .addLimit(Bandwidth.builder().capacity(PER_MINUTE).refillGreedy(PER_MINUTE, Duration.ofMinutes(1)).build())
                .build());
        if (!bucket.tryConsume(1)) {
            response.setHeader("Retry-After", "60");
            refuse(response, 429, "API key rate limit reached (" + PER_MINUTE + " requests a minute).");
            return;
        }
        TeamRepository.AppUser user = team.findUser(key.createdBy()).orElse(null);
        if (user == null) {
            refuse(response, 401, "Unknown or revoked API key.");
            return;
        }
        keys.touchApiKey(key.id());
        var token = new UsernamePasswordAuthenticationToken(new CurrentUser(user.id(), user.email(), user.displayName()),
                null, AuthorityUtils.createAuthorityList("ROLE_API"));
        token.setDetails(new CurrentUser.ApiScope(key.workspaceId(), key.role()));
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(token);
        SecurityContextHolder.setContext(context);
        chain.doFilter(request, response);
    }

    private static void refuse(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + message + "\"}");
    }
}
