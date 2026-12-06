package com.abhijeet.loganalyzer.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;
import java.util.Set;

/**
 * Refuses state-changing requests that a browser sent from another site, so a page elsewhere cannot
 * make a signed-in visitor's browser create rules, add members or change alert channels.
 *
 * Browsers send Sec-Fetch-Site and Origin on such requests; tools like curl send neither, and they
 * carry no victim's cookie, so they are allowed. The ingest API authenticates with a bearer key
 * instead of a cookie and is exempt.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class OriginCheckFilter extends OncePerRequestFilter {

    private static final Set<String> SAFE = Set.of("GET", "HEAD", "OPTIONS", "TRACE");

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (SAFE.contains(request.getMethod()) || request.getRequestURI().startsWith("/api/ingest")
                || allowed(request.getHeader("Sec-Fetch-Site"), request.getHeader("Origin"), request.getHeader("Host"))) {
            chain.doFilter(request, response);
            return;
        }
        response.setStatus(403);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"Cross-site request refused.\"}");
    }

    static boolean allowed(String fetchSite, String origin, String host) {
        if (fetchSite != null && !fetchSite.isBlank()) {
            return fetchSite.equals("same-origin") || fetchSite.equals("none");
        }
        if (origin == null || origin.isBlank()) {
            return true;
        }
        if ("null".equals(origin) || host == null) {
            return false;
        }
        try {
            URI uri = URI.create(origin);
            String originHost = uri.getPort() > 0 ? uri.getHost() + ":" + uri.getPort() : uri.getHost();
            return host.equalsIgnoreCase(originHost);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
