package com.abhijeet.loganalyzer.security;

import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletRequestWrapper;
import jakarta.servlet.http.HttpServletRequest;

/**
 * The caller's address.
 *
 * Spring's forwarded-header filter (needed behind Render for the right scheme) replaces the remote
 * address with the <em>first</em> X-Forwarded-For entry, which the client writes itself. This reads the
 * original request underneath those wrappers instead and takes the <em>last</em> entry, which the proxy
 * appended.
 */
public final class ClientIp {

    private ClientIp() {
    }

    private static HttpServletRequest original(HttpServletRequest request) {
        ServletRequest r = request;
        while (r instanceof ServletRequestWrapper wrapper) {
            r = wrapper.getRequest();
        }
        return r instanceof HttpServletRequest http ? http : request;
    }

    /** For rate limiting: the proxy's entry when there is one, otherwise the connecting address. */
    public static String forRateLimit(HttpServletRequest request) {
        HttpServletRequest raw = original(request);
        return RateLimitFilter.clientKey(raw.getHeader("X-Forwarded-For"), raw.getRemoteAddr());
    }

    /**
     * For access decisions (IP allowlist, login history): X-Forwarded-For counts only when the app is
     * known to sit behind a proxy that appends to it; otherwise anyone could claim any address.
     */
    public static String of(HttpServletRequest request, boolean behindProxy) {
        HttpServletRequest raw = original(request);
        return behindProxy ? RateLimitFilter.clientKey(raw.getHeader("X-Forwarded-For"), raw.getRemoteAddr())
                : raw.getRemoteAddr();
    }
}
