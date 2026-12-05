package com.abhijeet.loganalyzer.notify;

import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

/**
 * Sends one HTTP POST. A separate interface so tests can capture what would be sent.
 *
 * The default transport refuses addresses inside private networks (SSRF: a webhook URL must not be a way
 * to reach the server's own network) and never follows redirects, which could point there.
 */
public interface WebhookTransport {

    /** Returns the HTTP status. */
    int post(URI url, String contentType, String body, Map<String, String> headers) throws Exception;

    final class Http implements WebhookTransport {
        private final HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();

        @Override
        public int post(URI url, String contentType, String body, Map<String, String> headers) throws Exception {
            for (InetAddress address : InetAddress.getAllByName(url.getHost())) {
                if (!isPublic(address)) {
                    throw new IllegalArgumentException("The webhook host resolves to a private address.");
                }
            }
            HttpRequest.Builder request = HttpRequest.newBuilder(url)
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", contentType)
                    .header("User-Agent", "ai-log-analyzer-alerts")
                    .POST(HttpRequest.BodyPublishers.ofString(body));
            headers.forEach(request::header);
            return client.send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
        }

        static boolean isPublic(InetAddress a) {
            byte[] b = a.getAddress();
            return !(a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress() || a.isSiteLocalAddress()
                    || a.isMulticastAddress()
                    // 100.64.0.0/10 (carrier-grade NAT) and fc00::/7 (unique local) are private too.
                    || (b.length == 4 && (b[0] & 0xFF) == 100 && (b[1] & 0xC0) == 64)
                    || (b.length == 16 && (b[0] & 0xFE) == 0xFC));
        }
    }
}
