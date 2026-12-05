package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.Severity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Threat intelligence from free public blocklists. The server downloads each list every few hours and
 * matches addresses locally, so no address from a user's log ever leaves the server.
 *
 * Only public addresses are matched against the real feeds (some lists include private ranges as
 * "bogons"). A small bundled demo list covers the documentation addresses used by the sample logs.
 */
@Service
public class ThreatIntelService implements ThreatIntel {

    private static final Logger log = LoggerFactory.getLogger(ThreatIntelService.class);
    private static final int MAX_BYTES = 25 * 1024 * 1024;

    /** One downloadable list. */
    public record Feed(String id, String name, String category, Severity severity, String url, String homepage) {
    }

    /** What is loaded right now, for the status endpoint. */
    public record Status(String id, String name, String category, String severity, String homepage, int ranges,
                         long addresses, Instant updatedAt, String error) {
    }

    public static final List<Feed> FEEDS = List.of(
            new Feed("feodo", "abuse.ch Feodo Tracker", "Botnet command-and-control server", Severity.CRITICAL,
                    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "https://feodotracker.abuse.ch"),
            new Feed("firehol_level1", "FireHOL Level 1", "Known malicious network (Spamhaus DROP, DShield and others)",
                    Severity.HIGH, "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
                    "https://iplists.firehol.org"),
            new Feed("cins", "CINS Army", "Address seen attacking honeypots", Severity.MEDIUM,
                    "https://cinsscore.com/list/ci-badguys.txt", "https://cinsscore.com"),
            new Feed("tor_exit", "Tor exit nodes", "Tor exit node (anonymised traffic)", Severity.LOW,
                    "https://check.torproject.org/torbulkexitlist", "https://metrics.torproject.org"));

    private static final Feed DEMO = new Feed("demo", "Demo indicators", "Known attacker (sample data only)",
            Severity.HIGH, null, null);

    private record Loaded(Feed feed, IpSet set, Instant at, String error) {
    }

    private final boolean enabled;
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(15))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();
    private final Map<String, Loaded> loaded = new java.util.concurrent.ConcurrentHashMap<>();

    public ThreatIntelService(@Value("${threatintel.enabled:true}") boolean enabled,
                              @Value("${threatintel.demo-feed:true}") boolean demo) {
        this.enabled = enabled;
        if (demo) {
            try (InputStream in = new ClassPathResource("threat-intel-demo.txt").getInputStream()) {
                loaded.put(DEMO.id(), new Loaded(DEMO, IpSet.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8)),
                        Instant.now(), null));
            } catch (Exception e) {
                log.warn("Demo threat-intel list not loaded: {}", e.getMessage());
            }
        }
    }

    /** Downloads every feed shortly after start, then every few hours. A failed feed keeps its last good copy. */
    @Scheduled(initialDelayString = "${threatintel.refresh-hours:6}", fixedDelayString = "${threatintel.refresh-hours:6}",
            timeUnit = TimeUnit.HOURS)
    public void scheduledRefresh() {
        refreshAll();
    }

    @org.springframework.context.event.EventListener(org.springframework.boot.context.event.ApplicationReadyEvent.class)
    public void onStart() {
        if (enabled) {
            Thread.ofVirtual().name("threat-intel-start").start(this::refreshAll);
        }
    }

    public void refreshAll() {
        if (!enabled) {
            return;
        }
        for (Feed feed : FEEDS) {
            try {
                load(feed, download(feed.url()));
            } catch (Exception e) {
                Loaded old = loaded.get(feed.id());
                loaded.put(feed.id(), new Loaded(feed, old == null ? null : old.set(), old == null ? null : old.at(),
                        e.getClass().getSimpleName() + ": " + e.getMessage()));
                log.warn("Threat-intel feed {} not refreshed: {}", feed.id(), e.getMessage());
            }
        }
    }

    /** Replaces a feed's contents; used by the refresh and by tests. */
    public void load(Feed feed, String text) {
        IpSet set = IpSet.parse(text);
        loaded.put(feed.id(), new Loaded(feed, set, Instant.now(), null));
        log.info("Threat-intel feed {} loaded: {} ranges", feed.id(), set.ranges());
    }

    private String download(String url) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(60))
                .header("User-Agent", "ai-log-analyzer (threat-intel feed refresh)")
                .GET().build();
        HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
        try (InputStream in = response.body()) {
            if (response.statusCode() != 200) {
                throw new IllegalStateException("HTTP " + response.statusCode());
            }
            byte[] bytes = in.readNBytes(MAX_BYTES + 1);
            if (bytes.length > MAX_BYTES) {
                throw new IllegalStateException("feed larger than " + MAX_BYTES + " bytes");
            }
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }

    @Override
    public List<Hit> lookup(String ip) {
        if (ip == null || loaded.isEmpty()) {
            return List.of();
        }
        boolean isPublic = IpClassifier.PUBLIC.equals(IpClassifier.classify(ip));
        List<Hit> hits = new ArrayList<>();
        for (Loaded l : loaded.values()) {
            boolean applies = l.feed() == DEMO || isPublic;
            if (applies && l.set() != null && l.set().contains(ip)) {
                hits.add(new Hit(l.feed().name(), l.feed().category(), l.feed().severity()));
            }
        }
        hits.sort((a, b) -> Integer.compare(a.severity().ordinal(), b.severity().ordinal()));
        return hits;
    }

    public List<Status> status() {
        Map<String, Status> out = new LinkedHashMap<>();
        for (Feed f : FEEDS) {
            Loaded l = loaded.get(f.id());
            out.put(f.id(), status(f, l));
        }
        Loaded demo = loaded.get(DEMO.id());
        if (demo != null) {
            out.put(DEMO.id(), status(DEMO, demo));
        }
        return List.copyOf(out.values());
    }

    public boolean enabled() {
        return enabled;
    }

    private Status status(Feed f, Loaded l) {
        String error = l == null ? (enabled ? "Not downloaded yet" : "Feed downloads are switched off (THREAT_INTEL_ENABLED=false)") : l.error();
        return new Status(f.id(), f.name(), f.category(), f.severity().name(), f.homepage(),
                l == null || l.set() == null ? 0 : l.set().ranges(),
                l == null || l.set() == null ? 0 : l.set().addresses(),
                l == null ? null : l.at(), error);
    }
}
