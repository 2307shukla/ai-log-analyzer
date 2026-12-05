package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.AnalysisContext;
import com.abhijeet.loganalyzer.model.Finding;
import com.abhijeet.loganalyzer.model.LogEvent;
import com.abhijeet.loganalyzer.model.Severity;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Matches a log against threat-intelligence feeds and a workspace's own indicators of compromise.
 * Feeds are checked once per distinct address; text and domain indicators are searched in each line.
 */
public final class ThreatMatcher {

    /** Text and domain indicators applied per analysis; more would make every analysis slow. */
    static final int MAX_TEXT_INDICATORS = 300;

    private ThreatMatcher() {
    }

    /** One address on one or more feeds. */
    public record IpMatch(String ip, int events, List<ThreatIntel.Hit> feeds) {
    }

    /** One indicator of compromise found in the log. */
    public record IocMatch(String kind, String value, String note, int events, List<String> examples) {
    }

    public record Report(List<IpMatch> feedMatches, List<IocMatch> iocMatches) {
    }

    public static Report report(List<LogEvent> events, ThreatIntel intel, List<AnalysisContext.Indicator> indicators) {
        Map<String, Integer> perIp = new LinkedHashMap<>();
        for (LogEvent e : events) {
            if (e.ip() != null) {
                perIp.merge(e.ip(), 1, Integer::sum);
            }
        }
        List<IpMatch> feedMatches = new ArrayList<>();
        perIp.forEach((ip, count) -> {
            List<ThreatIntel.Hit> hits = intel.lookup(ip);
            if (!hits.isEmpty()) {
                feedMatches.add(new IpMatch(ip, count, hits));
            }
        });
        feedMatches.sort(Comparator.comparing((IpMatch m) -> m.feeds().get(0).severity().ordinal())
                .thenComparing(Comparator.comparingInt(IpMatch::events).reversed()));

        List<IocMatch> iocMatches = new ArrayList<>();
        int textual = 0;
        String[] lower = null;
        for (AnalysisContext.Indicator ioc : indicators) {
            if ("IP".equals(ioc.kind())) {
                Integer n = perIp.get(ioc.value());
                if (n != null) {
                    iocMatches.add(new IocMatch(ioc.kind(), ioc.value(), ioc.note(), n,
                            examples(events, e -> ioc.value().equals(e.ip()))));
                }
            } else if (textual++ < MAX_TEXT_INDICATORS) {
                if (lower == null) {
                    lower = new String[events.size()];
                    for (int i = 0; i < lower.length; i++) {
                        String raw = events.get(i).raw();
                        lower[i] = raw == null ? "" : raw.toLowerCase(Locale.ROOT);
                    }
                }
                String needle = ioc.value().toLowerCase(Locale.ROOT);
                int n = 0;
                List<String> found = new ArrayList<>();
                for (int i = 0; i < lower.length; i++) {
                    if (lower[i].contains(needle)) {
                        n++;
                        if (found.size() < 3) {
                            found.add(FindingDetector.clip(events.get(i).raw()));
                        }
                    }
                }
                if (n > 0) {
                    iocMatches.add(new IocMatch(ioc.kind(), ioc.value(), ioc.note(), n, found));
                }
            }
        }
        iocMatches.sort(Comparator.comparingInt(IocMatch::events).reversed());
        return new Report(feedMatches, iocMatches);
    }

    /** The findings a report produces: one for feed matches, one for indicator matches. */
    public static List<Finding> findings(Report report) {
        List<Finding> findings = new ArrayList<>();
        if (!report.feedMatches().isEmpty()) {
            Severity worst = report.feedMatches().get(0).feeds().get(0).severity();
            int events = report.feedMatches().stream().mapToInt(IpMatch::events).sum();
            List<String> evidence = report.feedMatches().stream().limit(5)
                    .map(m -> m.ip() + " is on " + m.feeds().get(0).feed() + " (" + m.feeds().get(0).category() + "), "
                            + m.events() + (m.events() == 1 ? " event" : " events"))
                    .toList();
            findings.add(new Finding("THREAT_INTEL_MATCH", "Traffic from known-bad addresses", worst, null, events,
                    report.feedMatches().size() + (report.feedMatches().size() == 1 ? " address" : " addresses")
                            + " in this log appear on public threat-intelligence blocklists.",
                    evidence,
                    "Block these addresses at the firewall or WAF, and check what they reached (successful logins, "
                            + "2xx responses to attack paths)."));
        }
        if (!report.iocMatches().isEmpty()) {
            int events = report.iocMatches().stream().mapToInt(IocMatch::events).sum();
            List<String> evidence = report.iocMatches().stream().limit(5)
                    .map(m -> m.kind().toLowerCase(Locale.ROOT) + " " + FindingDetector.clip(m.value())
                            + (m.note() == null || m.note().isBlank() ? "" : " (" + FindingDetector.clip(m.note()) + ")")
                            + ": " + m.events() + (m.events() == 1 ? " event" : " events"))
                    .toList();
            findings.add(new Finding("IOC_MATCH", "Your team's indicators of compromise were seen", Severity.HIGH, null,
                    events, report.iocMatches().size() + " of your workspace's indicators appear in this log.", evidence,
                    "Treat the matching hosts and accounts as possibly compromised and follow your incident runbook."));
        }
        return findings;
    }

    private static List<String> examples(List<LogEvent> events, java.util.function.Predicate<LogEvent> match) {
        return events.stream().filter(match).limit(3)
                .map(e -> FindingDetector.clip(e.raw() == null ? "" : e.raw())).toList();
    }
}
