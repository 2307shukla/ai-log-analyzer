package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.team.FindingRepository;
import com.abhijeet.loganalyzer.team.FindingRepository.Point;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Rolls a workspace's stored findings up into the numbers the analytics dashboard shows: totals,
 * severity mix, top attack types and offenders, and a day-by-day trend.
 */
@Service
public class DetectionAnalytics {

    public record Bucket(String label, int count) {
    }

    public record Analytics(int days, int totalFindings, long totalHits, int openCases, int resolvedCases,
                            Map<String, Integer> severity, Map<String, Integer> status, List<Bucket> topAttackTypes,
                            List<Map<String, Object>> topOffenders, List<Map<String, Object>> trend) {
    }

    private final FindingRepository findings;

    public DetectionAnalytics(FindingRepository findings) {
        this.findings = findings;
    }

    public Analytics compute(long workspaceId, int days) {
        int window = Math.max(1, Math.min(days, 365));
        Instant since = Instant.now().minus(window, ChronoUnit.DAYS);
        List<Point> points = findings.since(workspaceId, since);

        Map<String, Integer> severity = new LinkedHashMap<>();
        for (String s : List.of("CRITICAL", "HIGH", "MEDIUM", "LOW")) {
            severity.put(s, 0);
        }
        Map<String, Integer> status = new LinkedHashMap<>();
        Map<String, Integer> attackTypes = new LinkedHashMap<>();
        Map<LocalDate, int[]> perDay = new TreeMap<>();
        long totalHits = 0;
        int open = 0;
        int resolved = 0;

        for (Point p : points) {
            severity.merge(p.severity(), 1, Integer::sum);
            status.merge(p.status().toLowerCase(), 1, Integer::sum);
            attackTypes.merge(p.title(), 1, Integer::sum);
            totalHits += p.hits();
            if (p.status().equals("OPEN") || p.status().equals("INVESTIGATING")) {
                open++;
            } else if (p.status().equals("RESOLVED")) {
                resolved++;
            }
            LocalDate day = p.at().atZone(ZoneOffset.UTC).toLocalDate();
            perDay.computeIfAbsent(day, d -> new int[2]);
            perDay.get(day)[0]++;
        }

        List<Bucket> topTypes = attackTypes.entrySet().stream()
                .sorted((a, b) -> b.getValue() - a.getValue()).limit(10)
                .map(e -> new Bucket(e.getKey(), e.getValue())).toList();

        List<Map<String, Object>> offenders = findings.topOffenders(workspaceId, since, 10).stream()
                .map(o -> Map.<String, Object>of("ip", o.ip(), "events", o.events(), "score", o.score(),
                        "sightings", o.sightings(), "country", o.country() == null ? "" : o.country()))
                .toList();

        // A continuous day axis, so the trend line has no gaps.
        List<Map<String, Object>> trend = new java.util.ArrayList<>();
        LocalDate start = LocalDate.now(ZoneOffset.UTC).minusDays(window - 1L);
        for (LocalDate d = start; !d.isAfter(LocalDate.now(ZoneOffset.UTC)); d = d.plusDays(1)) {
            int[] c = perDay.get(d);
            trend.add(Map.of("date", d.toString(), "findings", c == null ? 0 : c[0]));
        }

        return new Analytics(window, points.size(), totalHits, open, resolved, severity, status, topTypes, offenders, trend);
    }
}
