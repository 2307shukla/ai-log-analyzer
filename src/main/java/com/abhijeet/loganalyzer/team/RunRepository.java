package com.abhijeet.loganalyzer.team;

import com.abhijeet.loganalyzer.model.Finding;
import com.abhijeet.loganalyzer.model.LogSummary;
import com.abhijeet.loganalyzer.model.Severity;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * History of analyses run in a workspace: the risk score, finding counts and the top findings of
 * each run. The log itself is not stored, only these results.
 */
@Repository
public class RunRepository {

    public record Run(long id, String source, String fileName, int events, int riskScore, String riskLevel,
                      int findings, int critical, int high, List<Map<String, Object>> topFindings,
                      String createdBy, Instant createdAt, boolean archived) {
    }

    private final JdbcClient db;
    private final ObjectMapper json = new ObjectMapper();

    public RunRepository(JdbcClient db) {
        this.db = db;
    }

    public long record(long workspaceId, String source, String fileName, int events, LogSummary s, Long userId) {
        List<Map<String, Object>> top = s.findings().stream().limit(5)
                .map(f -> Map.<String, Object>of("rule", f.rule(), "title", f.title(),
                        "severity", f.severity().name(), "count", f.count()))
                .toList();
        String topJson;
        try {
            topJson = json.writeValueAsString(top);
        } catch (Exception e) {
            topJson = "[]";
        }
        String name = fileName == null || fileName.isBlank() ? "log" : fileName;
        return TeamRepository.insert(db.sql("""
                        INSERT INTO analysis_run (workspace_id, source, file_name, events, risk_score, risk_level, findings,
                          critical_count, high_count, top_findings, created_by, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""")
                .params(workspaceId, source, name.length() > 255 ? name.substring(0, 255) : name, events,
                        s.riskScore(), s.riskLevel(), s.findings().size(), count(s.findings(), Severity.CRITICAL),
                        count(s.findings(), Severity.HIGH), topJson, userId, TeamRepository.now()));
    }

    public List<Run> recent(long workspaceId, int limit) {
        return db.sql("""
                        SELECT r.*, u.display_name FROM analysis_run r LEFT JOIN app_user u ON u.id = r.created_by
                        WHERE r.workspace_id = ? ORDER BY r.created_at DESC, r.id DESC LIMIT ?""")
                .params(workspaceId, limit)
                .query((rs, n) -> new Run(rs.getLong("id"), rs.getString("source"), rs.getString("file_name"),
                        rs.getInt("events"), rs.getInt("risk_score"), rs.getString("risk_level"), rs.getInt("findings"),
                        rs.getInt("critical_count"), rs.getInt("high_count"), parse(rs.getString("top_findings")),
                        rs.getString("display_name"), TeamRepository.instant(rs, "created_at"), rs.getBoolean("archived")))
                .list();
    }

    public List<Run> archived(long workspaceId) {
        return recent(workspaceId, 5_000).stream().filter(Run::archived).toList();
    }

    private static int count(List<Finding> findings, Severity severity) {
        return (int) findings.stream().filter(f -> f.severity() == severity).count();
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> parse(String text) {
        try {
            return json.readValue(text, List.class);
        } catch (Exception e) {
            return List.of();
        }
    }
}
