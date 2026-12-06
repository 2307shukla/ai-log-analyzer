package com.abhijeet.loganalyzer.team;

import com.abhijeet.loganalyzer.model.Finding;
import com.abhijeet.loganalyzer.model.LogSummary;
import com.abhijeet.loganalyzer.model.SuspiciousIp;
import com.abhijeet.loganalyzer.service.IpClassifier;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Findings kept per workspace: the cases a team works through, and the data behind search and analytics. */
@Repository
public class FindingRepository {

    public enum Status { OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE }

    public record Case(long id, long runId, String rule, String title, String severity, String mitre, int hits,
                       String description, String recommendation, List<String> evidence, List<String> ips,
                       String status, Long assigneeId, String assigneeName, String fileName, String source,
                       String createdByName, boolean archived, Instant createdAt, Instant updatedAt) {
    }

    public record Note(long id, Long userId, String userName, String body, Instant at) {
    }

    /** Every field is optional. {@code assignee} is a user id, or 0 for unassigned. */
    public record Filter(String text, String severity, String status, Long assignee, Long createdBy, String ip,
                         String rule, Instant from, Instant to, boolean includeArchived, int limit, int offset) {
    }

    public record Page(long total, List<Case> items) {
    }

    /** One stored finding reduced to what the analytics need. */
    public record Point(String title, String severity, String status, int hits, Instant at) {
    }

    public record Offender(String ip, long events, int score, int sightings, String country) {
    }

    private static final Pattern IPV4 = Pattern.compile("(?<![\\d.])(\\d{1,3}(?:\\.\\d{1,3}){3})(?![\\d.])");
    private static final int MAX_FINDINGS_PER_RUN = 100;

    private final JdbcClient db;
    private final ObjectMapper json = new ObjectMapper();

    public FindingRepository(JdbcClient db) {
        this.db = db;
    }

    @Transactional
    public void save(long workspaceId, long runId, LogSummary summary) {
        OffsetDateTime now = TeamRepository.now();
        for (Finding f : summary.findings().stream().limit(MAX_FINDINGS_PER_RUN).toList()) {
            db.sql("""
                    INSERT INTO finding (workspace_id, run_id, rule_id, title, severity, severity_rank, mitre, hits,
                      description, recommendation, evidence, ips, status, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)""")
                    .params(workspaceId, runId, clip(f.rule(), 60), clip(f.title(), 200), f.severity().name(),
                            f.severity().ordinal(), clip(f.mitre(), 120), f.count(), clip(f.description(), 1000),
                            clip(f.recommendation(), 1000), write(f.evidence()), ipsIn(f.evidence()), now, now)
                    .update();
        }
        Set<String> seen = new LinkedHashSet<>();
        for (SuspiciousIp s : summary.suspiciousIps()) {
            if (s.ip() != null && s.ip().length() <= 45 && seen.add(s.ip())) {
                db.sql("INSERT INTO run_offender (run_id, workspace_id, ip, score, events, country, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
                        .params(runId, workspaceId, s.ip(), s.score(), s.events(), clip(s.country(), 80), now).update();
            }
        }
    }

    static String ipsIn(List<String> evidence) {
        Set<String> ips = new LinkedHashSet<>();
        for (String line : evidence) {
            Matcher m = IPV4.matcher(line);
            while (m.find() && ips.size() < 50) {
                if (IpClassifier.isLiteral(m.group(1))) {
                    ips.add(m.group(1));
                }
            }
        }
        // Spaces around every address make "contains this exact address" a simple LIKE.
        return ips.isEmpty() ? "" : " " + String.join(" ", ips) + " ";
    }

    public Page search(long workspaceId, Filter f) {
        StringBuilder where = new StringBuilder(" WHERE f.workspace_id = ?");
        List<Object> params = new ArrayList<>();
        params.add(workspaceId);
        if (f.text() != null) {
            String like = "%" + escape(f.text().toLowerCase(Locale.ROOT)) + "%";
            where.append(" AND (LOWER(f.title) LIKE ? ESCAPE '!' OR LOWER(f.description) LIKE ? ESCAPE '!'")
                    .append(" OR LOWER(f.evidence) LIKE ? ESCAPE '!' OR LOWER(f.mitre) LIKE ? ESCAPE '!'")
                    .append(" OR LOWER(r.file_name) LIKE ? ESCAPE '!')");
            for (int i = 0; i < 5; i++) {
                params.add(like);
            }
        }
        add(where, params, " AND f.severity = ?", f.severity());
        add(where, params, " AND f.status = ?", f.status());
        if (f.assignee() != null) {
            if (f.assignee() == 0) {
                where.append(" AND f.assignee IS NULL");
            } else {
                add(where, params, " AND f.assignee = ?", f.assignee());
            }
        }
        add(where, params, " AND r.created_by = ?", f.createdBy());
        if (f.ip() != null) {
            where.append(" AND f.ips LIKE ? ESCAPE '!'");
            params.add("% " + escape(f.ip()) + " %");
        }
        add(where, params, " AND f.rule_id = ?", f.rule());
        add(where, params, " AND f.created_at >= ?", offset(f.from()));
        add(where, params, " AND f.created_at <= ?", offset(f.to()));
        if (!f.includeArchived()) {
            where.append(" AND r.archived = FALSE");
        }
        String from = " FROM finding f JOIN analysis_run r ON r.id = f.run_id";
        long total = db.sql("SELECT COUNT(*)" + from + where).params(params).query(Long.class).single();
        List<Object> paged = new ArrayList<>(params);
        paged.add(Math.max(1, Math.min(f.limit(), 500)));
        paged.add(Math.max(0, f.offset()));
        List<Case> items = db.sql(SELECT + where + " ORDER BY f.created_at DESC, f.severity_rank, f.id DESC LIMIT ? OFFSET ?")
                .params(paged).query(this::row).list();
        return new Page(total, items);
    }

    private static final String SELECT = """
            SELECT f.*, r.file_name, r.source, r.archived, a.display_name AS assignee_name, c.display_name AS creator_name
            FROM finding f JOIN analysis_run r ON r.id = f.run_id
            LEFT JOIN app_user a ON a.id = f.assignee LEFT JOIN app_user c ON c.id = r.created_by""";

    public Optional<Case> find(long workspaceId, long id) {
        return db.sql(SELECT + " WHERE f.workspace_id = ? AND f.id = ?").params(workspaceId, id).query(this::row).optional();
    }

    public void update(long workspaceId, long id, Status status, Long assignee) {
        db.sql("UPDATE finding SET status = ?, assignee = ?, updated_at = ? WHERE workspace_id = ? AND id = ?")
                .params(status.name(), assignee, TeamRepository.now(), workspaceId, id).update();
    }

    /** When someone leaves a workspace, their cases go back to unassigned. */
    public void unassign(long workspaceId, long userId) {
        db.sql("UPDATE finding SET assignee = NULL WHERE workspace_id = ? AND assignee = ?").params(workspaceId, userId).update();
    }

    public void addNote(long findingId, long userId, String body) {
        db.sql("INSERT INTO finding_note (finding_id, user_id, body, created_at) VALUES (?, ?, ?, ?)")
                .params(findingId, userId, body, TeamRepository.now()).update();
    }

    public List<Note> notes(long findingId) {
        return db.sql("""
                        SELECT n.id, n.user_id, u.display_name, n.body, n.created_at FROM finding_note n
                        LEFT JOIN app_user u ON u.id = n.user_id WHERE n.finding_id = ? ORDER BY n.created_at, n.id""")
                .param(findingId)
                .query((rs, i) -> new Note(rs.getLong("id"), rs.getObject("user_id", Long.class),
                        rs.getString("display_name"), rs.getString("body"), TeamRepository.instant(rs, "created_at")))
                .list();
    }

    public List<Point> since(long workspaceId, Instant since) {
        return db.sql("""
                        SELECT title, severity, status, hits, created_at FROM finding
                        WHERE workspace_id = ? AND created_at >= ? ORDER BY created_at DESC LIMIT 20000""")
                .params(workspaceId, offset(since))
                .query((rs, i) -> new Point(rs.getString("title"), rs.getString("severity"), rs.getString("status"),
                        rs.getInt("hits"), TeamRepository.instant(rs, "created_at")))
                .list();
    }

    public List<Offender> topOffenders(long workspaceId, Instant since, int limit) {
        return db.sql("""
                        SELECT ip, SUM(events) AS total, MAX(score) AS score, COUNT(*) AS sightings, MAX(country) AS country
                        FROM run_offender WHERE workspace_id = ? AND created_at >= ?
                        GROUP BY ip ORDER BY MAX(score) DESC, SUM(events) DESC, ip LIMIT ?""")
                .params(workspaceId, offset(since), limit)
                .query((rs, i) -> new Offender(rs.getString("ip"), rs.getLong("total"), rs.getInt("score"),
                        rs.getInt("sightings"), rs.getString("country")))
                .list();
    }

    private Case row(ResultSet rs, int i) throws SQLException {
        String ips = rs.getString("ips").trim();
        return new Case(rs.getLong("id"), rs.getLong("run_id"), rs.getString("rule_id"), rs.getString("title"),
                rs.getString("severity"), rs.getString("mitre"), rs.getInt("hits"), rs.getString("description"),
                rs.getString("recommendation"), read(rs.getString("evidence")),
                ips.isEmpty() ? List.of() : List.of(ips.split(" ")), rs.getString("status"),
                rs.getObject("assignee", Long.class), rs.getString("assignee_name"), rs.getString("file_name"),
                rs.getString("source"), rs.getString("creator_name"), rs.getBoolean("archived"),
                TeamRepository.instant(rs, "created_at"), TeamRepository.instant(rs, "updated_at"));
    }

    private static void add(StringBuilder where, List<Object> params, String clause, Object value) {
        if (value != null) {
            where.append(clause);
            params.add(value);
        }
    }

    private static OffsetDateTime offset(Instant t) {
        return t == null ? null : t.atOffset(ZoneOffset.UTC);
    }

    private static String escape(String s) {
        return s.replace("!", "!!").replace("%", "!%").replace("_", "!_");
    }

    private static String clip(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }

    private String write(List<String> list) {
        try {
            return json.writeValueAsString(list);
        } catch (Exception e) {
            return "[]";
        }
    }

    private List<String> read(String text) {
        try {
            return List.of(json.readValue(text, String[].class));
        } catch (Exception e) {
            return List.of();
        }
    }
}
