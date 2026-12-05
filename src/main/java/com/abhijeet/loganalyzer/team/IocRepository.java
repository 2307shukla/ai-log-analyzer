package com.abhijeet.loganalyzer.team;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Locale;

/** Indicators of compromise a team tracks: addresses, domains and text fragments to look for. */
@Repository
public class IocRepository {

    public enum Kind { IP, DOMAIN, TEXT }

    public record Ioc(long id, Kind kind, String value, String note, Instant createdAt) {
    }

    public static final int MAX_PER_WORKSPACE = 5_000;

    private final JdbcClient db;

    public IocRepository(JdbcClient db) {
        this.db = db;
    }

    public List<Ioc> list(long workspaceId) {
        return db.sql("SELECT id, kind, ioc_value, note, created_at FROM ioc WHERE workspace_id = ? ORDER BY id DESC")
                .param(workspaceId)
                .query((rs, n) -> new Ioc(rs.getLong("id"), Kind.valueOf(rs.getString("kind")),
                        rs.getString("ioc_value"), rs.getString("note"), TeamRepository.instant(rs, "created_at")))
                .list();
    }

    public int count(long workspaceId) {
        return db.sql("SELECT COUNT(*) FROM ioc WHERE workspace_id = ?").param(workspaceId).query(Integer.class).single();
    }

    /** Adds one indicator; returns false when the workspace already has it. */
    public boolean add(long workspaceId, Kind kind, String value, String note, long userId) {
        int existing = db.sql("SELECT COUNT(*) FROM ioc WHERE workspace_id = ? AND kind = ? AND ioc_value = ?")
                .params(workspaceId, kind.name(), value).query(Integer.class).single();
        if (existing > 0) {
            return false;
        }
        db.sql("INSERT INTO ioc (workspace_id, kind, ioc_value, note, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)")
                .params(workspaceId, kind.name(), value, note, userId, TeamRepository.now()).update();
        return true;
    }

    public boolean delete(long workspaceId, long id) {
        return db.sql("DELETE FROM ioc WHERE workspace_id = ? AND id = ?").params(workspaceId, id).update() > 0;
    }

    /**
     * Normalises one indicator, or explains why it is not one. IP addresses must be literal,
     * domains are lower-cased and checked for shape, text is kept as written.
     */
    public static String normalise(Kind kind, String raw) {
        String v = raw == null ? "" : raw.trim();
        if (v.isEmpty() || v.length() > 255) {
            throw new IllegalArgumentException("An indicator must be 1 to 255 characters.");
        }
        return switch (kind) {
            case IP -> {
                if (!com.abhijeet.loganalyzer.service.IpClassifier.isLiteral(v)) {
                    throw new IllegalArgumentException("'" + clip(v) + "' is not an IP address.");
                }
                yield v.toLowerCase(Locale.ROOT);
            }
            case DOMAIN -> {
                String d = v.toLowerCase(Locale.ROOT).replaceAll("^\\*\\.", "");
                if (!d.matches("([a-z0-9-]{1,63}\\.)+[a-z]{2,63}")) {
                    throw new IllegalArgumentException("'" + clip(v) + "' is not a domain name.");
                }
                yield d;
            }
            case TEXT -> {
                if (v.length() < 4) {
                    throw new IllegalArgumentException("A text indicator needs at least 4 characters.");
                }
                yield v;
            }
        };
    }

    private static String clip(String v) {
        return v.length() > 40 ? v.substring(0, 40) + "..." : v;
    }
}
