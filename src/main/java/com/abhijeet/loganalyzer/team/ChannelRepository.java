package com.abhijeet.loganalyzer.team;

import com.abhijeet.loganalyzer.model.Severity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/** Where a workspace's alerts go: Slack, Microsoft Teams, a signed webhook, or email. */
@Repository
public class ChannelRepository {

    public enum Kind { SLACK, TEAMS, WEBHOOK, EMAIL }

    /**
     * @param target the webhook URL or email address. Webhook URLs carry a secret token, so they are
     *               never returned by the API; see {@link #masked()}.
     * @param secret the HMAC key for signed webhooks, null for other kinds
     */
    public record Channel(long id, long workspaceId, Kind kind, String name, String target, String secret,
                          Severity minSeverity, boolean enabled, Instant createdAt) {

        /** The target with its secret part hidden, safe to show to members. */
        public String masked() {
            if (kind == Kind.EMAIL) {
                return target;
            }
            try {
                java.net.URI uri = java.net.URI.create(target);
                String path = uri.getPath() == null ? "" : uri.getPath();
                String tail = path.length() > 4 ? path.substring(path.length() - 4) : "";
                return uri.getScheme() + "://" + uri.getHost() + "/…" + tail;
            } catch (IllegalArgumentException e) {
                return "(hidden)";
            }
        }
    }

    private final JdbcClient db;

    public ChannelRepository(JdbcClient db) {
        this.db = db;
    }

    public List<Channel> list(long workspaceId) {
        return db.sql("SELECT * FROM notification_channel WHERE workspace_id = ? ORDER BY id").param(workspaceId)
                .query(this::channel).list();
    }

    public Optional<Channel> find(long workspaceId, long id) {
        return db.sql("SELECT * FROM notification_channel WHERE workspace_id = ? AND id = ?").params(workspaceId, id)
                .query(this::channel).optional();
    }

    public long create(long workspaceId, Kind kind, String name, String target, String secret, Severity minSeverity) {
        return TeamRepository.insert(db.sql("""
                        INSERT INTO notification_channel (workspace_id, kind, name, target, secret, min_severity, enabled, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, TRUE, ?)""")
                .params(workspaceId, kind.name(), name, target, secret, minSeverity.name(), TeamRepository.now()));
    }

    public void update(long workspaceId, long id, String name, Severity minSeverity, boolean enabled) {
        db.sql("UPDATE notification_channel SET name = ?, min_severity = ?, enabled = ? WHERE workspace_id = ? AND id = ?")
                .params(name, minSeverity.name(), enabled, workspaceId, id).update();
    }

    public boolean delete(long workspaceId, long id) {
        return db.sql("DELETE FROM notification_channel WHERE workspace_id = ? AND id = ?").params(workspaceId, id).update() > 0;
    }

    private Channel channel(java.sql.ResultSet rs, int row) throws java.sql.SQLException {
        return new Channel(rs.getLong("id"), rs.getLong("workspace_id"), Kind.valueOf(rs.getString("kind")),
                rs.getString("name"), rs.getString("target"), rs.getString("secret"),
                Severity.valueOf(rs.getString("min_severity")), rs.getBoolean("enabled"),
                TeamRepository.instant(rs, "created_at"));
    }
}
