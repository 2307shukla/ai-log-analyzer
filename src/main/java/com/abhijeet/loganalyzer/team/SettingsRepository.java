package com.abhijeet.loganalyzer.team;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

/** Workspace settings, saved searches and the data clean-up behind the retention policy. */
@Repository
public class SettingsRepository {

    public record Settings(String timezone, int retentionDays, int archiveDays, String ipAllowlist) {
    }

    public record SavedSearch(long id, String name, String query, Instant createdAt) {
    }

    public record WorkspacePolicy(long id, int retentionDays, int archiveDays) {
    }

    private final JdbcClient db;

    public SettingsRepository(JdbcClient db) {
        this.db = db;
    }

    public Settings get(long workspaceId) {
        return db.sql("SELECT timezone, retention_days, archive_days, ip_allowlist FROM workspace WHERE id = ?")
                .param(workspaceId)
                .query((rs, n) -> new Settings(rs.getString("timezone"), rs.getInt("retention_days"),
                        rs.getInt("archive_days"), rs.getString("ip_allowlist")))
                .single();
    }

    public void update(long workspaceId, String timezone, int retentionDays, int archiveDays) {
        db.sql("UPDATE workspace SET timezone = ?, retention_days = ?, archive_days = ? WHERE id = ?")
                .params(timezone, retentionDays, archiveDays, workspaceId).update();
    }

    public void setAllowlist(long workspaceId, String list) {
        db.sql("UPDATE workspace SET ip_allowlist = ? WHERE id = ?").params(list, workspaceId).update();
    }

    public String allowlist(long workspaceId) {
        return db.sql("SELECT ip_allowlist FROM workspace WHERE id = ?").param(workspaceId)
                .query((rs, n) -> rs.getString(1) == null ? "" : rs.getString(1)).optional().orElse("");
    }

    public List<WorkspacePolicy> policies() {
        return db.sql("SELECT id, retention_days, archive_days FROM workspace")
                .query((rs, n) -> new WorkspacePolicy(rs.getLong("id"), rs.getInt("retention_days"), rs.getInt("archive_days")))
                .list();
    }

    /** Hides old analyses from the default views. */
    public int archiveRuns(long workspaceId, Instant before) {
        return db.sql("UPDATE analysis_run SET archived = TRUE WHERE workspace_id = ? AND archived = FALSE AND created_at < ?")
                .params(workspaceId, before.atOffset(ZoneOffset.UTC)).update();
    }

    /** Deletes old analyses (with their findings and notes), except those with a case still being investigated. */
    public int deleteRuns(long workspaceId, Instant before) {
        return db.sql("""
                        DELETE FROM analysis_run WHERE workspace_id = ? AND created_at < ?
                        AND id NOT IN (SELECT run_id FROM finding WHERE workspace_id = ? AND status = 'INVESTIGATING')""")
                .params(workspaceId, before.atOffset(ZoneOffset.UTC), workspaceId).update();
    }

    public int deleteAudit(long workspaceId, Instant before) {
        return db.sql("DELETE FROM audit_event WHERE workspace_id = ? AND created_at < ?")
                .params(workspaceId, before.atOffset(ZoneOffset.UTC)).update();
    }

    // --------------------------------------------------------- saved searches

    public List<SavedSearch> searches(long workspaceId, long userId) {
        return db.sql("SELECT id, name, query, created_at FROM saved_search WHERE workspace_id = ? AND user_id = ? ORDER BY name, id")
                .params(workspaceId, userId)
                .query((rs, n) -> new SavedSearch(rs.getLong("id"), rs.getString("name"), rs.getString("query"),
                        TeamRepository.instant(rs, "created_at")))
                .list();
    }

    public void saveSearch(long workspaceId, long userId, String name, String query) {
        db.sql("INSERT INTO saved_search (workspace_id, user_id, name, query, created_at) VALUES (?, ?, ?, ?, ?)")
                .params(workspaceId, userId, name, query, TeamRepository.now()).update();
    }

    public boolean deleteSearch(long workspaceId, long userId, long id) {
        return db.sql("DELETE FROM saved_search WHERE workspace_id = ? AND user_id = ? AND id = ?")
                .params(workspaceId, userId, id).update() > 0;
    }
}
