package com.abhijeet.loganalyzer.team;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

/** Users, workspaces, memberships and the audit trail. Plain SQL through JdbcClient. */
@Repository
public class TeamRepository {

    public record AppUser(long id, String email, String displayName, String passwordHash, Instant createdAt) {
    }

    public record Workspace(long id, String name, String ingestKeyPrefix, Instant createdAt) {
    }

    public record WorkspaceWithRole(long id, String name, Role role) {
    }

    public record Member(long userId, String email, String displayName, Role role, Instant joinedAt) {
    }

    public record AuditEntry(long id, Long userId, String userName, String action, String detail, Instant at) {
    }

    private final JdbcClient db;

    public TeamRepository(JdbcClient db) {
        this.db = db;
    }

    static OffsetDateTime now() {
        return OffsetDateTime.now(ZoneOffset.UTC);
    }

    static Instant instant(java.sql.ResultSet rs, String column) throws java.sql.SQLException {
        OffsetDateTime t = rs.getObject(column, OffsetDateTime.class);
        return t == null ? null : t.toInstant();
    }

    static long insert(JdbcClient.StatementSpec statement) {
        KeyHolder keys = new GeneratedKeyHolder();
        statement.update(keys, "id");
        Number id = keys.getKey();
        if (id == null) {
            throw new IllegalStateException("No id returned");
        }
        return id.longValue();
    }

    // ------------------------------------------------------------------ users

    public long createUser(String email, String displayName, String passwordHash) {
        return insert(db.sql("INSERT INTO app_user (email, password_hash, display_name, created_at) VALUES (?, ?, ?, ?)")
                .params(email, passwordHash, displayName, now()));
    }

    public Optional<AppUser> findUserByEmail(String email) {
        return db.sql("SELECT * FROM app_user WHERE email = ?").param(email).query(this::user).optional();
    }

    public Optional<AppUser> findUser(long id) {
        return db.sql("SELECT * FROM app_user WHERE id = ?").param(id).query(this::user).optional();
    }

    private AppUser user(java.sql.ResultSet rs, int row) throws java.sql.SQLException {
        return new AppUser(rs.getLong("id"), rs.getString("email"), rs.getString("display_name"),
                rs.getString("password_hash"), instant(rs, "created_at"));
    }

    // ------------------------------------------------------------- workspaces

    @Transactional
    public long createWorkspace(String name, long ownerId) {
        long id = insert(db.sql("INSERT INTO workspace (name, created_at) VALUES (?, ?)").params(name, now()));
        addMember(id, ownerId, Role.OWNER);
        return id;
    }

    public Optional<Workspace> findWorkspace(long id) {
        return db.sql("SELECT id, name, ingest_key_prefix, created_at FROM workspace WHERE id = ?").param(id)
                .query((rs, n) -> new Workspace(rs.getLong("id"), rs.getString("name"),
                        rs.getString("ingest_key_prefix"), instant(rs, "created_at")))
                .optional();
    }

    public void renameWorkspace(long id, String name) {
        db.sql("UPDATE workspace SET name = ? WHERE id = ?").params(name, id).update();
    }

    public void deleteWorkspace(long id) {
        db.sql("DELETE FROM workspace WHERE id = ?").param(id).update();
    }

    public List<WorkspaceWithRole> workspacesOf(long userId) {
        return db.sql("""
                        SELECT w.id, w.name, m.role FROM workspace w JOIN membership m ON m.workspace_id = w.id
                        WHERE m.user_id = ? ORDER BY w.name, w.id""")
                .param(userId)
                .query((rs, n) -> new WorkspaceWithRole(rs.getLong("id"), rs.getString("name"),
                        Role.valueOf(rs.getString("role"))))
                .list();
    }

    /** Stores only the SHA-256 of the ingest key, plus its first characters so people can tell keys apart. */
    public void setIngestKey(long workspaceId, String keyHash, String prefix) {
        db.sql("UPDATE workspace SET ingest_key_hash = ?, ingest_key_prefix = ? WHERE id = ?")
                .params(keyHash, prefix, workspaceId).update();
    }

    public Optional<Long> workspaceForIngestKey(String keyHash) {
        return db.sql("SELECT id FROM workspace WHERE ingest_key_hash = ?").param(keyHash)
                .query(Long.class).optional();
    }

    // ---------------------------------------------------------------- members

    public void addMember(long workspaceId, long userId, Role role) {
        db.sql("INSERT INTO membership (workspace_id, user_id, role, created_at) VALUES (?, ?, ?, ?)")
                .params(workspaceId, userId, role.name(), now()).update();
    }

    public Optional<Role> roleOf(long workspaceId, long userId) {
        return db.sql("SELECT role FROM membership WHERE workspace_id = ? AND user_id = ?")
                .params(workspaceId, userId).query(String.class).optional().map(Role::valueOf);
    }

    public void setRole(long workspaceId, long userId, Role role) {
        db.sql("UPDATE membership SET role = ? WHERE workspace_id = ? AND user_id = ?")
                .params(role.name(), workspaceId, userId).update();
    }

    public void removeMember(long workspaceId, long userId) {
        db.sql("DELETE FROM membership WHERE workspace_id = ? AND user_id = ?").params(workspaceId, userId).update();
    }

    public int countOwners(long workspaceId) {
        return db.sql("SELECT COUNT(*) FROM membership WHERE workspace_id = ? AND role = 'OWNER'")
                .param(workspaceId).query(Integer.class).single();
    }

    public List<Member> members(long workspaceId) {
        return db.sql("""
                        SELECT u.id, u.email, u.display_name, m.role, m.created_at FROM membership m
                        JOIN app_user u ON u.id = m.user_id WHERE m.workspace_id = ? ORDER BY m.created_at, u.id""")
                .param(workspaceId)
                .query((rs, n) -> new Member(rs.getLong("id"), rs.getString("email"), rs.getString("display_name"),
                        Role.valueOf(rs.getString("role")), instant(rs, "created_at")))
                .list();
    }

    // ------------------------------------------------------------------ audit

    public void audit(Long workspaceId, Long userId, String action, String detail) {
        String clipped = detail == null ? null : (detail.length() > 500 ? detail.substring(0, 497) + "..." : detail);
        db.sql("INSERT INTO audit_event (workspace_id, user_id, action, detail, created_at) VALUES (?, ?, ?, ?, ?)")
                .params(workspaceId, userId, action, clipped, now()).update();
    }

    public List<AuditEntry> auditTrail(long workspaceId, int limit) {
        return db.sql("""
                        SELECT a.id, a.user_id, u.display_name, a.action, a.detail, a.created_at FROM audit_event a
                        LEFT JOIN app_user u ON u.id = a.user_id WHERE a.workspace_id = ?
                        ORDER BY a.created_at DESC, a.id DESC LIMIT ?""")
                .params(workspaceId, limit)
                .query((rs, n) -> new AuditEntry(rs.getLong("id"), (Long) rs.getObject("user_id", Long.class),
                        rs.getString("display_name"), rs.getString("action"), rs.getString("detail"),
                        instant(rs, "created_at")))
                .list();
    }
}
