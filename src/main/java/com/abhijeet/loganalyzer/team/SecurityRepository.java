package com.abhijeet.loganalyzer.team;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

/** Account security data: profile, 2FA, sessions, sign-in history, password resets and API keys. */
@Repository
public class SecurityRepository {

    public record Security(String totpSecret, boolean totpEnabled, long totpLastStep, String recoveryCodes,
                           String theme, String dashboardLayout) {
    }

    public record Session(long id, long userId, String ip, String userAgent, Instant createdAt, Instant lastSeen) {
    }

    public record Login(String ip, String userAgent, boolean success, String reason, Instant at) {
    }

    public record ApiKey(long id, long workspaceId, String name, String prefix, String role, long createdBy,
                         String createdByName, Instant createdAt, Instant lastUsedAt) {
    }

    private final JdbcClient db;

    public SecurityRepository(JdbcClient db) {
        this.db = db;
    }

    // ---------------------------------------------------------------- account

    public Security security(long userId) {
        return db.sql("SELECT totp_secret, totp_enabled, totp_last_step, recovery_codes, theme, dashboard_layout FROM app_user WHERE id = ?")
                .param(userId)
                .query((rs, n) -> new Security(rs.getString("totp_secret"), rs.getBoolean("totp_enabled"),
                        rs.getLong("totp_last_step"), rs.getString("recovery_codes"), rs.getString("theme"),
                        rs.getString("dashboard_layout")))
                .single();
    }

    public void updateProfile(long userId, String name, String theme, String layout) {
        db.sql("UPDATE app_user SET display_name = ?, theme = ?, dashboard_layout = ? WHERE id = ?")
                .params(name, theme, layout, userId).update();
    }

    public void setPassword(long userId, String hash) {
        db.sql("UPDATE app_user SET password_hash = ? WHERE id = ?").params(hash, userId).update();
    }

    public void setTotpSecret(long userId, String secret) {
        db.sql("UPDATE app_user SET totp_secret = ?, totp_enabled = FALSE WHERE id = ?").params(secret, userId).update();
    }

    public void enableTotp(long userId, long step, String recoveryHashes) {
        db.sql("UPDATE app_user SET totp_enabled = TRUE, totp_last_step = ?, recovery_codes = ? WHERE id = ?")
                .params(step, recoveryHashes, userId).update();
    }

    public void disableTotp(long userId) {
        db.sql("UPDATE app_user SET totp_enabled = FALSE, totp_secret = NULL, recovery_codes = NULL, totp_last_step = 0 WHERE id = ?")
                .param(userId).update();
    }

    /** Marks a code as used; false when another request used it (or a later one) first. */
    public boolean useStep(long userId, long step) {
        return db.sql("UPDATE app_user SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?")
                .params(step, userId, step).update() == 1;
    }

    /** Replaces the recovery codes only if nobody else changed them meanwhile, so each works once. */
    public boolean replaceRecoveryCodes(long userId, String before, String after) {
        return db.sql("UPDATE app_user SET recovery_codes = ? WHERE id = ? AND recovery_codes = ?")
                .params(after, userId, before).update() == 1;
    }

    // --------------------------------------------------------------- sessions

    public void createSession(long userId, String tokenHash, String ip, String userAgent) {
        OffsetDateTime now = TeamRepository.now();
        db.sql("INSERT INTO user_session (user_id, token_hash, ip, user_agent, created_at, last_seen) VALUES (?, ?, ?, ?, ?, ?)")
                .params(userId, tokenHash, clip(ip, 45), clip(userAgent, 200), now, now).update();
    }

    public Optional<Session> session(String tokenHash) {
        return db.sql("SELECT * FROM user_session WHERE token_hash = ?").param(tokenHash).query(this::sessionRow).optional();
    }

    public List<Session> sessions(long userId) {
        return db.sql("SELECT * FROM user_session WHERE user_id = ? ORDER BY last_seen DESC, id DESC LIMIT 50")
                .param(userId).query(this::sessionRow).list();
    }

    private Session sessionRow(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        return new Session(rs.getLong("id"), rs.getLong("user_id"), rs.getString("ip"), rs.getString("user_agent"),
                TeamRepository.instant(rs, "created_at"), TeamRepository.instant(rs, "last_seen"));
    }

    public void touchSession(long id) {
        db.sql("UPDATE user_session SET last_seen = ? WHERE id = ?").params(TeamRepository.now(), id).update();
    }

    public boolean deleteSession(long userId, long id) {
        return db.sql("DELETE FROM user_session WHERE user_id = ? AND id = ?").params(userId, id).update() > 0;
    }

    public void deleteSessionByToken(String tokenHash) {
        db.sql("DELETE FROM user_session WHERE token_hash = ?").param(tokenHash).update();
    }

    /** Signs the user out everywhere except the session with this token (pass null for everywhere). */
    public int deleteSessionsExcept(long userId, String tokenHash) {
        return db.sql("DELETE FROM user_session WHERE user_id = ? AND token_hash <> ?")
                .params(userId, tokenHash == null ? "" : tokenHash).update();
    }

    // ---------------------------------------------------------- sign-in audit

    public void recordLogin(Long userId, String email, String ip, String userAgent, boolean success, String reason) {
        db.sql("INSERT INTO login_event (user_id, email, ip, user_agent, success, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
                .params(userId, clip(email, 254), clip(ip, 45), clip(userAgent, 200), success, reason, TeamRepository.now()).update();
    }

    /** Wrong passwords or codes for one account since a time, whichever address they came from. */
    public int recentFailures(String email, Instant since) {
        return db.sql("SELECT COUNT(*) FROM login_event WHERE email = ? AND success = FALSE AND reason <> 'locked' AND created_at >= ?")
                .params(email, since.atOffset(ZoneOffset.UTC)).query(Integer.class).single();
    }

    public List<Login> logins(long userId) {
        return db.sql("SELECT ip, user_agent, success, reason, created_at FROM login_event WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 100")
                .param(userId)
                .query((rs, n) -> new Login(rs.getString("ip"), rs.getString("user_agent"), rs.getBoolean("success"),
                        rs.getString("reason"), TeamRepository.instant(rs, "created_at")))
                .list();
    }

    public int deleteLoginsBefore(Instant before) {
        return db.sql("DELETE FROM login_event WHERE created_at < ?").param(before.atOffset(ZoneOffset.UTC)).update();
    }

    // --------------------------------------------------------- password reset

    public void createReset(long userId, String tokenHash, Instant expires) {
        db.sql("DELETE FROM password_reset WHERE user_id = ?").param(userId).update();
        db.sql("INSERT INTO password_reset (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
                .params(tokenHash, userId, expires.atOffset(ZoneOffset.UTC)).update();
    }

    /** Uses up a reset token: returns the user once, or empty when unknown, expired or already used. */
    public Optional<Long> consumeReset(String tokenHash) {
        Optional<Long> user = db.sql("SELECT user_id FROM password_reset WHERE token_hash = ? AND expires_at > ?")
                .params(tokenHash, TeamRepository.now()).query(Long.class).optional();
        int removed = db.sql("DELETE FROM password_reset WHERE token_hash = ?").param(tokenHash).update();
        return removed == 1 ? user : Optional.empty();
    }

    // --------------------------------------------------------------- API keys

    private static final String KEYS = """
            SELECT k.*, u.display_name FROM api_key k JOIN app_user u ON u.id = k.created_by""";

    public void createApiKey(long workspaceId, String name, String hash, String prefix, Role role, long userId) {
        db.sql("INSERT INTO api_key (workspace_id, name, key_hash, key_prefix, role, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
                .params(workspaceId, name, hash, prefix, role.name(), userId, TeamRepository.now()).update();
    }

    public List<ApiKey> apiKeys(long workspaceId) {
        return db.sql(KEYS + " WHERE k.workspace_id = ? ORDER BY k.created_at DESC, k.id DESC")
                .param(workspaceId).query(this::keyRow).list();
    }

    public Optional<ApiKey> apiKeyByHash(String hash) {
        return db.sql(KEYS + " WHERE k.key_hash = ?").param(hash).query(this::keyRow).optional();
    }

    public void touchApiKey(long id) {
        db.sql("UPDATE api_key SET last_used_at = ? WHERE id = ?").params(TeamRepository.now(), id).update();
    }

    public boolean deleteApiKey(long workspaceId, long id) {
        return db.sql("DELETE FROM api_key WHERE workspace_id = ? AND id = ?").params(workspaceId, id).update() > 0;
    }

    private ApiKey keyRow(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        return new ApiKey(rs.getLong("id"), rs.getLong("workspace_id"), rs.getString("name"), rs.getString("key_prefix"),
                rs.getString("role"), rs.getLong("created_by"), rs.getString("display_name"),
                TeamRepository.instant(rs, "created_at"), TeamRepository.instant(rs, "last_used_at"));
    }

    private static String clip(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }
}
