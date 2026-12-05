package com.abhijeet.loganalyzer.team;

import com.abhijeet.loganalyzer.model.CustomRule;
import com.abhijeet.loganalyzer.model.Severity;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** A workspace's detection rules. Every save keeps a JSON snapshot, so changes can be reviewed and restored. */
@Repository
public class RuleRepository {

    public record Version(int version, Map<String, Object> rule, Long changedBy, String changedByName, Instant changedAt) {
    }

    private final JdbcClient db;
    private final ObjectMapper json = new ObjectMapper();

    public RuleRepository(JdbcClient db) {
        this.db = db;
    }

    public List<CustomRule> list(long workspaceId) {
        return db.sql("SELECT * FROM detection_rule WHERE workspace_id = ? ORDER BY id").param(workspaceId)
                .query(this::rule).list();
    }

    public List<CustomRule> enabled(long workspaceId) {
        return list(workspaceId).stream().filter(CustomRule::enabled).toList();
    }

    public Optional<CustomRule> find(long workspaceId, long ruleId) {
        return db.sql("SELECT * FROM detection_rule WHERE workspace_id = ? AND id = ?").params(workspaceId, ruleId)
                .query(this::rule).optional();
    }

    @Transactional
    public CustomRule create(long workspaceId, CustomRule r, long userId) {
        long id = TeamRepository.insert(db.sql("""
                        INSERT INTO detection_rule (workspace_id, name, description, severity, match_field, operator,
                          match_value, threshold, group_by, window_minutes, mitre, recommendation, enabled, version,
                          updated_by, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)""")
                .params(workspaceId, r.name().trim(), r.description(), r.severity().name(), r.field().name(),
                        r.operator().name(), r.value(), r.threshold(), r.groupBy().name(), r.windowMinutes(),
                        r.mitre(), r.recommendation(), r.enabled(), userId, TeamRepository.now()));
        CustomRule saved = find(workspaceId, id).orElseThrow();
        snapshot(saved, userId);
        return saved;
    }

    @Transactional
    public CustomRule update(long workspaceId, long ruleId, CustomRule r, long userId) {
        db.sql("""
                        UPDATE detection_rule SET name = ?, description = ?, severity = ?, match_field = ?, operator = ?,
                          match_value = ?, threshold = ?, group_by = ?, window_minutes = ?, mitre = ?, recommendation = ?,
                          enabled = ?, version = version + 1, updated_by = ?, updated_at = ?
                        WHERE workspace_id = ? AND id = ?""")
                .params(r.name().trim(), r.description(), r.severity().name(), r.field().name(), r.operator().name(),
                        r.value(), r.threshold(), r.groupBy().name(), r.windowMinutes(), r.mitre(), r.recommendation(),
                        r.enabled(), userId, TeamRepository.now(), workspaceId, ruleId)
                .update();
        CustomRule saved = find(workspaceId, ruleId).orElseThrow();
        snapshot(saved, userId);
        return saved;
    }

    public boolean delete(long workspaceId, long ruleId) {
        return db.sql("DELETE FROM detection_rule WHERE workspace_id = ? AND id = ?").params(workspaceId, ruleId).update() > 0;
    }

    public List<Version> versions(long ruleId) {
        return db.sql("""
                        SELECT v.version, v.snapshot, v.changed_by, u.display_name, v.changed_at
                        FROM detection_rule_version v LEFT JOIN app_user u ON u.id = v.changed_by
                        WHERE v.rule_id = ? ORDER BY v.version DESC""")
                .param(ruleId)
                .query((rs, n) -> new Version(rs.getInt("version"), parse(rs.getString("snapshot")),
                        (Long) rs.getObject("changed_by", Long.class), rs.getString("display_name"),
                        TeamRepository.instant(rs, "changed_at")))
                .list();
    }

    /** The rule as it was at one version, for restoring it. */
    public Optional<CustomRule> atVersion(long ruleId, int version) {
        return db.sql("SELECT snapshot FROM detection_rule_version WHERE rule_id = ? AND version = ?")
                .params(ruleId, version).query(String.class).optional()
                .map(this::parse)
                .map(m -> new CustomRule(ruleId, (String) m.get("name"), (String) m.get("description"),
                        Severity.valueOf((String) m.get("severity")),
                        CustomRule.Field.valueOf((String) m.get("field")),
                        CustomRule.Operator.valueOf((String) m.get("operator")),
                        (String) m.get("value"), ((Number) m.get("threshold")).intValue(),
                        CustomRule.GroupBy.valueOf((String) m.get("groupBy")),
                        ((Number) m.get("windowMinutes")).intValue(), (String) m.get("mitre"),
                        (String) m.get("recommendation"), Boolean.TRUE.equals(m.get("enabled")), version));
    }

    private void snapshot(CustomRule rule, long userId) {
        try {
            db.sql("INSERT INTO detection_rule_version (rule_id, version, snapshot, changed_by, changed_at) VALUES (?, ?, ?, ?, ?)")
                    .params(rule.id(), rule.version(), json.writeValueAsString(rule), userId, TeamRepository.now())
                    .update();
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> parse(String snapshot) {
        try {
            return json.readValue(snapshot, Map.class);
        } catch (Exception e) {
            return Map.of();
        }
    }

    private CustomRule rule(ResultSet rs, int row) throws SQLException {
        return new CustomRule(
                rs.getLong("id"),
                rs.getString("name"),
                rs.getString("description"),
                Severity.valueOf(rs.getString("severity")),
                CustomRule.Field.valueOf(rs.getString("match_field")),
                CustomRule.Operator.valueOf(rs.getString("operator")),
                rs.getString("match_value"),
                rs.getInt("threshold"),
                CustomRule.GroupBy.valueOf(rs.getString("group_by")),
                rs.getInt("window_minutes"),
                rs.getString("mitre"),
                rs.getString("recommendation"),
                rs.getBoolean("enabled"),
                rs.getInt("version"));
    }
}
