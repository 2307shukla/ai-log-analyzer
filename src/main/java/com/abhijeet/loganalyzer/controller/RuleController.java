package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.model.CustomRule;
import com.abhijeet.loganalyzer.model.LogEvent;
import com.abhijeet.loganalyzer.model.Severity;
import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.service.CustomRuleEngine;
import com.abhijeet.loganalyzer.service.LogStore;
import com.abhijeet.loganalyzer.team.Role;
import com.abhijeet.loganalyzer.team.RuleRepository;
import com.abhijeet.loganalyzer.team.TeamRepository;
import com.abhijeet.loganalyzer.team.WorkspaceAccess;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The detection rule builder: a workspace's own rules, applied on top of the built-in ones whenever a
 * member analyses a log in that workspace. Every change is versioned and can be rolled back.
 */
@Tag(name = "Detection rules", description = "Custom detection rules with versions and a test run")
@RestController
@RequestMapping("/api/workspaces/{ws}/rules")
public class RuleController {

    public record RuleBody(String name, String description, String severity, String field, String operator,
                           String value, Integer threshold, String groupBy, Integer windowMinutes, String mitre,
                           String recommendation, Boolean enabled) {
    }

    static final int MAX_RULES = 100;

    private final RuleRepository rules;
    private final TeamRepository team;
    private final WorkspaceAccess access;
    private final LogStore store;

    public RuleController(RuleRepository rules, TeamRepository team, WorkspaceAccess access, LogStore store) {
        this.rules = rules;
        this.team = team;
        this.access = access;
        this.store = store;
    }

    @Operation(summary = "The workspace's rules")
    @GetMapping
    public List<CustomRule> list(@PathVariable long ws) {
        access.require(ws, Role.VIEWER);
        return rules.list(ws);
    }

    @Operation(summary = "Add a rule (analyst)")
    @PostMapping
    public ResponseEntity<CustomRule> create(@PathVariable long ws, @RequestBody RuleBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        if (rules.list(ws).size() >= MAX_RULES) {
            throw ApiException.badRequest("A workspace can have at most " + MAX_RULES + " rules.");
        }
        CustomRule saved = rules.create(ws, toRule(0, body), ctx.userId());
        team.audit(ws, ctx.userId(), "rule.create", saved.name());
        return ResponseEntity.status(HttpStatus.CREATED).body(saved);
    }

    @Operation(summary = "Change a rule (analyst); saves a new version")
    @PutMapping("/{id}")
    public CustomRule update(@PathVariable long ws, @PathVariable long id, @RequestBody RuleBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        find(ws, id);
        CustomRule saved = rules.update(ws, id, toRule(id, body), ctx.userId());
        team.audit(ws, ctx.userId(), "rule.update", saved.name() + " v" + saved.version());
        return saved;
    }

    @Operation(summary = "Delete a rule (analyst)")
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable long ws, @PathVariable long id) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        CustomRule rule = find(ws, id);
        rules.delete(ws, id);
        team.audit(ws, ctx.userId(), "rule.delete", rule.name());
        return ResponseEntity.noContent().build();
    }

    @Operation(summary = "Every saved version of a rule")
    @GetMapping("/{id}/versions")
    public List<RuleRepository.Version> versions(@PathVariable long ws, @PathVariable long id) {
        access.require(ws, Role.VIEWER);
        find(ws, id);
        return rules.versions(id);
    }

    @Operation(summary = "Restore an earlier version (analyst); saved as a new version")
    @PostMapping("/{id}/versions/{version}/restore")
    public CustomRule restore(@PathVariable long ws, @PathVariable long id, @PathVariable int version) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        find(ws, id);
        CustomRule old = rules.atVersion(id, version).orElseThrow(() -> ApiException.notFound("No such version."));
        CustomRule saved = rules.update(ws, id, old, ctx.userId());
        team.audit(ws, ctx.userId(), "rule.restore", saved.name() + " v" + version + " -> v" + saved.version());
        return saved;
    }

    /** Runs a draft rule against the log loaded in your session, without saving it. */
    @Operation(summary = "Try a rule on the log loaded in your session, without saving it")
    @PostMapping("/test")
    public Map<String, Object> test(@PathVariable long ws, @RequestBody RuleBody body, HttpServletRequest request) {
        access.require(ws, Role.VIEWER);
        CustomRule rule = toRule(0, body);
        HttpSession session = request.getSession(false);
        String sessionId = session == null ? null : session.getId();
        if (store.isEmpty(sessionId)) {
            throw ApiException.badRequest("Load a log in the analyzer first, then test the rule on it.");
        }
        List<LogEvent> events = store.get(sessionId);
        CustomRuleEngine.Result result = CustomRuleEngine.run(events, rule);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("file", store.name(sessionId));
        out.put("events", events.size());
        out.put("matched", result.matched());
        out.put("peak", result.peak());
        out.put("fires", result.finding() != null);
        out.put("timedOut", result.timedOut());
        out.put("finding", result.finding());
        return out;
    }

    private CustomRule find(long ws, long id) {
        return rules.find(ws, id).orElseThrow(() -> ApiException.notFound("Rule not found."));
    }

    static CustomRule toRule(long id, RuleBody b) {
        if (b == null) {
            throw ApiException.badRequest("Send the rule as JSON.");
        }
        CustomRule rule;
        try {
            String name = b.name() == null ? "" : b.name().trim();
            rule = new CustomRule(id, name, trim(b.description(), 500),
                    CustomRule.parse(Severity.class, b.severity() == null ? "medium" : b.severity(), "severity"),
                    CustomRule.parse(CustomRule.Field.class, b.field() == null ? "raw" : b.field(), "field"),
                    CustomRule.parse(CustomRule.Operator.class, b.operator() == null ? "contains" : b.operator(), "operator"),
                    b.value() == null ? "" : b.value(),
                    b.threshold() == null ? 1 : b.threshold(),
                    CustomRule.parse(CustomRule.GroupBy.class, b.groupBy() == null ? "none" : b.groupBy(), "group by"),
                    b.windowMinutes() == null ? 0 : b.windowMinutes(),
                    blankToNull(trim(b.mitre(), 120)), trim(b.recommendation(), 500),
                    b.enabled() == null || b.enabled(), 0);
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest(e.getMessage());
        }
        String problem = CustomRuleEngine.problem(rule);
        if (problem != null) {
            throw ApiException.badRequest(problem);
        }
        return rule;
    }

    private static String trim(String s, int max) {
        if (s == null) {
            return null;
        }
        String t = s.trim();
        return t.length() > max ? t.substring(0, max) : t;
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }
}
