package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.team.FindingRepository;
import com.abhijeet.loganalyzer.team.FindingRepository.Case;
import com.abhijeet.loganalyzer.team.FindingRepository.Filter;
import com.abhijeet.loganalyzer.team.Role;
import com.abhijeet.loganalyzer.team.SettingsRepository;
import com.abhijeet.loganalyzer.team.TeamRepository;
import com.abhijeet.loganalyzer.team.WorkspaceAccess;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Case management and search over a workspace's stored findings. Every analysis run in a workspace
 * saves its findings as cases, which analysts triage (open, investigating, resolved, false positive),
 * assign and annotate. The same store powers advanced search and saved searches.
 */
@Tag(name = "Cases", description = "Triage, assign and search findings")
@RestController
@RequestMapping("/api/workspaces/{ws}/findings")
public class CaseController {

    public record StatusBody(String status, Long assignee) {
    }

    public record NoteBody(String body) {
    }

    public record SearchBody(String name, String query) {
    }

    private final FindingRepository findings;
    private final SettingsRepository settings;
    private final TeamRepository team;
    private final WorkspaceAccess access;

    public CaseController(FindingRepository findings, SettingsRepository settings, TeamRepository team,
                          WorkspaceAccess access) {
        this.findings = findings;
        this.settings = settings;
        this.team = team;
        this.access = access;
    }

    @Operation(summary = "Search findings. Filters: q, severity, status, assignee (0 = unassigned), ip, rule, "
            + "from/to (ISO time), archived, limit, offset.")
    @GetMapping
    public Map<String, Object> search(@PathVariable long ws,
                                      @RequestParam(required = false) String q,
                                      @RequestParam(required = false) String severity,
                                      @RequestParam(required = false) String status,
                                      @RequestParam(required = false) Long assignee,
                                      @RequestParam(required = false) String ip,
                                      @RequestParam(required = false) String rule,
                                      @RequestParam(required = false) String from,
                                      @RequestParam(required = false) String to,
                                      @RequestParam(defaultValue = "false") boolean archived,
                                      @RequestParam(defaultValue = "50") int limit,
                                      @RequestParam(defaultValue = "0") int offset) {
        access.require(ws, Role.VIEWER);
        Filter filter = new Filter(clean(q), severity(severity), status(status), assignee, null, clean(ip), clean(rule),
                time(from, "from"), time(to, "to"), archived, limit, offset);
        FindingRepository.Page page = findings.search(ws, filter);
        return Map.of("total", page.total(), "findings", page.items().stream().map(CaseController::view).toList());
    }

    @Operation(summary = "One finding with its notes")
    @GetMapping("/{id}")
    public Map<String, Object> get(@PathVariable long ws, @PathVariable long id) {
        access.require(ws, Role.VIEWER);
        Case c = find(ws, id);
        Map<String, Object> out = new LinkedHashMap<>(view(c));
        out.put("notes", findings.notes(id).stream().map(n -> Map.of("user", n.userName() == null ? "" : n.userName(),
                "body", n.body(), "at", n.at())).toList());
        return out;
    }

    @Operation(summary = "Set a finding's status (open, investigating, resolved, false_positive) and assignee (analyst)")
    @PutMapping("/{id}/status")
    public Map<String, Object> setStatus(@PathVariable long ws, @PathVariable long id, @RequestBody StatusBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        find(ws, id);
        FindingRepository.Status status;
        try {
            status = FindingRepository.Status.valueOf(body.status().trim().toUpperCase(Locale.ROOT));
        } catch (Exception e) {
            throw ApiException.badRequest("Status must be open, investigating, resolved or false_positive.");
        }
        Long assignee = body.assignee();
        if (assignee != null && assignee != 0 && team.roleOf(ws, assignee).isEmpty()) {
            throw ApiException.badRequest("That person is not a member of this workspace.");
        }
        findings.update(ws, id, status, assignee == null || assignee == 0 ? null : assignee);
        team.audit(ws, ctx.userId(), "case.status", "#" + id + " -> " + status.name().toLowerCase(Locale.ROOT));
        return get(ws, id);
    }

    @Operation(summary = "Add an investigation note to a finding (analyst)")
    @PostMapping("/{id}/notes")
    public Map<String, Object> addNote(@PathVariable long ws, @PathVariable long id, @RequestBody NoteBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        find(ws, id);
        String text = body == null || body.body() == null ? "" : body.body().trim();
        if (text.isEmpty() || text.length() > 2000) {
            throw ApiException.badRequest("A note must be 1 to 2000 characters.");
        }
        findings.addNote(id, ctx.userId(), text);
        return get(ws, id);
    }

    // ---------------------------------------------------------- saved searches

    @Operation(summary = "Your saved searches in this workspace")
    @GetMapping("/saved")
    public List<SettingsRepository.SavedSearch> saved(@PathVariable long ws) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.VIEWER);
        return settings.searches(ws, ctx.userId());
    }

    @Operation(summary = "Save a search (its query string)")
    @PostMapping("/saved")
    public ResponseEntity<List<SettingsRepository.SavedSearch>> save(@PathVariable long ws, @RequestBody SearchBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.VIEWER);
        String name = body == null || body.name() == null ? "" : body.name().trim();
        String query = body == null || body.query() == null ? "" : body.query().trim();
        if (name.isEmpty() || name.length() > 80) {
            throw ApiException.badRequest("Give the search a name of 1 to 80 characters.");
        }
        if (query.length() > 1000) {
            throw ApiException.badRequest("That search is too long.");
        }
        if (settings.searches(ws, ctx.userId()).size() >= 50) {
            throw ApiException.badRequest("You can save at most 50 searches per workspace.");
        }
        settings.saveSearch(ws, ctx.userId(), name, query);
        return ResponseEntity.status(201).body(settings.searches(ws, ctx.userId()));
    }

    @Operation(summary = "Delete a saved search")
    @DeleteMapping("/saved/{id}")
    public ResponseEntity<Void> deleteSaved(@PathVariable long ws, @PathVariable long id) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.VIEWER);
        if (!settings.deleteSearch(ws, ctx.userId(), id)) {
            throw ApiException.notFound("Saved search not found.");
        }
        return ResponseEntity.noContent().build();
    }

    private Case find(long ws, long id) {
        return findings.find(ws, id).orElseThrow(() -> ApiException.notFound("Finding not found."));
    }

    static Map<String, Object> view(Case c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.id());
        m.put("rule", c.rule());
        m.put("title", c.title());
        m.put("severity", c.severity());
        m.put("mitre", c.mitre());
        m.put("hits", c.hits());
        m.put("description", c.description());
        m.put("recommendation", c.recommendation());
        m.put("evidence", c.evidence());
        m.put("ips", c.ips());
        m.put("status", c.status().toLowerCase(Locale.ROOT));
        m.put("assigneeId", c.assigneeId());
        m.put("assignee", c.assigneeName());
        m.put("file", c.fileName());
        m.put("source", c.source());
        m.put("createdBy", c.createdByName());
        m.put("createdAt", c.createdAt());
        m.put("updatedAt", c.updatedAt());
        return m;
    }

    private static String clean(String s) {
        if (s == null) {
            return null;
        }
        String t = s.trim();
        return t.isEmpty() ? null : (t.length() > 200 ? t.substring(0, 200) : t);
    }

    private static String severity(String s) {
        if (s == null || s.isBlank()) {
            return null;
        }
        String v = s.trim().toUpperCase(Locale.ROOT);
        if (!List.of("CRITICAL", "HIGH", "MEDIUM", "LOW").contains(v)) {
            throw ApiException.badRequest("Severity must be critical, high, medium or low.");
        }
        return v;
    }

    private static String status(String s) {
        if (s == null || s.isBlank()) {
            return null;
        }
        try {
            return FindingRepository.Status.valueOf(s.trim().toUpperCase(Locale.ROOT)).name();
        } catch (Exception e) {
            throw ApiException.badRequest("Status must be open, investigating, resolved or false_positive.");
        }
    }

    private static Instant time(String value, String field) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(value.trim());
        } catch (DateTimeParseException e) {
            throw ApiException.badRequest("The " + field + " date must be ISO-8601, e.g. 2026-01-31T00:00:00Z.");
        }
    }
}
