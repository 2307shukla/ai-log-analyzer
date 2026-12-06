package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.model.CustomRule;
import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.service.RuleTemplates;
import com.abhijeet.loganalyzer.service.RuleTemplates.Template;
import com.abhijeet.loganalyzer.service.SigmaConverter;
import com.abhijeet.loganalyzer.team.Role;
import com.abhijeet.loganalyzer.team.RuleRepository;
import com.abhijeet.loganalyzer.team.TeamRepository;
import com.abhijeet.loganalyzer.team.WorkspaceAccess;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The rule marketplace: ready-made community rule templates to import with one click, bulk import and
 * export of a workspace's own rules, and a one-click enable/disable.
 */
@Tag(name = "Rule marketplace", description = "Community rule templates, import, export and quick toggles")
@RestController
@RequestMapping("/api/workspaces/{ws}/rules")
public class RuleMarketplaceController {

    public record ImportBody(List<RuleController.RuleBody> rules) {
    }

    public record ToggleBody(Boolean enabled) {
    }

    public record SigmaBody(String yaml) {
    }

    private final RuleRepository rules;
    private final TeamRepository team;
    private final WorkspaceAccess access;

    public RuleMarketplaceController(RuleRepository rules, TeamRepository team, WorkspaceAccess access) {
        this.rules = rules;
        this.team = team;
        this.access = access;
    }

    @Operation(summary = "The built-in community rule templates (same for every workspace)")
    @GetMapping("/templates")
    public List<Map<String, Object>> templates(@PathVariable long ws) {
        access.require(ws, Role.VIEWER);
        return RuleTemplates.ALL.stream().map(t -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", t.id());
            m.put("category", t.category());
            m.put("name", t.rule().name());
            m.put("description", t.rule().description());
            m.put("severity", t.rule().severity().name().toLowerCase(Locale.ROOT));
            m.put("mitre", t.rule().mitre());
            return m;
        }).toList();
    }

    @Operation(summary = "Import a template by id into this workspace (analyst)")
    @PostMapping("/templates/{id}/import")
    public org.springframework.http.ResponseEntity<CustomRule> importTemplate(@PathVariable long ws, @PathVariable String id) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        Template t = RuleTemplates.byId(id);
        if (t == null) {
            throw ApiException.notFound("No such template.");
        }
        room(ws, 1);
        CustomRule saved = rules.create(ws, t.rule(), ctx.userId());
        team.audit(ws, ctx.userId(), "rule.import_template", t.id());
        return org.springframework.http.ResponseEntity.status(201).body(saved);
    }

    @Operation(summary = "Export the workspace's rules as JSON (the body accepted by import)")
    @GetMapping("/export")
    public Map<String, Object> export(@PathVariable long ws) {
        access.require(ws, Role.VIEWER);
        return Map.of("rules", rules.list(ws).stream().map(RuleMarketplaceController::toBody).toList());
    }

    @Operation(summary = "Import many rules from an export (analyst). Invalid rules are skipped and reported.")
    @PostMapping("/import")
    public Map<String, Object> importRules(@PathVariable long ws, @RequestBody ImportBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        if (body == null || body.rules() == null || body.rules().isEmpty()) {
            throw ApiException.badRequest("Send a rules array to import.");
        }
        if (body.rules().size() > 100) {
            throw ApiException.badRequest("Import at most 100 rules at a time.");
        }
        room(ws, body.rules().size());
        int imported = 0;
        List<String> skipped = new ArrayList<>();
        for (RuleController.RuleBody r : body.rules()) {
            try {
                rules.create(ws, RuleController.toRule(0, r), ctx.userId());
                imported++;
            } catch (ApiException e) {
                skipped.add((r == null || r.name() == null ? "unnamed" : r.name()) + ": " + e.getMessage());
            }
        }
        team.audit(ws, ctx.userId(), "rule.import", imported + " rules");
        return Map.of("imported", imported, "skipped", skipped);
    }

    @Operation(summary = "Preview converting Sigma YAML rules to this engine's rules, without saving (viewer)")
    @PostMapping("/sigma/preview")
    public Map<String, Object> sigmaPreview(@PathVariable long ws, @RequestBody SigmaBody body) {
        access.require(ws, Role.VIEWER);
        return sigmaResult(SigmaConverter.convert(body == null ? null : body.yaml()), false);
    }

    @Operation(summary = "Import Sigma YAML rules (analyst). Rules the converter can't express are skipped and reported.")
    @PostMapping("/sigma/import")
    public Map<String, Object> sigmaImport(@PathVariable long ws, @RequestBody SigmaBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        List<SigmaConverter.Converted> converted = SigmaConverter.convert(body == null ? null : body.yaml());
        long supported = converted.stream().filter(SigmaConverter.Converted::supported).count();
        room(ws, (int) supported);
        int imported = 0;
        for (SigmaConverter.Converted c : converted) {
            if (c.supported() && c.rule() != null) {
                try {
                    rules.create(ws, c.rule(), ctx.userId());
                    imported++;
                } catch (ApiException ignored) {
                    // counted as not-imported in the result below
                }
            }
        }
        if (imported > 0) {
            team.audit(ws, ctx.userId(), "rule.import_sigma", imported + " Sigma rules");
        }
        Map<String, Object> out = new LinkedHashMap<>(sigmaResult(converted, true));
        out.put("imported", imported);
        return out;
    }

    private static Map<String, Object> sigmaResult(List<SigmaConverter.Converted> converted, boolean importing) {
        List<Map<String, Object>> items = converted.stream().map(c -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("title", c.title());
            m.put("supported", c.supported());
            if (c.reason() != null) {
                m.put("note", c.reason());
            }
            if (c.supported() && c.rule() != null) {
                m.put("field", c.rule().field().name().toLowerCase(Locale.ROOT));
                m.put("operator", c.rule().operator().name().toLowerCase(Locale.ROOT));
                m.put("value", c.rule().value());
                m.put("severity", c.rule().severity().name().toLowerCase(Locale.ROOT));
                m.put("mitre", c.rule().mitre());
            }
            return m;
        }).toList();
        return Map.of("total", converted.size(),
                "supported", converted.stream().filter(SigmaConverter.Converted::supported).count(),
                "rules", items);
    }

    @Operation(summary = "Turn a rule on or off without editing it (analyst)")
    @PutMapping("/{id}/enabled")
    public CustomRule toggle(@PathVariable long ws, @PathVariable long id, @RequestBody ToggleBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        CustomRule rule = rules.find(ws, id).orElseThrow(() -> ApiException.notFound("Rule not found."));
        boolean enabled = body == null || body.enabled() == null || body.enabled();
        CustomRule updated = new CustomRule(rule.id(), rule.name(), rule.description(), rule.severity(), rule.field(),
                rule.operator(), rule.value(), rule.threshold(), rule.groupBy(), rule.windowMinutes(), rule.mitre(),
                rule.recommendation(), enabled, rule.version());
        CustomRule saved = rules.update(ws, id, updated, ctx.userId());
        team.audit(ws, ctx.userId(), "rule.toggle", rule.name() + (enabled ? " on" : " off"));
        return saved;
    }

    private void room(long ws, int adding) {
        if (rules.list(ws).size() + adding > RuleController.MAX_RULES) {
            throw ApiException.badRequest("A workspace can have at most " + RuleController.MAX_RULES
                    + " rules; this would exceed that.");
        }
    }


    static RuleController.RuleBody toBody(CustomRule r) {
        return new RuleController.RuleBody(r.name(), r.description(), r.severity().name().toLowerCase(Locale.ROOT),
                r.field().name().toLowerCase(Locale.ROOT), r.operator().name().toLowerCase(Locale.ROOT), r.value(),
                r.threshold(), r.groupBy().name().toLowerCase(Locale.ROOT), r.windowMinutes(), r.mitre(),
                r.recommendation(), r.enabled());
    }
}
