package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.team.IocRepository;
import com.abhijeet.loganalyzer.team.Role;
import com.abhijeet.loganalyzer.team.TeamRepository;
import com.abhijeet.loganalyzer.team.WorkspaceAccess;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A workspace's own indicators of compromise (bad IPs, domains, strings). Every analysis in the
 * workspace checks the log against them, next to the public threat feeds.
 */
@Tag(name = "Threat intel", description = "Workspace indicators of compromise")
@RestController
@RequestMapping("/api/workspaces/{ws}/iocs")
public class IocController {

    public record IocBody(String kind, String value, String note) {
    }

    /** One indicator per line, optionally followed by a note after a '#'. */
    public record BulkBody(String kind, String text) {
    }

    static final int MAX_BULK = 1_000;

    private final IocRepository iocs;
    private final TeamRepository team;
    private final WorkspaceAccess access;

    public IocController(IocRepository iocs, TeamRepository team, WorkspaceAccess access) {
        this.iocs = iocs;
        this.team = team;
        this.access = access;
    }

    @Operation(summary = "The workspace's indicators")
    @GetMapping
    public List<IocRepository.Ioc> list(@PathVariable long ws) {
        access.require(ws, Role.VIEWER);
        return iocs.list(ws);
    }

    @Operation(summary = "Add an indicator (analyst)")
    @PostMapping
    public ResponseEntity<Map<String, Object>> add(@PathVariable long ws, @RequestBody IocBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        IocRepository.Kind kind = kind(body == null ? null : body.kind());
        String value;
        try {
            value = IocRepository.normalise(kind, body.value());
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest(e.getMessage());
        }
        if (iocs.count(ws) >= IocRepository.MAX_PER_WORKSPACE) {
            throw ApiException.badRequest("A workspace can have at most " + IocRepository.MAX_PER_WORKSPACE + " indicators.");
        }
        if (!iocs.add(ws, kind, value, note(body.note()), ctx.userId())) {
            throw new ApiException(HttpStatus.CONFLICT, "That indicator is already in the list.");
        }
        team.audit(ws, ctx.userId(), "ioc.add", kind.name().toLowerCase() + " " + value);
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("kind", kind.name(), "value", value));
    }

    @Operation(summary = "Add many indicators of one kind, one per line (analyst)")
    @PostMapping("/bulk")
    public Map<String, Object> bulk(@PathVariable long ws, @RequestBody BulkBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        IocRepository.Kind kind = kind(body == null ? null : body.kind());
        String text = body.text() == null ? "" : body.text();
        String[] lines = text.split("\\R");
        if (lines.length > MAX_BULK) {
            throw ApiException.badRequest("Add at most " + MAX_BULK + " indicators at a time.");
        }
        int added = 0;
        int duplicates = 0;
        List<String> rejected = new ArrayList<>();
        int room = IocRepository.MAX_PER_WORKSPACE - iocs.count(ws);
        for (String line : lines) {
            String raw = line.strip();
            if (raw.isEmpty() || raw.startsWith("#")) {
                continue;
            }
            String note = null;
            int hash = raw.indexOf(" #");
            if (hash > 0) {
                note = note(raw.substring(hash + 2));
                raw = raw.substring(0, hash).strip();
            }
            String value;
            try {
                value = IocRepository.normalise(kind, raw);
            } catch (IllegalArgumentException e) {
                if (rejected.size() < 20) {
                    rejected.add(raw.length() > 60 ? raw.substring(0, 60) + "…" : raw);
                }
                continue;
            }
            if (added >= room) {
                break;
            }
            if (iocs.add(ws, kind, value, note, ctx.userId())) {
                added++;
            } else {
                duplicates++;
            }
        }
        if (added > 0) {
            team.audit(ws, ctx.userId(), "ioc.bulk_add", added + " " + kind.name().toLowerCase() + " indicators");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("added", added);
        out.put("duplicates", duplicates);
        out.put("rejected", rejected);
        return out;
    }

    @Operation(summary = "Remove an indicator (analyst)")
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable long ws, @PathVariable long id) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        if (!iocs.delete(ws, id)) {
            throw ApiException.notFound("Indicator not found.");
        }
        team.audit(ws, ctx.userId(), "ioc.delete", "id " + id);
        return ResponseEntity.noContent().build();
    }

    private static IocRepository.Kind kind(String value) {
        try {
            return com.abhijeet.loganalyzer.model.CustomRule.parse(IocRepository.Kind.class, value, "kind");
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest("Kind must be ip, domain or text.");
        }
    }

    private static String note(String note) {
        if (note == null || note.isBlank()) {
            return null;
        }
        String n = note.strip();
        return n.length() > 200 ? n.substring(0, 200) : n;
    }
}
