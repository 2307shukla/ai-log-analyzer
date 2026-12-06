package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.security.IpAllowlist;
import com.abhijeet.loganalyzer.team.Role;
import com.abhijeet.loganalyzer.team.SettingsRepository;
import com.abhijeet.loganalyzer.team.TeamRepository;
import com.abhijeet.loganalyzer.team.WorkspaceAccess;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.ZoneId;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** General workspace settings: display timezone, data-retention policy and the network allowlist. */
@Tag(name = "Settings", description = "Workspace timezone, retention policy and IP allowlist")
@RestController
@RequestMapping("/api/workspaces/{ws}/settings")
public class SettingsController {

    /** The retention and archive choices offered in the UI, in days. */
    static final List<Integer> RETENTION_CHOICES = List.of(30, 90, 180, 365);

    public record SettingsBody(String timezone, Integer retentionDays, Integer archiveDays, String ipAllowlist) {
    }

    private final SettingsRepository settings;
    private final TeamRepository team;
    private final WorkspaceAccess access;

    public SettingsController(SettingsRepository settings, TeamRepository team, WorkspaceAccess access) {
        this.settings = settings;
        this.team = team;
        this.access = access;
    }

    @Operation(summary = "The workspace's settings")
    @GetMapping
    public Map<String, Object> get(@PathVariable long ws) {
        access.require(ws, Role.VIEWER);
        return view(settings.get(ws));
    }

    @Operation(summary = "Change the timezone, retention policy or IP allowlist (admin)")
    @PutMapping
    public Map<String, Object> update(@PathVariable long ws, @RequestBody SettingsBody body, HttpServletRequest request) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ADMIN);
        SettingsRepository.Settings current = settings.get(ws);

        String timezone = current.timezone();
        if (body.timezone() != null) {
            if (!ZoneId.getAvailableZoneIds().contains(body.timezone())) {
                throw ApiException.badRequest("Unknown timezone. Use an IANA name like Europe/London or UTC.");
            }
            timezone = body.timezone();
        }
        int retention = body.retentionDays() == null ? current.retentionDays() : body.retentionDays();
        int archive = body.archiveDays() == null ? current.archiveDays() : body.archiveDays();
        if (!RETENTION_CHOICES.contains(retention)) {
            throw ApiException.badRequest("Retention must be one of " + RETENTION_CHOICES + " days.");
        }
        if (archive != 0 && !RETENTION_CHOICES.contains(archive)) {
            throw ApiException.badRequest("Archive must be 0 (never) or one of " + RETENTION_CHOICES + " days.");
        }
        if (archive != 0 && archive > retention) {
            throw ApiException.badRequest("Archiving must happen before deletion: set it to fewer days than retention.");
        }
        settings.update(ws, timezone, retention, archive);

        if (body.ipAllowlist() != null) {
            String list;
            try {
                list = String.join("\n", IpAllowlist.normalise(body.ipAllowlist()));
            } catch (IllegalArgumentException e) {
                throw ApiException.badRequest(e.getMessage());
            }
            // Refuse a list that would lock the person changing it out of their own workspace.
            if (!list.isEmpty() && !IpAllowlist.allows(list, access.clientIp(request))) {
                throw ApiException.badRequest("That allowlist would block your own address (" + access.clientIp(request) + ").");
            }
            settings.setAllowlist(ws, list);
        }
        team.audit(ws, ctx.userId(), "settings.update", "retention " + retention + "d, archive " + archive + "d");
        return view(settings.get(ws));
    }

    private static Map<String, Object> view(SettingsRepository.Settings s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("timezone", s.timezone());
        m.put("retentionDays", s.retentionDays());
        m.put("archiveDays", s.archiveDays());
        m.put("ipAllowlist", s.ipAllowlist() == null ? "" : s.ipAllowlist());
        m.put("retentionChoices", RETENTION_CHOICES);
        return m;
    }
}
