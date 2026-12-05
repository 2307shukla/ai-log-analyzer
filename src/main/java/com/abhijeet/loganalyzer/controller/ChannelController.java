package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.model.Finding;
import com.abhijeet.loganalyzer.model.Severity;
import com.abhijeet.loganalyzer.notify.NotificationService;
import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.team.ChannelRepository;
import com.abhijeet.loganalyzer.team.ChannelRepository.Channel;
import com.abhijeet.loganalyzer.team.Role;
import com.abhijeet.loganalyzer.team.TeamRepository;
import com.abhijeet.loganalyzer.team.WorkspaceAccess;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Where a workspace's alerts go: Slack, Microsoft Teams, a signed webhook or email. Members see the
 * channels with their URLs masked; only admins add, change, test or remove them.
 */
@Tag(name = "Alert channels", description = "Slack, Teams, webhook and email alerts")
@RestController
@RequestMapping("/api/workspaces/{ws}/channels")
public class ChannelController {

    public record ChannelBody(String kind, String name, String target, String minSeverity, Boolean enabled) {
    }

    static final int MAX_CHANNELS = 10;

    private final ChannelRepository channels;
    private final NotificationService notifications;
    private final TeamRepository team;
    private final WorkspaceAccess access;

    public ChannelController(ChannelRepository channels, NotificationService notifications, TeamRepository team,
                             WorkspaceAccess access) {
        this.channels = channels;
        this.notifications = notifications;
        this.team = team;
        this.access = access;
    }

    @Operation(summary = "The workspace's alert channels (targets masked)")
    @GetMapping
    public Map<String, Object> list(@PathVariable long ws) {
        access.require(ws, Role.VIEWER);
        return Map.of("channels", channels.list(ws).stream().map(ChannelController::view).toList(),
                "emailAvailable", notifications.emailAvailable());
    }

    @Operation(summary = "Add a channel (admin). A webhook channel's signing secret is shown once.")
    @PostMapping
    public ResponseEntity<Map<String, Object>> create(@PathVariable long ws, @RequestBody ChannelBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ADMIN);
        if (body == null) {
            throw ApiException.badRequest("Send the channel as JSON.");
        }
        ChannelRepository.Kind kind;
        Severity min;
        try {
            kind = com.abhijeet.loganalyzer.model.CustomRule.parse(ChannelRepository.Kind.class, body.kind(), "kind");
            min = com.abhijeet.loganalyzer.model.CustomRule.parse(Severity.class,
                    body.minSeverity() == null ? "high" : body.minSeverity(), "minimum severity");
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest("Kind must be slack, teams, webhook or email; minimum severity critical, high, medium or low.");
        }
        String name = name(body.name(), kind);
        String problem = notifications.problem(kind, body.target());
        if (problem != null) {
            throw ApiException.badRequest(problem);
        }
        if (channels.list(ws).size() >= MAX_CHANNELS) {
            throw ApiException.badRequest("A workspace can have at most " + MAX_CHANNELS + " alert channels.");
        }
        String secret = kind == ChannelRepository.Kind.WEBHOOK ? NotificationService.newSecret() : null;
        long id = channels.create(ws, kind, name, body.target().trim(), secret, min);
        team.audit(ws, ctx.userId(), "channel.create", kind.name().toLowerCase() + " " + name);
        Map<String, Object> out = new LinkedHashMap<>(view(channels.find(ws, id).orElseThrow()));
        if (secret != null) {
            out.put("secret", secret);
            out.put("note", "Copy the signing secret now. It is not shown again.");
        }
        return ResponseEntity.status(HttpStatus.CREATED).body(out);
    }

    @Operation(summary = "Rename, change the minimum severity, or turn a channel on or off (admin)")
    @PatchMapping("/{id}")
    public Map<String, Object> update(@PathVariable long ws, @PathVariable long id, @RequestBody ChannelBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ADMIN);
        Channel c = find(ws, id);
        Severity min = c.minSeverity();
        if (body.minSeverity() != null) {
            try {
                min = com.abhijeet.loganalyzer.model.CustomRule.parse(Severity.class, body.minSeverity(), "minimum severity");
            } catch (IllegalArgumentException e) {
                throw ApiException.badRequest("Minimum severity must be critical, high, medium or low.");
            }
        }
        String name = body.name() == null ? c.name() : name(body.name(), c.kind());
        boolean enabled = body.enabled() == null ? c.enabled() : body.enabled();
        channels.update(ws, id, name, min, enabled);
        team.audit(ws, ctx.userId(), "channel.update", name + (enabled ? "" : " (off)"));
        return view(find(ws, id));
    }

    @Operation(summary = "Remove a channel (admin)")
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable long ws, @PathVariable long id) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ADMIN);
        Channel c = find(ws, id);
        channels.delete(ws, id);
        team.audit(ws, ctx.userId(), "channel.delete", c.name());
        return ResponseEntity.noContent().build();
    }

    @Operation(summary = "Send a test alert now (admin)")
    @PostMapping("/{id}/test")
    public NotificationService.SendResult test(@PathVariable long ws, @PathVariable long id) {
        access.require(ws, Role.ADMIN);
        Channel c = find(ws, id);
        String wsName = team.findWorkspace(ws).map(TeamRepository.Workspace::name).orElse("workspace");
        Finding sample = new Finding("TEST_ALERT", "Test alert from AI Log Analyzer", Severity.HIGH, null, 1,
                "This is a test. If you can read it, alerts reach this channel.", List.of(),
                "Nothing to do.");
        return notifications.send(c, new NotificationService.AlertEvent(ws, wsName, "test", "test", "HIGH", 50,
                List.of(sample)));
    }

    private Channel find(long ws, long id) {
        return channels.find(ws, id).orElseThrow(() -> ApiException.notFound("Channel not found."));
    }

    static Map<String, Object> view(Channel c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.id());
        m.put("kind", c.kind().name().toLowerCase());
        m.put("name", c.name());
        m.put("target", c.masked());
        m.put("minSeverity", c.minSeverity().name().toLowerCase());
        m.put("enabled", c.enabled());
        m.put("createdAt", c.createdAt());
        return m;
    }

    private static String name(String name, ChannelRepository.Kind kind) {
        String n = name == null ? "" : name.trim();
        if (n.isEmpty()) {
            n = kind.name().charAt(0) + kind.name().substring(1).toLowerCase();
        }
        if (n.length() > 80) {
            throw ApiException.badRequest("The name can be at most 80 characters.");
        }
        return n;
    }
}
