package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.security.Tokens;
import com.abhijeet.loganalyzer.team.Role;
import com.abhijeet.loganalyzer.team.SecurityRepository;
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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * API keys for a workspace. A key authenticates scripts against this workspace's REST API with
 * {@code Authorization: Bearer lap_…}; it carries a role (viewer or analyst) and never more rights
 * than the key's role. The key is shown once; only its SHA-256 and a short prefix are stored.
 */
@Tag(name = "API keys", description = "Programmatic access to a workspace's API")
@RestController
@RequestMapping("/api/workspaces/{ws}/api-keys")
public class ApiKeyController {

    public record KeyBody(String name, String role) {
    }

    static final int MAX_KEYS = 10;

    private final SecurityRepository security;
    private final TeamRepository team;
    private final WorkspaceAccess access;

    public ApiKeyController(SecurityRepository security, TeamRepository team, WorkspaceAccess access) {
        this.security = security;
        this.team = team;
        this.access = access;
    }

    @Operation(summary = "The workspace's API keys (prefixes only)")
    @GetMapping
    public List<Map<String, Object>> list(@PathVariable long ws) {
        access.require(ws, Role.ADMIN);
        return security.apiKeys(ws).stream().map(ApiKeyController::view).toList();
    }

    @Operation(summary = "Create a key (admin). Role is viewer or analyst. The key is shown once.")
    @PostMapping
    public ResponseEntity<Map<String, Object>> create(@PathVariable long ws, @RequestBody KeyBody body) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ADMIN);
        String name = body == null || body.name() == null ? "" : body.name().trim();
        if (name.isEmpty() || name.length() > 80) {
            throw ApiException.badRequest("Give the key a name of 1 to 80 characters.");
        }
        Role role;
        try {
            role = Role.parse(body.role() == null ? "viewer" : body.role());
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest("Role must be viewer or analyst.");
        }
        if (role.atLeast(Role.ADMIN)) {
            throw ApiException.badRequest("API keys can be viewer or analyst only.");
        }
        if (security.apiKeys(ws).size() >= MAX_KEYS) {
            throw ApiException.badRequest("A workspace can have at most " + MAX_KEYS + " API keys.");
        }
        String key = Tokens.random("lap_", 24);
        security.createApiKey(ws, name, Tokens.sha256(key), key.substring(0, 11), role, ctx.userId());
        team.audit(ws, ctx.userId(), "api_key.create", name + " (" + role.name().toLowerCase(Locale.ROOT) + ")");
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("key", key, "prefix", key.substring(0, 11),
                "role", role.name().toLowerCase(Locale.ROOT), "note", "Copy this key now. It is not shown again."));
    }

    @Operation(summary = "Revoke a key (admin)")
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable long ws, @PathVariable long id) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ADMIN);
        if (!security.deleteApiKey(ws, id)) {
            throw ApiException.notFound("API key not found.");
        }
        team.audit(ws, ctx.userId(), "api_key.revoke", "id " + id);
        return ResponseEntity.noContent().build();
    }

    static Map<String, Object> view(SecurityRepository.ApiKey k) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", k.id());
        m.put("name", k.name());
        m.put("prefix", k.prefix());
        m.put("role", k.role().toLowerCase(Locale.ROOT));
        m.put("createdBy", k.createdByName());
        m.put("createdAt", k.createdAt());
        m.put("lastUsedAt", k.lastUsedAt());
        return m;
    }
}
