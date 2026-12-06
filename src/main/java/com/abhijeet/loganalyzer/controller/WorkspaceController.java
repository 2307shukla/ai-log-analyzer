package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.security.CurrentUser;
import com.abhijeet.loganalyzer.team.FindingRepository;
import com.abhijeet.loganalyzer.team.Role;
import com.abhijeet.loganalyzer.team.RunRepository;
import com.abhijeet.loganalyzer.team.TeamRepository;
import com.abhijeet.loganalyzer.team.WorkspaceAccess;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Team workspaces: members and their roles, the history of analyses, the audit trail, and the ingest
 * key used to stream logs in. Viewers can look, analysts can work, admins manage the team and its
 * settings, and only owners can delete the workspace or make other owners.
 */
@Tag(name = "Workspaces", description = "Team workspaces, members, roles, history and audit trail")
@RestController
@RequestMapping("/api/workspaces")
public class WorkspaceController {

    public record NameBody(String name) {
    }

    public record MemberBody(String email, String role) {
    }

    public record RoleBody(String role) {
    }

    private final TeamRepository team;
    private final RunRepository runs;
    private final WorkspaceAccess access;

    private final FindingRepository findings;

    public WorkspaceController(TeamRepository team, RunRepository runs, WorkspaceAccess access, FindingRepository findings) {
        this.findings = findings;
        this.team = team;
        this.runs = runs;
        this.access = access;
    }

    @Operation(summary = "The workspaces you belong to")
    @GetMapping
    public List<Map<String, Object>> list() {
        return team.workspacesOf(CurrentUser.required().id()).stream()
                .map(w -> Map.<String, Object>of("id", w.id(), "name", w.name(), "role", lower(w.role())))
                .toList();
    }

    @Operation(summary = "Create a workspace; you become its owner")
    @PostMapping
    public ResponseEntity<Map<String, Object>> create(@RequestBody NameBody body, HttpServletRequest request) {
        CurrentUser user = CurrentUser.required();
        if (team.workspacesOf(user.id()).size() >= 20) {
            throw ApiException.badRequest("You can belong to at most 20 workspaces.");
        }
        long id = team.createWorkspace(name(body), user.id());
        team.audit(id, user.id(), "workspace.create", name(body));
        access.select(request, id);
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("id", id, "name", name(body), "role", "owner"));
    }

    @Operation(summary = "A workspace with its members")
    @GetMapping("/{id}")
    public Map<String, Object> get(@PathVariable long id) {
        WorkspaceAccess.Ctx ctx = access.require(id, Role.VIEWER);
        TeamRepository.Workspace w = team.findWorkspace(id).orElseThrow(() -> ApiException.notFound("Workspace not found."));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", w.id());
        body.put("name", w.name());
        body.put("role", lower(ctx.role()));
        body.put("ingestKeyPrefix", w.ingestKeyPrefix());
        body.put("members", team.members(id).stream().map(m -> {
            Map<String, Object> mm = new LinkedHashMap<>();
            mm.put("userId", m.userId());
            mm.put("email", m.email());
            mm.put("name", m.displayName());
            mm.put("role", lower(m.role()));
            mm.put("joinedAt", m.joinedAt());
            mm.put("you", m.userId() == ctx.userId());
            return mm;
        }).toList());
        return body;
    }

    @Operation(summary = "Rename a workspace (admin)")
    @PatchMapping("/{id}")
    public Map<String, Object> rename(@PathVariable long id, @RequestBody NameBody body) {
        WorkspaceAccess.Ctx ctx = access.require(id, Role.ADMIN);
        team.renameWorkspace(id, name(body));
        team.audit(id, ctx.userId(), "workspace.rename", name(body));
        return Map.of("id", id, "name", name(body));
    }

    @Operation(summary = "Delete a workspace and everything in it (owner)")
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable long id) {
        access.require(id, Role.OWNER);
        team.deleteWorkspace(id);
        return ResponseEntity.noContent().build();
    }

    @Operation(summary = "Make this the workspace the analyzer uses (its rules, indicators and alerts apply)")
    @PostMapping("/{id}/select")
    public Map<String, Object> select(@PathVariable long id, HttpServletRequest request) {
        WorkspaceAccess.Ctx ctx = access.require(id, Role.VIEWER);
        access.select(request, id);
        return Map.of("currentWorkspace", id, "role", lower(ctx.role()));
    }

    // ---------------------------------------------------------------- members

    @Operation(summary = "Add someone who already has an account (admin; only an owner can add an owner)")
    @PostMapping("/{id}/members")
    public ResponseEntity<Map<String, Object>> addMember(@PathVariable long id, @RequestBody MemberBody body) {
        WorkspaceAccess.Ctx ctx = access.require(id, Role.ADMIN);
        Role role = role(body.role() == null ? "viewer" : body.role());
        checkCanGrant(ctx, role);
        String email = body.email() == null ? "" : body.email().trim().toLowerCase(Locale.ROOT);
        TeamRepository.AppUser user = team.findUserByEmail(email)
                .orElseThrow(() -> ApiException.notFound("No account uses that email. Ask them to sign up first."));
        if (team.roleOf(id, user.id()).isPresent()) {
            throw new ApiException(HttpStatus.CONFLICT, "They are already a member.");
        }
        if (team.members(id).size() >= 50) {
            throw ApiException.badRequest("A workspace can have at most 50 members.");
        }
        team.addMember(id, user.id(), role);
        team.audit(id, ctx.userId(), "member.add", user.email() + " as " + lower(role));
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(Map.of("userId", user.id(), "email", user.email(), "role", lower(role)));
    }

    @Operation(summary = "Change a member's role (admin; only an owner can grant or remove owner)")
    @PutMapping("/{id}/members/{userId}")
    public Map<String, Object> setRole(@PathVariable long id, @PathVariable long userId, @RequestBody RoleBody body) {
        WorkspaceAccess.Ctx ctx = access.require(id, Role.ADMIN);
        Role role = role(body.role());
        Role current = team.roleOf(id, userId).orElseThrow(() -> ApiException.notFound("Not a member."));
        checkCanGrant(ctx, role);
        checkCanGrant(ctx, current);
        if (current == Role.OWNER && role != Role.OWNER && team.countOwners(id) <= 1) {
            throw ApiException.badRequest("A workspace needs at least one owner. Make someone else owner first.");
        }
        team.setRole(id, userId, role);
        team.audit(id, ctx.userId(), "member.role", "user " + userId + ": " + lower(current) + " -> " + lower(role));
        return Map.of("userId", userId, "role", lower(role));
    }

    @Operation(summary = "Remove a member (admin), or leave the workspace yourself")
    @DeleteMapping("/{id}/members/{userId}")
    public ResponseEntity<Void> removeMember(@PathVariable long id, @PathVariable long userId) {
        WorkspaceAccess.Ctx ctx = access.require(id, Role.VIEWER);
        boolean self = userId == ctx.userId();
        if (!self && !ctx.role().atLeast(Role.ADMIN)) {
            throw ApiException.forbidden("Your role (" + lower(ctx.role()) + ") can't do this; it needs admin or higher.");
        }
        Role current = team.roleOf(id, userId).orElseThrow(() -> ApiException.notFound("Not a member."));
        if (!self) {
            checkCanGrant(ctx, current);
        }
        if (current == Role.OWNER && team.countOwners(id) <= 1) {
            throw ApiException.badRequest("A workspace needs at least one owner. Make someone else owner first.");
        }
        team.removeMember(id, userId);
        findings.unassign(id, userId);
        team.audit(id, ctx.userId(), self ? "member.leave" : "member.remove", "user " + userId);
        return ResponseEntity.noContent().build();
    }

    private static void checkCanGrant(WorkspaceAccess.Ctx ctx, Role role) {
        if (role == Role.OWNER && ctx.role() != Role.OWNER) {
            throw ApiException.forbidden("Only an owner can make or change owners.");
        }
    }

    // ---------------------------------------------------------- history/audit

    @Operation(summary = "Recent analyses in this workspace")
    @GetMapping("/{id}/runs")
    public List<RunRepository.Run> runs(@PathVariable long id) {
        access.require(id, Role.VIEWER);
        return runs.recent(id, 50);
    }

    @Operation(summary = "Who changed what (admin)")
    @GetMapping("/{id}/audit")
    public List<TeamRepository.AuditEntry> audit(@PathVariable long id) {
        access.require(id, Role.ADMIN);
        return team.auditTrail(id, 200);
    }

    // ------------------------------------------------------------- ingest key

    @Operation(summary = "Create (or replace) the key for streaming logs into this workspace (admin). Shown once.")
    @PostMapping("/{id}/ingest-key")
    public ResponseEntity<Map<String, Object>> newIngestKey(@PathVariable long id) {
        WorkspaceAccess.Ctx ctx = access.require(id, Role.ADMIN);
        byte[] bytes = new byte[24];
        new SecureRandom().nextBytes(bytes);
        String key = "lak_" + HexFormat.of().formatHex(bytes);
        String prefix = key.substring(0, 10);
        team.setIngestKey(id, sha256(key), prefix);
        team.audit(id, ctx.userId(), "ingest_key.create", prefix + "…");
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("key", key, "prefix", prefix,
                "note", "Copy this key now. It is not shown again."));
    }

    @Operation(summary = "Revoke the ingest key (admin)")
    @DeleteMapping("/{id}/ingest-key")
    public ResponseEntity<Void> revokeIngestKey(@PathVariable long id) {
        WorkspaceAccess.Ctx ctx = access.require(id, Role.ADMIN);
        team.setIngestKey(id, null, null);
        team.audit(id, ctx.userId(), "ingest_key.revoke", null);
        return ResponseEntity.noContent().build();
    }

    public static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ---------------------------------------------------------------- helpers

    private static String name(NameBody body) {
        String name = body == null || body.name() == null ? "" : body.name().trim();
        if (name.isEmpty() || name.length() > 80) {
            throw ApiException.badRequest("Give the workspace a name of 1 to 80 characters.");
        }
        return name;
    }

    private static Role role(String value) {
        try {
            return Role.parse(value);
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest("Role must be viewer, analyst, admin or owner.");
        }
    }

    static String lower(Role role) {
        return role.name().toLowerCase(Locale.ROOT);
    }
}
