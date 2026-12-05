package com.abhijeet.loganalyzer.team;

import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.security.CurrentUser;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Service;

import java.util.Locale;
import java.util.Optional;

/**
 * Role checks for workspace actions. A non-member gets 404, so workspace ids reveal nothing; a member
 * whose role is too low gets 403 with the role that is needed.
 */
@Service
public class WorkspaceAccess {

    /** Session attribute holding the workspace the dashboard works in. */
    public static final String CURRENT = "workspaceId";

    /** The signed-in user, their workspace and their role in it. */
    public record Ctx(long workspaceId, long userId, Role role) {
    }

    private final TeamRepository team;

    public WorkspaceAccess(TeamRepository team) {
        this.team = team;
    }

    public Ctx require(long workspaceId, Role needed) {
        CurrentUser user = CurrentUser.required();
        Role role = team.roleOf(workspaceId, user.id())
                .orElseThrow(() -> ApiException.notFound("Workspace not found."));
        if (!role.atLeast(needed)) {
            throw ApiException.forbidden("Your role (" + name(role) + ") can't do this; it needs "
                    + name(needed) + " or higher.");
        }
        return new Ctx(workspaceId, user.id(), role);
    }

    /** The workspace the signed-in visitor selected for the dashboard, if they are still a member. */
    public Optional<Ctx> current(HttpServletRequest request) {
        Optional<CurrentUser> user = CurrentUser.get();
        HttpSession session = request.getSession(false);
        if (user.isEmpty() || session == null || !(session.getAttribute(CURRENT) instanceof Long id)) {
            return Optional.empty();
        }
        return team.roleOf(id, user.get().id()).map(role -> new Ctx(id, user.get().id(), role));
    }

    public void select(HttpServletRequest request, long workspaceId) {
        request.getSession(true).setAttribute(CURRENT, workspaceId);
    }

    private static String name(Role role) {
        return role.name().toLowerCase(Locale.ROOT);
    }
}
