package com.abhijeet.loganalyzer.team;

import java.util.Locale;

/**
 * What a member may do in a workspace. Each role includes everything the roles below it may do.
 * <ul>
 *   <li>VIEWER: see analyses, rules, indicators, history and the live stream.</li>
 *   <li>ANALYST: also write detection rules and indicators, and run analyses for the workspace.</li>
 *   <li>ADMIN: also manage members, alert channels, the ingest key, and read the audit trail.</li>
 *   <li>OWNER: also make other owners and delete the workspace.</li>
 * </ul>
 */
public enum Role {
    VIEWER, ANALYST, ADMIN, OWNER;

    public boolean atLeast(Role other) {
        return ordinal() >= other.ordinal();
    }

    public static Role parse(String value) {
        if (value == null) {
            throw new IllegalArgumentException("role is required: viewer, analyst, admin or owner.");
        }
        try {
            return Role.valueOf(value.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Unknown role. Use viewer, analyst, admin or owner.");
        }
    }
}
