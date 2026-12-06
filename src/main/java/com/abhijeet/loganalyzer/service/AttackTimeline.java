package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.LogEvent;
import com.abhijeet.loganalyzer.model.Severity;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reconstructs what each attacker did, in order: scanning, password guessing, exploit attempts, a
 * successful login after failures, privilege changes, covering tracks, damage. Consecutive events of
 * the same kind from the same source are folded into one step with a count and a time range.
 */
public final class AttackTimeline {

    static final int MAX_ACTORS = 10;
    static final int MAX_STEPS_PER_ACTOR = 25;
    static final int MAX_STORY = 80;

    private AttackTimeline() {
    }

    /** One step of an attack: what happened, how often, and when. */
    public record Step(String actor, String tactic, String label, Severity severity, int count,
                       String firstSeen, String lastSeen, String example) {
    }

    /** Everything one address or account did that looks hostile. */
    public record Actor(String actor, int events, Severity worst, List<String> tactics, boolean compromised,
                        String firstSeen, String lastSeen, List<Step> steps) {
    }

    /**
     * @param actors attackers, most dangerous first
     * @param story  every step of every attacker, in time order
     */
    public record Result(List<Actor> actors, List<Step> story, boolean timestamps) {
    }

    private record Kind(String tactic, String label, Severity severity) {
    }

    private static final class Building {
        final String actor;
        final List<Step> steps = new ArrayList<>();
        int failures;
        int events;
        boolean compromised;
        Building(String actor) {
            this.actor = actor;
        }
    }

    public static Result build(List<LogEvent> events) {
        List<Integer> order = new ArrayList<>();
        for (int i = 0; i < events.size(); i++) {
            order.add(i);
        }
        boolean timestamps = events.stream().anyMatch(e -> e.timestamp() != null);
        if (timestamps) {
            // Stable sort: events without a time keep their place relative to each other.
            order.sort(Comparator.comparing(i -> events.get(i).timestamp(), Comparator.nullsLast(Comparator.naturalOrder())));
        }

        Map<String, Building> actors = new LinkedHashMap<>();
        for (int i : order) {
            LogEvent e = events.get(i);
            String actor = e.ip() != null ? e.ip() : (e.user() != null ? "account " + e.user() : null);
            if (actor == null) {
                continue;
            }
            Building b = actors.get(actor);
            Kind kind = classify(e, b);
            if (kind == null) {
                continue;
            }
            if (b == null) {
                b = new Building(actor);
                actors.put(actor, b);
            }
            b.events++;
            if ("Credential Access".equals(kind.tactic())) {
                b.failures++;
            }
            if (kind.severity() == Severity.CRITICAL && "Initial Access".equals(kind.tactic())) {
                b.compromised = true;
            }
            add(b, kind, e);
        }

        List<Actor> result = new ArrayList<>();
        for (Building b : actors.values()) {
            Severity worst = b.steps.stream().map(Step::severity).min(Comparator.comparingInt(Severity::ordinal))
                    .orElse(Severity.LOW);
            // A single low-level event (one 404 to /admin, one blocked packet) is noise, not an attack.
            if (worst == Severity.LOW && b.events < 3) {
                continue;
            }
            Set<String> tactics = new LinkedHashSet<>();
            b.steps.forEach(s -> tactics.add(s.tactic()));
            result.add(new Actor(b.actor, b.events, worst, List.copyOf(tactics), b.compromised,
                    b.steps.get(0).firstSeen(), b.steps.get(b.steps.size() - 1).lastSeen(),
                    List.copyOf(b.steps.subList(0, Math.min(MAX_STEPS_PER_ACTOR, b.steps.size())))));
        }
        result.sort(Comparator.comparing((Actor a) -> a.worst().ordinal())
                .thenComparing(Comparator.comparingInt((Actor a) -> a.tactics().size()).reversed())
                .thenComparing(Comparator.comparingInt(Actor::events).reversed()));
        List<Actor> top = List.copyOf(result.subList(0, Math.min(MAX_ACTORS, result.size())));

        List<Step> story = new ArrayList<>();
        top.forEach(a -> story.addAll(a.steps()));
        if (timestamps) {
            story.sort(Comparator.comparing(Step::firstSeen, Comparator.nullsLast(Comparator.naturalOrder())));
        }
        return new Result(top, List.copyOf(story.subList(0, Math.min(MAX_STORY, story.size()))), timestamps);
    }

    private static void add(Building b, Kind kind, LogEvent e) {
        String when = e.timestamp() == null ? null : e.timestamp().toString();
        if (!b.steps.isEmpty()) {
            Step last = b.steps.get(b.steps.size() - 1);
            if (last.label().equals(kind.label())) {
                b.steps.set(b.steps.size() - 1, new Step(last.actor(), last.tactic(), last.label(), last.severity(),
                        last.count() + 1, last.firstSeen() == null ? when : last.firstSeen(),
                        when == null ? last.lastSeen() : when, last.example()));
                return;
            }
        }
        if (b.steps.size() >= MAX_STEPS_PER_ACTOR * 2) {
            return;
        }
        b.steps.add(new Step(b.actor, kind.tactic(), kind.label(), kind.severity(), 1, when, when,
                FindingDetector.clip(e.raw() == null ? "" : e.raw())));
    }

    /** What an event means in an attack, or null when it is ordinary. */
    static Kind classify(LogEvent e, Building actor) {
        String c = e.category() == null ? "" : e.category();
        if (c.equals("console_login_no_mfa")) {
            return new Kind("Initial Access", "Console sign-in without MFA", Severity.HIGH);
        }
        if (FindingDetector.isSuccess(e) && !e.authFailure()) {
            int failures = actor == null ? 0 : actor.failures;
            return failures >= 3
                    ? new Kind("Initial Access", "Logged in after " + failures + " failed attempts", Severity.CRITICAL)
                    : null;
        }
        if (e.authFailure() || c.equals("logon_failure") || c.equals("console_login_failure")) {
            return new Kind("Credential Access", "Failed login", Severity.MEDIUM);
        }
        if (c.equals("sudo_failure") || c.equals("su_failure")) {
            return new Kind("Privilege Escalation", "Failed sudo / su", Severity.MEDIUM);
        }
        if (c.equals("account_lockout")) {
            return new Kind("Credential Access", "Account locked out", Severity.MEDIUM);
        }
        if (FindingDetector.isAttackPath(e.path())) {
            boolean worked = e.status() != null && e.status() >= 200 && e.status() < 300;
            return new Kind("Initial Access", worked ? "Exploit attempt answered 2xx" : "Exploit attempt (injection / traversal)",
                    worked ? Severity.CRITICAL : Severity.HIGH);
        }
        if (FindingDetector.scanner(e.userAgent()) != null) {
            return new Kind("Reconnaissance", "Vulnerability scanner", Severity.MEDIUM);
        }
        if (FindingDetector.isSensitivePath(e.path())) {
            return new Kind("Reconnaissance", "Probed sensitive paths", Severity.LOW);
        }
        return switch (c) {
            case "firewall_block" -> new Kind("Discovery", "Blocked by firewall", Severity.LOW);
            case "sudo_command", "su_session" -> new Kind("Privilege Escalation", "Used sudo / su", Severity.LOW);
            case "added_to_group" -> new Kind("Privilege Escalation", "Added to a privileged group", Severity.HIGH);
            case "special_privileges" -> new Kind("Privilege Escalation", "Special privileges assigned", Severity.LOW);
            case "account_created" -> new Kind("Persistence", "Created an account", Severity.MEDIUM);
            case "iam_change" -> new Kind("Persistence", "Changed IAM permissions", Severity.HIGH);
            case "audit_log_cleared" -> new Kind("Defense Evasion", "Cleared the audit log", Severity.CRITICAL);
            case "logging_disabled" -> new Kind("Defense Evasion", "Disabled cloud logging", Severity.CRITICAL);
            case "resource_deleted" -> new Kind("Impact", "Deleted resources", Severity.HIGH);
            default -> null;
        };
    }

    /** Earliest time, used only by tests. */
    static Instant first(Result r) {
        return r.story().isEmpty() || r.story().get(0).firstSeen() == null ? null : Instant.parse(r.story().get(0).firstSeen());
    }
}
