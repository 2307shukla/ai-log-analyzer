package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.LogEvent;
import com.abhijeet.loganalyzer.model.LogFormat;
import com.abhijeet.loganalyzer.model.Severity;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Multi-stage attack correlation. The attack timeline already reconstructs what each actor (an address
 * or account) did; this groups those actions into ATT&amp;CK tactics in kill-chain order to show a chain
 * — scanning → brute force → access → escalation → impact — and scores how far it progressed. An actor
 * whose events span more than one log source (say SSH and Windows, or web and cloud) is flagged as a
 * cross-source chain, which is the strongest signal of a real, co-ordinated intrusion.
 */
public final class AttackChains {

    static final int MAX_CHAINS = 15;

    private AttackChains() {
    }

    public record Stage(String tactic, String label, Severity severity, int events, String firstSeen) {
    }

    public record Chain(String actor, int score, Severity severity, boolean compromised, boolean crossSource,
                        List<String> sources, List<Stage> stages, int tacticsReached, String summary) {
    }

    public record Result(List<Chain> chains, int multiStage, int crossSource) {
    }

    public static Result build(List<LogEvent> events) {
        AttackTimeline.Result timeline = AttackTimeline.build(events);
        Map<String, Set<LogFormat>> formatsByActor = formatsByActor(events);

        List<Chain> chains = new ArrayList<>();
        for (AttackTimeline.Actor actor : timeline.actors()) {
            Chain chain = chain(actor, formatsByActor.getOrDefault(actor.actor(), Set.of()));
            if (chain != null) {
                chains.add(chain);
            }
        }
        chains.sort(Comparator.comparingInt(Chain::score).reversed());
        List<Chain> top = chains.size() > MAX_CHAINS ? chains.subList(0, MAX_CHAINS) : chains;
        int multiStage = (int) top.stream().filter(c -> c.tacticsReached() >= 2).count();
        int crossSource = (int) top.stream().filter(Chain::crossSource).count();
        return new Result(List.copyOf(top), multiStage, crossSource);
    }

    private static Chain chain(AttackTimeline.Actor actor, Set<LogFormat> formats) {
        // Collapse the actor's steps into one stage per ATT&CK tactic, keeping the worst severity and the
        // earliest time, ordered along the kill chain.
        Map<String, Stage> byTactic = new LinkedHashMap<>();
        for (AttackTimeline.Step step : actor.steps()) {
            byTactic.merge(step.tactic(),
                    new Stage(step.tactic(), step.label(), step.severity(), step.count(), step.firstSeen()),
                    (a, b) -> new Stage(a.tactic(),
                            a.severity().ordinal() <= b.severity().ordinal() ? a.label() : b.label(),
                            a.severity().ordinal() <= b.severity().ordinal() ? a.severity() : b.severity(),
                            a.events() + b.events(),
                            earliest(a.firstSeen(), b.firstSeen())));
        }
        List<Stage> stages = new ArrayList<>(byTactic.values());
        stages.sort(Comparator.comparingInt(s -> killChainIndex(s.tactic())));
        int tacticsReached = stages.size();

        // A single low-severity tactic is noise, not a chain; keep multi-stage or confirmed-compromise ones.
        if (tacticsReached < 2 && !actor.compromised()) {
            return null;
        }

        boolean crossSource = formats.size() > 1;
        int deepest = stages.stream().mapToInt(s -> killChainIndex(s.tactic())).max().orElse(0);
        int score = Math.min(100,
                tacticsReached * 15
                        + deepest * 3
                        + severityBonus(actor.worst())
                        + (actor.compromised() ? 20 : 0)
                        + (crossSource ? 10 : 0));

        List<String> sources = new ArrayList<>(new TreeSet<>(formats.stream().map(LogFormat::label).toList()));
        return new Chain(actor.actor(), score, actor.worst(), actor.compromised(), crossSource, sources, stages,
                tacticsReached, summary(stages, crossSource, sources, actor.compromised()));
    }

    private static String summary(List<Stage> stages, boolean crossSource, List<String> sources, boolean compromised) {
        String path = String.join(" → ", stages.stream().map(Stage::label).limit(6).toList());
        StringBuilder s = new StringBuilder(path);
        if (compromised) {
            s.append(" — likely compromise");
        }
        if (crossSource) {
            s.append(" — correlated across ").append(String.join(" and ", sources));
        }
        return s.toString();
    }

    /** The log sources each actor appears in, keyed the same way the timeline keys actors. */
    private static Map<String, Set<LogFormat>> formatsByActor(List<LogEvent> events) {
        Map<String, Set<LogFormat>> map = new LinkedHashMap<>();
        for (LogEvent e : events) {
            String actor = e.ip() != null ? e.ip() : (e.user() != null ? "account " + e.user() : null);
            if (actor != null && e.format() != null && e.format() != LogFormat.UNKNOWN) {
                map.computeIfAbsent(actor, k -> new LinkedHashSet<>()).add(e.format());
            }
        }
        return map;
    }

    private static int killChainIndex(String tactic) {
        int i = MitreHeatmap.TACTICS.indexOf(tactic);
        return i < 0 ? MitreHeatmap.TACTICS.size() : i;
    }

    private static int severityBonus(Severity s) {
        return switch (s) {
            case CRITICAL -> 25;
            case HIGH -> 15;
            case MEDIUM -> 8;
            case LOW -> 3;
        };
    }

    private static String earliest(String a, String b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return a.compareTo(b) <= 0 ? a : b;
    }
}
