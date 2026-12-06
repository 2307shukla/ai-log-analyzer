package com.abhijeet.loganalyzer.stream;

import com.abhijeet.loganalyzer.model.Finding;
import com.abhijeet.loganalyzer.model.LogEvent;
import com.abhijeet.loganalyzer.model.LogSummary;
import com.abhijeet.loganalyzer.notify.NotificationService;
import com.abhijeet.loganalyzer.service.LogAnalysisService;
import com.abhijeet.loganalyzer.team.AnalysisRecorder;
import com.abhijeet.loganalyzer.team.TeamRepository;
import com.abhijeet.loganalyzer.team.WorkspaceContexts;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Live log streams, one per workspace. Shippers push lines to the ingest API; the hub keeps the most
 * recent events in a ring buffer, re-analyses them at most every two seconds, and pushes new lines,
 * statistics and newly fired findings to everyone watching (Server-Sent Events). New findings also go
 * to the workspace's alert channels, at most once per rule per half hour.
 */
@Service
public class StreamHub {

    private static final Logger log = LoggerFactory.getLogger(StreamHub.class);
    static final int MAX_SUBSCRIBERS_PER_WORKSPACE = 20;
    static final int MAX_LINES_PUSHED = 50;
    static final long HEARTBEAT_MS = 15_000;

    final class Stream {
        final long workspaceId;
        final ArrayDeque<LogEvent> buffer = new ArrayDeque<>();
        final List<SseEmitter> subscribers = new CopyOnWriteArrayList<>();
        final Set<String> firedRules = new HashSet<>();
        long received;
        boolean dirty;
        long lastUsed = System.currentTimeMillis();

        Stream(long workspaceId) {
            this.workspaceId = workspaceId;
        }
    }

    private final LogAnalysisService analysis;
    private final WorkspaceContexts contexts;
    private final NotificationService notifications;
    private final TeamRepository team;
    private final MeterRegistry metrics;
    private final AnalysisRecorder recorder;
    private final int maxEvents;
    private final int maxWorkspaces;
    private final Map<Long, Stream> streams = new LinkedHashMap<>(16, 0.75f, true);
    private long lastHeartbeat = System.currentTimeMillis();

    public StreamHub(LogAnalysisService analysis, WorkspaceContexts contexts, NotificationService notifications,
                     TeamRepository team, MeterRegistry metrics, AnalysisRecorder recorder,
                     @Value("${stream.max-events-per-workspace:10000}") int maxEvents,
                     @Value("${stream.max-workspaces:20}") int maxWorkspaces) {
        this.analysis = analysis;
        this.contexts = contexts;
        this.notifications = notifications;
        this.team = team;
        this.metrics = metrics;
        this.recorder = recorder;
        this.maxEvents = maxEvents;
        this.maxWorkspaces = maxWorkspaces;
        Gauge.builder("loganalyzer.stream.subscribers", this, StreamHub::subscriberCount).register(metrics);
    }

    private synchronized Stream stream(long workspaceId) {
        Stream s = streams.get(workspaceId);
        if (s == null) {
            if (streams.size() >= maxWorkspaces) {
                // Drop the least recently used stream that nobody watches.
                streams.values().stream().filter(x -> x.subscribers.isEmpty()).findFirst()
                        .ifPresent(x -> streams.remove(x.workspaceId));
            }
            s = new Stream(workspaceId);
            streams.put(workspaceId, s);
        }
        s.lastUsed = System.currentTimeMillis();
        return s;
    }

    synchronized int subscriberCount() {
        return streams.values().stream().mapToInt(s -> s.subscribers.size()).sum();
    }

    /** Adds parsed events from a shipper and pushes the raw lines to the watchers. */
    public void ingest(long workspaceId, List<LogEvent> events) {
        Stream s = stream(workspaceId);
        List<String> lines = new ArrayList<>();
        synchronized (s) {
            for (LogEvent e : events) {
                s.buffer.addLast(e);
                if (s.buffer.size() > maxEvents) {
                    s.buffer.removeFirst();
                }
            }
            s.received += events.size();
            s.dirty = true;
        }
        int from = Math.max(0, events.size() - MAX_LINES_PUSHED);
        for (LogEvent e : events.subList(from, events.size())) {
            String raw = e.raw() == null ? "" : e.raw();
            lines.add(raw.length() > 500 ? raw.substring(0, 500) + "…" : raw);
        }
        metrics.counter("loganalyzer.stream.events").increment(events.size());
        send(s, "lines", Map.of("lines", lines, "skipped", from));
    }

    public SseEmitter subscribe(long workspaceId) {
        Stream s = stream(workspaceId);
        if (s.subscribers.size() >= MAX_SUBSCRIBERS_PER_WORKSPACE) {
            throw new IllegalStateException("Too many people are watching this stream. Try again later.");
        }
        SseEmitter emitter = new SseEmitter(30 * 60_000L);
        s.subscribers.add(emitter);
        Runnable remove = () -> s.subscribers.remove(emitter);
        emitter.onCompletion(remove);
        emitter.onTimeout(remove);
        emitter.onError(t -> remove.run());
        try {
            emitter.send(SseEmitter.event().name("stats").data(stats(s, null)));
        } catch (IOException e) {
            remove.run();
        }
        return emitter;
    }

    /** A copy of the buffered events, for analysing the stream like an uploaded file. */
    public List<LogEvent> snapshot(long workspaceId) {
        Stream s = stream(workspaceId);
        synchronized (s) {
            return List.copyOf(s.buffer);
        }
    }

    public void clear(long workspaceId) {
        Stream s = stream(workspaceId);
        synchronized (s) {
            s.buffer.clear();
            s.firedRules.clear();
            s.received = 0;
            s.dirty = true;
        }
    }

    /** Re-analyses streams that changed, at most every two seconds. */
    @Scheduled(fixedDelay = 2_000)
    public void tick() {
        List<Stream> all;
        synchronized (this) {
            all = new ArrayList<>(streams.values());
        }
        boolean heartbeat = System.currentTimeMillis() - lastHeartbeat >= HEARTBEAT_MS;
        if (heartbeat) {
            lastHeartbeat = System.currentTimeMillis();
        }
        for (Stream s : all) {
            try {
                if (s.dirty) {
                    analyse(s);
                } else if (heartbeat && !s.subscribers.isEmpty()) {
                    send(s, "ping", Map.of("t", System.currentTimeMillis()));
                }
            } catch (Exception e) {
                log.warn("Stream analysis for workspace {} failed: {}", s.workspaceId, e.getMessage());
            }
        }
    }

    void analyse(Stream s) {
        List<LogEvent> events;
        synchronized (s) {
            s.dirty = false;
            events = List.copyOf(s.buffer);
        }
        if (events.isEmpty()) {
            send(s, "stats", stats(s, null));
            return;
        }
        LogSummary summary = analysis.summarize(events, contexts.of(s.workspaceId));
        List<Finding> fresh = new ArrayList<>();
        synchronized (s) {
            for (Finding f : summary.findings()) {
                if (s.firedRules.add(f.rule())) {
                    fresh.add(f);
                }
            }
        }
        send(s, "stats", stats(s, summary));
        if (!fresh.isEmpty()) {
            send(s, "findings", Map.of("findings", fresh));
            // Newly fired rules become cases, so streamed attacks can be assigned and tracked too.
            recorder.store(s.workspaceId, "stream", "live stream", events.size(), only(summary, fresh), null);
            String name = team.findWorkspace(s.workspaceId).map(TeamRepository.Workspace::name).orElse("workspace");
            notifications.dispatchStream(new NotificationService.AlertEvent(s.workspaceId, name, "stream", "live stream",
                    summary.riskLevel(), summary.riskScore(), fresh));
        }
    }

    private static LogSummary only(LogSummary s, List<Finding> findings) {
        return new LogSummary(s.totalLines(), s.parsedEvents(), s.topIps(), s.statusClasses(), s.topPaths(),
                s.authFailuresByIp(), s.suspiciousPaths(), s.signals(), s.riskScore(), s.riskLevel(), findings,
                List.of(), s.timelineBucketMinutes(), s.firstSeen(), s.lastSeen(), s.uniqueIps(), s.topUserAgents(),
                s.formats(), s.detectedFormat(), s.suspiciousIps(), s.geoipSource(), s.alerts());
    }

    private Map<String, Object> stats(Stream s, LogSummary summary) {
        Map<String, Object> m = new LinkedHashMap<>();
        synchronized (s) {
            m.put("buffered", s.buffer.size());
            m.put("received", s.received);
        }
        m.put("watchers", s.subscribers.size());
        if (summary != null) {
            m.put("riskScore", summary.riskScore());
            m.put("riskLevel", summary.riskLevel());
            m.put("findings", summary.findings().stream().limit(10)
                    .map(f -> Map.of("rule", f.rule(), "title", f.title(), "severity", f.severity().name(), "count", f.count()))
                    .toList());
        }
        return m;
    }

    private void send(Stream s, String name, Object data) {
        for (SseEmitter emitter : s.subscribers) {
            try {
                emitter.send(SseEmitter.event().name(name).data(data));
            } catch (Exception e) {
                s.subscribers.remove(emitter);
                try {
                    emitter.completeWithError(e);
                } catch (Exception ignored) {
                    // already closed
                }
            }
        }
    }
}
