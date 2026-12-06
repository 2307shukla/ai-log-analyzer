package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.model.AnalysisContext;
import com.abhijeet.loganalyzer.model.LogEvent;
import com.abhijeet.loganalyzer.model.LogSummary;
import com.abhijeet.loganalyzer.service.AttackChains;
import com.abhijeet.loganalyzer.service.AttackTimeline;
import com.abhijeet.loganalyzer.service.LogAnalysisService;
import com.abhijeet.loganalyzer.service.LogStore;
import com.abhijeet.loganalyzer.service.MitreHeatmap;
import com.abhijeet.loganalyzer.service.RootCauseService;
import com.abhijeet.loganalyzer.service.ThreatIntelService;
import com.abhijeet.loganalyzer.service.ThreatMatcher;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Views of the loaded log beyond the summary: the MITRE ATT&amp;CK heatmap, the attack timeline per
 * attacker, threat-intelligence matches, and the AI root-cause analysis.
 */
@Tag(name = "Insights", description = "MITRE heatmap, attack timeline, threat intel and AI root cause")
@RestController
public class InsightsController {

    private static final Map<String, Object> NOTHING_LOADED = Map.of("message", "No log loaded. Upload a file to begin.");

    private final LogStore store;
    private final LogAnalysisService analysis;
    private final RootCauseService rootCause;
    private final ThreatIntelService threatIntel;
    private final LogController logs;
    private final MeterRegistry metrics;

    public InsightsController(LogStore store, LogAnalysisService analysis, RootCauseService rootCause,
                              ThreatIntelService threatIntel, LogController logs, MeterRegistry metrics) {
        this.store = store;
        this.analysis = analysis;
        this.rootCause = rootCause;
        this.threatIntel = threatIntel;
        this.logs = logs;
        this.metrics = metrics;
    }

    @Operation(summary = "MITRE ATT&CK heatmap: detectable techniques by tactic, coloured by what this log triggered")
    @GetMapping("/api/logs/mitre")
    public ResponseEntity<Map<String, Object>> mitre(HttpServletRequest request) {
        String sid = sessionId(request);
        if (store.isEmpty(sid)) {
            return ResponseEntity.ok(NOTHING_LOADED);
        }
        AnalysisContext ctx = logs.context(request);
        LogSummary summary = analysis.summarize(store.get(sid), ctx);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("file", store.name(sid));
        body.put("heatmap", MitreHeatmap.build(summary.findings(), ctx.rules()));
        return ResponseEntity.ok(body);
    }

    @Operation(summary = "What each attacker did, step by step and in time order")
    @GetMapping("/api/logs/attack-timeline")
    public ResponseEntity<Map<String, Object>> attackTimeline(HttpServletRequest request) {
        String sid = sessionId(request);
        if (store.isEmpty(sid)) {
            return ResponseEntity.ok(NOTHING_LOADED);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("file", store.name(sid));
        body.put("timeline", AttackTimeline.build(store.get(sid)));
        return ResponseEntity.ok(body);
    }

    @Operation(summary = "Multi-stage attack chains: each actor's kill-chain progression, correlated across log sources")
    @GetMapping("/api/logs/attack-chains")
    public ResponseEntity<Map<String, Object>> attackChains(HttpServletRequest request) {
        String sid = sessionId(request);
        if (store.isEmpty(sid)) {
            return ResponseEntity.ok(NOTHING_LOADED);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("file", store.name(sid));
        body.put("chains", AttackChains.build(store.get(sid)));
        return ResponseEntity.ok(body);
    }

    @Operation(summary = "Addresses on public threat feeds and matches with the workspace's own indicators")
    @GetMapping("/api/logs/threat-intel")
    public ResponseEntity<Map<String, Object>> threatIntel(HttpServletRequest request) {
        String sid = sessionId(request);
        if (store.isEmpty(sid)) {
            return ResponseEntity.ok(NOTHING_LOADED);
        }
        List<LogEvent> events = store.get(sid);
        AnalysisContext ctx = logs.context(request);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("file", store.name(sid));
        body.put("report", ThreatMatcher.report(events, threatIntel, ctx.indicators()));
        body.put("indicators", ctx.indicators().size());
        body.put("feeds", threatIntel.status());
        return ResponseEntity.ok(body);
    }

    @Operation(summary = "The state of the public threat feeds")
    @GetMapping("/api/threat-intel/status")
    public Map<String, Object> feedStatus() {
        return Map.of("enabled", threatIntel.enabled(), "feeds", threatIntel.status());
    }

    @Operation(summary = "AI root cause and ordered fixes for the loaded log (AI call, rate limited)")
    @PostMapping("/api/logs/root-cause")
    public ResponseEntity<Map<String, Object>> rootCause(HttpServletRequest request) {
        String sid = sessionId(request);
        if (store.isEmpty(sid)) {
            return ResponseEntity.ok(NOTHING_LOADED);
        }
        Timer.Sample timer = Timer.start(metrics);
        String outcome = "ok";
        try {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("file", store.name(sid));
            body.put("rootCause", rootCause.explain(store.get(sid), logs.context(request)));
            return ResponseEntity.ok(body);
        } catch (RuntimeException e) {
            outcome = "error";
            throw e;
        } finally {
            timer.stop(metrics.timer("loganalyzer.ai.requests", "kind", "root_cause", "outcome", outcome));
        }
    }

    private static String sessionId(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        return session == null ? null : session.getId();
    }
}
