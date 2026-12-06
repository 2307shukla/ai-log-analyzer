package com.abhijeet.loganalyzer.team;

import com.abhijeet.loganalyzer.model.LogSummary;
import com.abhijeet.loganalyzer.notify.NotificationService;
import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.Locale;

/**
 * After an analysis in a workspace: keeps it in the workspace history, sends its findings to the
 * workspace's alert channels, and counts it in the metrics. A failure here never fails the analysis.
 */
@Service
public class AnalysisRecorder {

    private static final Logger log = LoggerFactory.getLogger(AnalysisRecorder.class);

    private final RunRepository runs;
    private final TeamRepository team;
    private final FindingRepository findings;
    private final NotificationService notifications;
    private final MeterRegistry metrics;

    public AnalysisRecorder(RunRepository runs, TeamRepository team, FindingRepository findings,
                            NotificationService notifications, MeterRegistry metrics) {
        this.runs = runs;
        this.team = team;
        this.findings = findings;
        this.notifications = notifications;
        this.metrics = metrics;
    }

    /** Counts every analysis, with or without a workspace. */
    public void count(String source, int events, LogSummary summary) {
        metrics.counter("loganalyzer.logs.analyzed", "source", source).increment();
        metrics.counter("loganalyzer.log.events", "source", source).increment(events);
        summary.findings().forEach(f -> metrics.counter("loganalyzer.findings",
                "severity", f.severity().name().toLowerCase(Locale.ROOT)).increment());
    }

    public void record(WorkspaceAccess.Ctx ctx, String source, String fileName, int events, LogSummary summary) {
        if (ctx == null || !ctx.role().atLeast(Role.ANALYST)) {
            return;
        }
        try {
            store(ctx.workspaceId(), source, fileName, events, summary, ctx.userId());
            String wsName = team.findWorkspace(ctx.workspaceId()).map(TeamRepository.Workspace::name).orElse("workspace");
            notifications.dispatch(new NotificationService.AlertEvent(ctx.workspaceId(), wsName, source,
                    fileName == null ? "log" : fileName, summary.riskLevel(), summary.riskScore(), summary.findings()));
        } catch (Exception e) {
            log.warn("Could not record the analysis for workspace {}: {}", ctx.workspaceId(), e.getMessage());
        }
    }

    /** Keeps the run and its findings (as open cases) without sending alerts. */
    public void store(long workspaceId, String source, String fileName, int events, LogSummary summary, Long userId) {
        long run = runs.record(workspaceId, source, fileName, events, summary, userId);
        findings.save(workspaceId, run, summary);
    }
}
