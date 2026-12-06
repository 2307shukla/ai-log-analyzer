package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.service.DetectionAnalytics;
import com.abhijeet.loganalyzer.service.DetectionAnalytics.Analytics;
import com.abhijeet.loganalyzer.service.WorkspaceReport;
import com.abhijeet.loganalyzer.team.FindingRepository;
import com.abhijeet.loganalyzer.team.Role;
import com.abhijeet.loganalyzer.team.TeamRepository;
import com.abhijeet.loganalyzer.team.WorkspaceAccess;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.util.List;

/** Detection analytics for a workspace, and the downloadable executive and technical reports. */
@Tag(name = "Analytics", description = "Detection analytics and report downloads")
@RestController
public class AnalyticsController {

    private final DetectionAnalytics analytics;
    private final FindingRepository findings;
    private final TeamRepository team;
    private final WorkspaceAccess access;

    public AnalyticsController(DetectionAnalytics analytics, FindingRepository findings, TeamRepository team,
                              WorkspaceAccess access) {
        this.analytics = analytics;
        this.findings = findings;
        this.team = team;
        this.access = access;
    }

    @Operation(summary = "Totals, severity mix, top attack types, top offenders and the daily trend (days = 1-365)")
    @GetMapping("/api/workspaces/{ws}/analytics")
    public Analytics analytics(@PathVariable long ws, @RequestParam(defaultValue = "30") int days) {
        access.require(ws, Role.VIEWER);
        return analytics.compute(ws, days);
    }

    @Operation(summary = "Download a report: type = executive or technical, format = md or csv")
    @GetMapping("/api/workspaces/{ws}/report")
    public ResponseEntity<byte[]> report(@PathVariable long ws,
                                         @RequestParam(defaultValue = "executive") String type,
                                         @RequestParam(defaultValue = "md") String format,
                                         @RequestParam(defaultValue = "30") int days) {
        access.require(ws, Role.VIEWER);
        Analytics data = analytics.compute(ws, days);
        String name = team.findWorkspace(ws).map(TeamRepository.Workspace::name).orElse("workspace");

        if (format.equalsIgnoreCase("csv")) {
            return download("security-analytics.csv", "text/csv", WorkspaceReport.csv(data));
        }
        if (!format.equalsIgnoreCase("md")) {
            return ResponseEntity.badRequest().body("Format must be md or csv.".getBytes(StandardCharsets.UTF_8));
        }
        String report = type.equalsIgnoreCase("technical")
                ? WorkspaceReport.technicalMarkdown(name, data, recent(ws))
                : WorkspaceReport.executiveMarkdown(name, data);
        String file = type.equalsIgnoreCase("technical") ? "technical-report.md" : "executive-summary.md";
        return download(file, "text/markdown", report);
    }

    private List<java.util.Map<String, Object>> recent(long ws) {
        var filter = new FindingRepository.Filter(null, null, null, null, null, null, null, null, null, false, 50, 0);
        return findings.search(ws, filter).items().stream().map(CaseController::view).toList();
    }

    private static ResponseEntity<byte[]> download(String fileName, String type, String body) {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + fileName + "\"")
                .contentType(new MediaType(MediaType.valueOf(type), StandardCharsets.UTF_8))
                .body(body.getBytes(StandardCharsets.UTF_8));
    }
}
