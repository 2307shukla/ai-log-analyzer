package com.abhijeet.loganalyzer.team;

import com.abhijeet.loganalyzer.model.AnalysisContext;
import org.springframework.stereotype.Service;

import java.util.List;

/** What a workspace adds to an analysis: its enabled detection rules and its indicators of compromise. */
@Service
public class WorkspaceContexts {

    private final RuleRepository rules;
    private final IocRepository iocs;

    public WorkspaceContexts(RuleRepository rules, IocRepository iocs) {
        this.rules = rules;
        this.iocs = iocs;
    }

    public AnalysisContext of(long workspaceId) {
        List<AnalysisContext.Indicator> indicators = iocs.list(workspaceId).stream()
                .map(i -> new AnalysisContext.Indicator(i.kind().name(), i.value(), i.note()))
                .toList();
        return new AnalysisContext(rules.enabled(workspaceId), indicators);
    }
}
