package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.model.LogEvent;
import com.abhijeet.loganalyzer.model.LogSummary;
import com.abhijeet.loganalyzer.security.ApiException;
import com.abhijeet.loganalyzer.security.IpAllowlist;
import com.abhijeet.loganalyzer.team.SettingsRepository;
import com.abhijeet.loganalyzer.service.LogAnalysisService;
import com.abhijeet.loganalyzer.service.LogParser;
import com.abhijeet.loganalyzer.service.LogStore;
import com.abhijeet.loganalyzer.stream.StreamHub;
import com.abhijeet.loganalyzer.team.Role;
import com.abhijeet.loganalyzer.team.TeamRepository;
import com.abhijeet.loganalyzer.team.WorkspaceAccess;
import com.abhijeet.loganalyzer.team.WorkspaceContexts;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Real-time logs. Shippers POST lines to /api/ingest with the workspace's ingest key; members watch
 * the stream live and can take a snapshot of it into the analyzer.
 */
@Tag(name = "Live stream", description = "Push logs in real time and watch them being analysed")
@RestController
public class StreamController {

    static final int MAX_BYTES = 1_000_000;
    static final int MAX_LINES = 5_000;

    private final StreamHub hub;
    private final LogParser parser;
    private final TeamRepository team;
    private final WorkspaceAccess access;
    private final LogStore store;
    private final LogAnalysisService analysis;
    private final WorkspaceContexts contexts;
    private final SettingsRepository settings;
    private final ObjectMapper json = new ObjectMapper();

    public StreamController(StreamHub hub, LogParser parser, TeamRepository team, WorkspaceAccess access,
                            LogStore store, LogAnalysisService analysis, WorkspaceContexts contexts,
                            SettingsRepository settings) {
        this.settings = settings;
        this.hub = hub;
        this.parser = parser;
        this.team = team;
        this.access = access;
        this.store = store;
        this.analysis = analysis;
        this.contexts = contexts;
    }

    @Operation(summary = "Push log lines (plain text, one per line, or a JSON array of lines/objects). "
            + "Needs 'Authorization: Bearer <ingest key>'. Up to 1 MB and 5,000 lines per request.")
    @PostMapping(value = "/api/ingest", consumes = {MediaType.TEXT_PLAIN_VALUE, MediaType.APPLICATION_JSON_VALUE,
            MediaType.ALL_VALUE})
    public ResponseEntity<Map<String, Object>> ingest(@RequestHeader(value = "Authorization", required = false) String auth,
                                                      @RequestHeader(value = "Content-Type", required = false) String type,
                                                      @RequestBody(required = false) String body,
                                                      HttpServletRequest request) {
        if (auth == null || !auth.startsWith("Bearer lak_") || auth.length() > 200) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Send the workspace's ingest key as 'Authorization: Bearer lak_…'.");
        }
        long ws = team.workspaceForIngestKey(WorkspaceController.sha256(auth.substring(7).trim()))
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "Unknown or revoked ingest key."));
        if (!IpAllowlist.allows(settings.allowlist(ws), access.clientIp(request))) {
            throw ApiException.forbidden("This address is not on the workspace's allowlist.");
        }
        if (body == null || body.isBlank()) {
            throw ApiException.badRequest("Send at least one log line.");
        }
        if (body.length() > MAX_BYTES) {
            throw new ApiException(HttpStatus.PAYLOAD_TOO_LARGE, "Send at most 1 MB per request.");
        }
        String text = type != null && type.toLowerCase().startsWith("application/json") ? jsonLines(body) : body;
        LogParser.ParseResult parsed = parser.parse(text, null, MAX_LINES);
        if (parsed.totalLines() > MAX_LINES) {
            throw new ApiException(HttpStatus.PAYLOAD_TOO_LARGE, "Send at most " + MAX_LINES + " lines per request.");
        }
        hub.ingest(ws, parsed.events());
        return ResponseEntity.accepted().body(Map.of("accepted", parsed.events().size(), "lines", parsed.totalLines()));
    }

    /** A JSON array becomes one line per element: strings as they are, objects as compact JSON. */
    String jsonLines(String body) {
        JsonNode root;
        try {
            root = json.readTree(body);
        } catch (Exception e) {
            throw ApiException.badRequest("The body is not valid JSON.");
        }
        if (!root.isArray()) {
            return root.isTextual() ? root.asText() : root.toString();
        }
        StringBuilder out = new StringBuilder();
        for (JsonNode n : root) {
            out.append(n.isTextual() ? n.asText().replace('\n', ' ') : n.toString()).append('\n');
        }
        return out.toString();
    }

    @Operation(summary = "Watch the workspace's live stream (Server-Sent Events: lines, stats, findings, ping)")
    @GetMapping(value = "/api/workspaces/{ws}/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter watch(@PathVariable long ws) {
        access.require(ws, Role.VIEWER);
        try {
            return hub.subscribe(ws);
        } catch (IllegalStateException e) {
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, e.getMessage());
        }
    }

    @Operation(summary = "Copy the buffered stream into your analyzer session, like an uploaded file")
    @PostMapping("/api/workspaces/{ws}/stream/snapshot")
    public Map<String, Object> snapshot(@PathVariable long ws, HttpServletRequest request) {
        access.require(ws, Role.VIEWER);
        List<LogEvent> events = hub.snapshot(ws);
        if (events.isEmpty()) {
            throw ApiException.badRequest("Nothing has been streamed yet.");
        }
        String sessionId = request.getSession(true).getId();
        store.set(sessionId, "live-stream.log", events);
        access.select(request, ws);
        LogSummary summary = analysis.summarize(events, contexts.of(ws));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("file", "live-stream.log");
        body.put("loaded", events.size());
        body.put("summary", summary);
        return body;
    }

    @Operation(summary = "Empty the stream buffer (analyst)")
    @DeleteMapping("/api/workspaces/{ws}/stream")
    public ResponseEntity<Void> clear(@PathVariable long ws) {
        WorkspaceAccess.Ctx ctx = access.require(ws, Role.ANALYST);
        hub.clear(ws);
        team.audit(ws, ctx.userId(), "stream.clear", null);
        return ResponseEntity.noContent().build();
    }
}
