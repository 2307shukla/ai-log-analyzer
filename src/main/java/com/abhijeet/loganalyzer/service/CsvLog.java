package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.LogEvent;
import com.abhijeet.loganalyzer.model.LogFormat;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.BiFunction;

/**
 * Reads logs exported as CSV (as SIEMs, firewalls and web servers often produce). The header row names
 * the columns; known names (time, ip, method, path, status, user, message, ...) map to event fields, and
 * a "raw" or "message" column, or the whole row, is kept as the line so the detection rules still apply.
 */
public final class CsvLog {

    private static final List<String> TIME = List.of("timestamp", "time", "date", "datetime", "@timestamp", "eventtime", "_time");
    private static final List<String> IP = List.of("ip", "src_ip", "source_ip", "srcip", "client_ip", "clientip", "remote_addr", "src", "source");
    private static final List<String> USER = List.of("user", "username", "user_name", "account", "accountname");
    private static final List<String> METHOD = List.of("method", "http_method", "verb");
    private static final List<String> PATH = List.of("path", "url", "uri", "request", "request_uri");
    private static final List<String> STATUS = List.of("status", "status_code", "statuscode", "response", "response_code", "http_status");
    private static final List<String> UA = List.of("user_agent", "useragent", "ua", "agent");
    private static final List<String> MESSAGE = List.of("message", "msg", "raw", "log", "event", "detail", "description");
    private static final List<String> LEVEL = List.of("level", "severity", "loglevel", "log_level");

    private static final DateTimeFormatter[] TIME_FORMATS = {
            DateTimeFormatter.ISO_OFFSET_DATE_TIME, DateTimeFormatter.ISO_INSTANT,
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss[.SSS][ ][XXX][X]", Locale.ROOT),
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss[.SSS]", Locale.ROOT),
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.ROOT),
            DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z", Locale.ENGLISH),
            DateTimeFormatter.ofPattern("MM/dd/yyyy HH:mm:ss", Locale.ROOT),
    };

    private CsvLog() {
    }

    /** True when the first line is a comma-or-semicolon header naming at least two columns we understand. */
    public static boolean looksLikeCsv(String content) {
        int nl = content.indexOf('\n');
        String header = (nl < 0 ? content : content.substring(0, nl)).strip();
        if (header.isEmpty() || header.length() > 4000 || header.startsWith("{") || header.startsWith("[")) {
            return false;
        }
        List<String> cols = splitRow(header, delimiter(header));
        if (cols.size() < 2) {
            return false;
        }
        int known = 0;
        boolean hasText = false;
        for (String c : cols) {
            String key = normalise(c);
            if (key.isEmpty() || key.length() > 60 || c.contains(" ") && key.length() > 40) {
                return false; // a sentence, not a column name
            }
            if (isKnown(key)) {
                known++;
            }
            if (MESSAGE.contains(key) || PATH.contains(key)) {
                hasText = true;
            }
        }
        return known >= 2 || (known >= 1 && hasText);
    }

    /**
     * @param lineParser used on the reconstructed text line so the normal detectors still run
     * @param year       the reference year for times that have no year
     * @return events, or null when the file does not parse as CSV
     */
    public static List<LogEvent> parse(String content, int maxLines,
                                       BiFunction<String, Integer, LogEvent> lineParser, int year) {
        java.util.Iterator<String> it = content.lines().iterator();
        String header = null;
        while (it.hasNext() && header == null) {
            String l = it.next();
            if (!l.isBlank()) {
                header = l.strip();
            }
        }
        if (header == null) {
            return null;
        }
        char delimiter = delimiter(header);
        List<String> cols = splitRow(header, delimiter).stream().map(CsvLog::normalise).toList();
        List<LogEvent> events = new ArrayList<>();
        while (it.hasNext() && events.size() < maxLines) {
            String row = it.next();
            if (row.isBlank()) {
                continue;
            }
            try {
                events.add(toEvent(cols, splitRow(row.strip(), delimiter), row.strip(), lineParser, year));
            } catch (RuntimeException e) {
                events.add(new LogEvent(null, null, null, null, null, false, row.strip(), null, null,
                        LogFormat.CSV, null, null, null, null));
            }
        }
        return events;
    }

    private static LogEvent toEvent(List<String> cols, List<String> values, String row,
                                    BiFunction<String, Integer, LogEvent> lineParser, int year) {
        String ip = pick(cols, values, IP);
        String user = pick(cols, values, USER);
        String method = pick(cols, values, METHOD);
        String path = pick(cols, values, PATH);
        Integer status = intOrNull(pick(cols, values, STATUS));
        String ua = pick(cols, values, UA);
        String level = pick(cols, values, LEVEL);
        String message = pick(cols, values, MESSAGE);
        Instant time = parseTime(pick(cols, values, TIME));

        // Build a text line the existing detectors understand, then keep its findings but prefer the columns.
        String synthetic = (method != null ? method + " " : "") + (path != null ? path + " " : "")
                + (status != null ? status + " " : "") + (message != null ? message : row);
        LogEvent base = lineParser.apply(synthetic.strip().isEmpty() ? row : synthetic.strip(), year);

        boolean authFailure = base.authFailure()
                || (status != null && (status == 401 || status == 403))
                || (message != null && message.toLowerCase(Locale.ROOT).matches(".*(failed|invalid|denied|unauthorized).*"));

        return new LogEvent(
                ip != null ? ip : base.ip(),
                method != null ? method.toUpperCase(Locale.ROOT) : base.method(),
                path != null ? path : base.path(),
                status != null ? status : base.status(),
                ua != null ? ua : base.userAgent(),
                authFailure,
                row,
                time != null ? time : base.timestamp(),
                user != null ? user : base.user(),
                LogFormat.CSV,
                level != null ? level.toUpperCase(Locale.ROOT) : base.level(),
                base.category(),
                message != null ? message : base.detail(),
                base.port());
    }

    private static String pick(List<String> cols, List<String> values, List<String> names) {
        for (String name : names) {
            int i = cols.indexOf(name);
            if (i >= 0 && i < values.size()) {
                String v = values.get(i).strip();
                if (!v.isEmpty() && !v.equalsIgnoreCase("null") && !v.equals("-")) {
                    return v.length() > 2000 ? v.substring(0, 2000) : v;
                }
            }
        }
        return null;
    }

    static char delimiter(String header) {
        int commas = count(header, ',');
        int semis = count(header, ';');
        int tabs = count(header, '\t');
        if (tabs >= commas && tabs >= semis && tabs > 0) {
            return '\t';
        }
        return semis > commas ? ';' : ',';
    }

    /** A minimal RFC-4180 row splitter: quotes, escaped quotes and the delimiter inside quotes. */
    static List<String> splitRow(String row, char delimiter) {
        List<String> out = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < row.length(); i++) {
            char c = row.charAt(i);
            if (quoted) {
                if (c == '"') {
                    if (i + 1 < row.length() && row.charAt(i + 1) == '"') {
                        field.append('"');
                        i++;
                    } else {
                        quoted = false;
                    }
                } else {
                    field.append(c);
                }
            } else if (c == '"') {
                quoted = true;
            } else if (c == delimiter) {
                out.add(field.toString());
                field.setLength(0);
            } else {
                field.append(c);
            }
        }
        out.add(field.toString());
        return out;
    }

    private static boolean isKnown(String key) {
        return TIME.contains(key) || IP.contains(key) || USER.contains(key) || METHOD.contains(key)
                || PATH.contains(key) || STATUS.contains(key) || UA.contains(key) || MESSAGE.contains(key)
                || LEVEL.contains(key);
    }

    private static String normalise(String name) {
        return name.strip().toLowerCase(Locale.ROOT).replace("\"", "").replaceAll("[\\s-]+", "_");
    }

    private static int count(String s, char c) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == c) {
                n++;
            }
        }
        return n;
    }

    private static Integer intOrNull(String v) {
        if (v == null) {
            return null;
        }
        try {
            int n = Integer.parseInt(v.trim());
            return n >= 100 && n < 600 ? n : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    static Instant parseTime(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String v = value.strip().replace('T', ' ').contains(" ") ? value.strip() : value.strip();
        // Epoch seconds or milliseconds.
        if (v.matches("\\d{10}")) {
            return Instant.ofEpochSecond(Long.parseLong(v));
        }
        if (v.matches("\\d{13}")) {
            return Instant.ofEpochMilli(Long.parseLong(v));
        }
        for (DateTimeFormatter fmt : TIME_FORMATS) {
            try {
                return OffsetDateTime.parse(v, fmt).toInstant();
            } catch (RuntimeException ignored) {
                // try the next format
            }
            try {
                return LocalDateTime.parse(v, fmt).toInstant(ZoneOffset.UTC);
            } catch (RuntimeException ignored) {
                // try the next format
            }
        }
        return null;
    }
}
