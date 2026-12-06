package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.CustomRule;
import com.abhijeet.loganalyzer.model.CustomRule.Field;
import com.abhijeet.loganalyzer.model.CustomRule.GroupBy;
import com.abhijeet.loganalyzer.model.CustomRule.Operator;
import com.abhijeet.loganalyzer.model.Severity;

import java.util.List;

/**
 * A small built-in library of community detection rules people can import with one click, and the
 * shape rules take when exported or imported as JSON.
 */
public final class RuleTemplates {

    public record Template(String id, String category, CustomRule rule) {
    }

    private RuleTemplates() {
    }

    private static CustomRule rule(String name, String description, Severity severity, Field field, Operator op,
                                   String value, int threshold, GroupBy groupBy, int window, String mitre, String fix) {
        return new CustomRule(0, name, description, severity, field, op, value, threshold, groupBy, window, mitre, fix, true, 1);
    }

    public static final List<Template> ALL = List.of(
            new Template("log4shell", "Web exploitation", rule("Log4Shell (JNDI lookup)",
                    "Requests or headers containing a ${jndi:...} lookup, the Log4Shell exploit pattern.",
                    Severity.CRITICAL, Field.RAW, Operator.CONTAINS, "${jndi:", 1, GroupBy.NONE, 0,
                    "T1190 Exploit Public-Facing Application", "Patch Log4j to 2.17+ and block the source.")),
            new Template("spring4shell", "Web exploitation", rule("Spring4Shell probe",
                    "Requests setting class.module.classLoader, the Spring4Shell pattern.", Severity.CRITICAL,
                    Field.RAW, Operator.CONTAINS, "class.module.classloader", 1, GroupBy.NONE, 0,
                    "T1190 Exploit Public-Facing Application", "Patch Spring and validate request binding.")),
            new Template("git-config-probe", "Reconnaissance", rule("Exposed .git / .env probe",
                    "Requests for /.git/ or /.env, which leak source and secrets when served.", Severity.HIGH,
                    Field.PATH, Operator.REGEX, "/\\.(git|env)\\b", 1, GroupBy.NONE, 0, "T1595 Active Scanning",
                    "Block these paths at the web server and never deploy them.")),
            new Template("webshell-upload", "Web exploitation", rule("Possible web shell",
                    "Requests to common web-shell names such as c99.php or shell.jsp.", Severity.CRITICAL, Field.PATH,
                    Operator.REGEX, "(c99|r57|shell|cmd|webshell)\\.(php|jsp|asp)", 1, GroupBy.NONE, 0,
                    "T1505.003 Web Shell", "Remove the file, rotate credentials and review how it was uploaded.")),
            new Template("admin-bruteforce", "Credential access", rule("Admin login brute force",
                    "Many requests to admin login paths from one address.", Severity.HIGH, Field.PATH, Operator.REGEX,
                    "(wp-login|/admin|xmlrpc)", 20, GroupBy.IP, 5, "T1110 Brute Force",
                    "Rate-limit the login, require MFA and block the source.")),
            new Template("user-agent-sqlmap", "Reconnaissance", rule("Known attack tool",
                    "The user agent names a scanner such as sqlmap or nikto.", Severity.MEDIUM, Field.USER_AGENT,
                    Operator.REGEX, "(sqlmap|nikto|nmap|masscan|acunetix)", 1, GroupBy.NONE, 0, "T1595 Active Scanning",
                    "Block the source; these tools are not ordinary traffic.")),
            new Template("server-error-burst", "Availability", rule("5xx error burst",
                    "A burst of server errors in a short window, which can mean an outage or an attack.",
                    Severity.MEDIUM, Field.STATUS, Operator.AT_LEAST, "500", 50, GroupBy.NONE, 5, null,
                    "Check the application and database health for that period.")),
            new Template("ssh-root-attempt", "Credential access", rule("Root login attempts",
                    "Repeated authentication for the root account.", Severity.HIGH, Field.USER, Operator.EQUALS,
                    "root", 5, GroupBy.IP, 10, "T1110 Brute Force", "Disable direct root login over SSH.")));

    public static Template byId(String id) {
        return ALL.stream().filter(t -> t.id().equals(id)).findFirst().orElse(null);
    }
}
