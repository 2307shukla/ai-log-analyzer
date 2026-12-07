# AI Log Analyzer

[![CI](https://github.com/2307shukla/ai-log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/2307shukla/ai-log-analyzer/actions/workflows/ci.yml)
![Java 21](https://img.shields.io/badge/Java-21-orange)
![Spring Boot 3.3](https://img.shields.io/badge/Spring%20Boot-3.3-6db33f)
![License: MIT](https://img.shields.io/badge/License-MIT-blue)

Security log analysis platform: detects attacks in server, cloud and application logs, maps them to MITRE ATT&CK, and uses AI to write the incident report.

- **Live demo:** https://ai-log-analyzer-5l3n.onrender.com
- **SOC dashboard:** https://ai-log-analyzer-5l3n.onrender.com/dashboard.html (free sign-up)
- **API docs:** https://ai-log-analyzer-5l3n.onrender.com/swagger-ui.html

> Free hosting: the first request after an idle period can take up to a minute.

![SOC dashboard](docs/screenshots/soc-dashboard.jpg)

## Key features

- **12 log formats, auto-detected:** Apache/Nginx, SSH, syslog, Windows events, AWS CloudTrail, Azure, GCP, firewall, Docker/Kubernetes, Spring Boot, JSON, CSV.
- **34 detection rules:** brute force, password spraying, SQL injection, path traversal, privilege escalation, cloud misconfiguration and more.
- **MITRE ATT&CK mapping** on every finding, with a technique heatmap and per-attacker timeline.
- **Risk scoring** for each file, finding and IP, with offline GeoIP.
- **AI incident report and chat**, grounded only in the computed findings.
- **Multi-stage attack correlation** across log sources.
- **Team workspaces:** roles, cases, custom rules, Sigma import, threat intel, API keys, 2FA and optional SSO (OIDC).
- **Alerts** to Slack, Microsoft Teams, signed webhooks or email.
- **Exports:** PDF report, CSV, JSON and Markdown.

## Tech stack

- **Backend:** Java 21, Spring Boot 3, Spring Security, Spring Data JPA, Flyway
- **AI:** Spring AI with Groq (`openai/gpt-oss-120b`); any OpenAI-compatible provider
- **Data:** PostgreSQL (Neon) or in-memory H2
- **Frontend:** HTML, JavaScript, Chart.js
- **DevOps:** Docker, GitHub Actions CI, CodeQL, Dependabot, Render

## Quick start

```bash
git clone https://github.com/2307shukla/ai-log-analyzer.git
cd ai-log-analyzer
export AI_API_KEY=your-groq-key      # free: https://console.groq.com/keys
./mvnw spring-boot:run               # http://localhost:8080
```

- Everything except the AI report and chat works without a key.
- Docker: `docker build -t ai-log-analyzer . && docker run -p 8080:8080 -e AI_API_KEY=your-key ai-log-analyzer`

## Deploy free on Render

- New **Web Service** from this repository, runtime **Docker**, instance **Free**.
- Environment: `AI_API_KEY` (Groq key) and `DATABASE_URL` (free Neon Postgres URL).
- Health check path: `/actuator/health`.

## Documentation

- Full feature list, detection rules, API, configuration and test details: [docs/DETAILS.md](docs/DETAILS.md)
- Security policy: [SECURITY.md](SECURITY.md)

## License

MIT, see [LICENSE](LICENSE).
