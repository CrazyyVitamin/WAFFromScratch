# 🛡️ WAF From Scratch — Interactive Interview Prep

A comprehensive, interactive **Web Application Firewall (WAF)** interview preparation tool built with **React + Vite**, containerized with **Docker**, and served via **Nginx**.

![WAF From Scratch](https://img.shields.io/badge/WAF-From%20Scratch-00b4d8?style=for-the-badge&logo=shieldsdotio&logoColor=white)
![React](https://img.shields.io/badge/React-18-61dafb?style=for-the-badge&logo=react&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ed?style=for-the-badge&logo=docker&logoColor=white)
![Nginx](https://img.shields.io/badge/Nginx-Alpine-009639?style=for-the-badge&logo=nginx&logoColor=white)

---

## 📋 Overview

**WAF From Scratch** is a single-page application designed to help security engineers prepare for WAF-related interviews and certifications. It covers **48+ questions** across **11 modules**, from fundamental concepts to advanced real-world scenarios.

### Modules Covered

| Module | Topics | Level |
|---|---|---|
| 🛡️ **WAF Fundamentals** | Deployment modes, security models, bypass techniques | L1–L2 |
| 🔐 **OWASP Top 10** | SQLi, XSS, SSRF, Broken Access Control, CRS | L1–L2 |
| ☁️ **Cloud WAFs** | AWS WAFv2, Azure WAF, GCP Cloud Armor, rate limiting | L2 |
| 🖥️ **F5 / NGINX** | BIG-IP ASM, iRules, NGINX App Protect | L2 |
| 🌐 **Networking Protocols** | HTTP/2, WebSocket, gRPC, TCP SYN flood | L2–L3 |
| 🧪 **Security Testing** | Burp Suite, OWASP ZAP, WAF validation methodology | L2 |
| 🐳 **Kubernetes & Containers** | Ingress controller WAF, sidecar pattern, container runtimes | L2–L3 |
| 💻 **Scripting & Automation** | Python log parsing, Terraform modules, CI/CD pipelines | L2–L3 |
| 🔧 **Troubleshooting & RCA** | False positives, 502/504 RCA, monitoring dashboards | L2–L3 |
| 🔗 **API Security** | REST/GraphQL protection, OWASP API Top 10 | L2–L3 |
| 🎯 **Scenario-Based** | Flash sale FPs, Log4Shell, pentest bypasses, M&A integration | L2–L3 |

### Features

- 🔍 **Search & Filter** — Full-text search across questions and answers, difficulty level filtering (L1/L2/L3)
- 🔖 **Bookmarks** — Save questions for later review
- ✅ **Progress Tracking** — Mark questions as mastered with a visual progress bar
- 🎴 **Reveal Toggle** — Think through your answer before revealing the solution
- 🌙 **Dark Cybersecurity Theme** — Sleek, terminal-inspired dark UI with IBM Plex Mono typography

---

## 🚀 Quick Start

### Prerequisites

- [Docker](https://docs.docker.com/get-docker/) & [Docker Compose](https://docs.docker.com/compose/install/) installed

### Run with Docker Compose

```bash
# Clone the repository
git clone https://github.com/CrazyyVitamin/WAFFromScratch.git
cd WAFFromScratch

# Build and start the container
docker compose up -d --build

# Open in your browser
# http://localhost:3000
```

The application will be available at **http://localhost:3000**.

### Stop the Container

```bash
docker compose down
```

---

## 🏗️ Architecture

```
┌──────────────────────────────────────────────────┐
│                  Docker Compose                  │
│                                                  │
│  ┌────────────────────────────────────────────┐  │
│  │           waf-from-scratch                 │  │
│  │                                            │  │
│  │   ┌──────────────┐    ┌─────────────────┐  │  │
│  │   │  Nginx       │    │   Static Files  │  │  │
│  │   │  (Alpine)    │─▶▶│   (Vite Build)  │  │  │
│  │   │  Port 80     │    │   index.html    │  │  │
│  │   └──────────────┘    │   assets/*.js   │  │  │
│  │         ▲             └─────────────────┘  │  │
│  └─────────│──────────────────────────────────┘  │
│            │                                     │
└────────────│─────────────────────────────────────┘
             │
        Host :3000
```

### Multi-Stage Docker Build

| Stage | Base Image | Purpose |
|---|---|---|
| **Builder** | `node:20-alpine` | Installs dependencies & builds the Vite production bundle |
| **Runtime** | `nginx:stable-alpine` | Serves the static `dist/` output (~30 MB final image) |

---

## 🛠️ Development (Without Docker)

```bash
# Install dependencies
npm install

# Start dev server (hot reload)
npm run dev

# Build for production
npm run build

# Preview production build
npm run preview
```

---

## 📁 Project Structure

```
WAFFromScratch/
├── public/
│   └── vite.svg              # Favicon
├── src/
│   ├── app.jsx                # Main application (questions, UI, logic)
│   └── main.jsx               # React entry point
├── .dockerignore              # Docker build context exclusions
├── .gitignore                 # Git ignore rules
├── docker-compose.yml         # Docker Compose service definition
├── Dockerfile                 # Multi-stage build (Node → Nginx)
├── index.html                 # Vite SPA entry HTML
├── nginx.conf                 # Nginx config (gzip, SPA fallback, caching)
├── package.json               # Node.js dependencies & scripts
├── vite.config.js             # Vite build configuration
└── README.md                  # This file
```

---

## 🔧 Configuration

### Docker Compose Ports

By default, the app is exposed on port **3000**. To change it, edit `docker-compose.yml`:

```yaml
ports:
  - "8080:80"   # Change 3000 to your preferred port
```

### Nginx

The `nginx.conf` includes:
- **Gzip compression** for JS, CSS, SVG, and JSON
- **SPA fallback** (`try_files $uri $uri/ /index.html`)
- **Aggressive caching** (1 year) for static assets with immutable headers

---

## 📝 License

This project is open-source and available under the [MIT License](LICENSE).

---

## 🙌 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/new-questions`)
3. Commit your changes (`git commit -m 'Add new OWASP questions'`)
4. Push to the branch (`git push origin feature/new-questions`)
5. Open a Pull Request

---

> **Built with ❤️ for the security community.**
