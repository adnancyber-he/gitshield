# 🛡️ GitShield — GitHub Sensitive Data Leak Scanner

GitShield is a **privacy-first, client-side security tool** that scans public GitHub repositories for exposed secrets and sensitive data — directly in your browser.

🔒 **No backend. No data storage. No tracking.**  
Everything runs locally for maximum privacy.

---

## 🚀 Features

### 🔍 Repository Scanning
- Enter a GitHub username
- Automatically fetches all public repositories
- Recursively scans repository file trees

### 🧠 Advanced Detection Engine
Detects **30+ types of sensitive data**, including:

- 🔑 API Keys (AWS, Google, Stripe, Firebase)
- 🔐 Tokens (GitHub, Slack, Bearer tokens)
- 🗝️ Private Keys (RSA, SSH, PGP, EC)
- 🔒 Hardcoded passwords & secrets
- 🛢️ Database URIs (MongoDB, PostgreSQL, MySQL, Redis)
- ☁️ Cloud credentials (AWS, Azure)
- 🐳 Docker auth configs
- 💳 Crypto private keys
- 📁 Sensitive file types:
  - `.env`, `.pem`, `.p12`
  - `id_rsa`, `credentials.json`
  - `secrets.yml`, and more

---

## 📊 Output & Reporting

GitShield provides a clear, structured report:

- 📈 Summary statistics:
  - Total repos scanned
  - Files analyzed
  - Critical / High findings

- 🚨 Risk classification:
  - **Critical**
  - **High**
  - **Low**

- 📦 Per-repository breakdown:
  - Severity badges
  - File paths (clickable to GitHub)
  - Redacted sensitive matches

---

## ⚡ Performance & Limits

To ensure fast scans:

- Scans up to **30 repositories per run**
- Analyzes up to **60 files per repository**

### 🔓 Increase Limits with GitHub Token
Add a GitHub Personal Access Token to:
- Boost rate limit from **60 → 5000 requests/hour**

---

## 🔐 Privacy First

GitShield is designed with privacy at its core:

- ✅ Runs entirely in your browser
- ✅ No data is sent to any server
- ✅ No logging or storage of scan results
- ✅ No external tracking

---

## 🧪 How It Works

1. Enter a GitHub username
2. GitShield fetches public repositories via GitHub API
3. Traverses repository file trees
4. Downloads file contents
5. Scans using pattern-based detection engine
6. Displays findings with severity and context

---

## 🛠️ Tech Stack

- Frontend: JavaScript / TypeScript
- GitHub REST API
- Regex-based detection engine
- Browser-based execution (no backend)

---

## ⚠️ Disclaimer

GitShield is intended for:

- Security research
- Personal audits
- Educational purposes

🚫 Do NOT use this tool for:
- Unauthorized scanning of private data
- Malicious exploitation

Always follow **responsible disclosure practices** when identifying sensitive data.

---

## 🧭 Roadmap

Upcoming features:

- 🔍 Deep scan mode (full repo traversal)
- 🧬 Commit history scanning
- 🧠 AI-assisted detection
- 🏢 Organization-level scanning
- 📉 False-positive reduction
- 🔁 Secret deduplication
- 🛡️ Validation of detected secrets

---

## 🤝 Contributing

Contributions are welcome!

Ways to contribute:
- Improve detection patterns
- Add new integrations
- Optimize performance
- Enhance UI/UX

---

## ⭐ Support the Project

If you find GitShield useful:

- ⭐ Star this repository
- 🐛 Report issues
- 💡 Suggest new features

---

## 📜 License

MIT License

---

## 💡 Inspiration

Built to help developers and security researchers quickly identify and prevent accidental exposure of sensitive data on GitHub.

---

## 🧠 Author

Built with focus on **privacy, speed, and real-world security use cases**.
