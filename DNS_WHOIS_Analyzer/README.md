# 🔐 DNS & WHOIS Analyzer

### Cybersecurity Domain Intelligence Dashboard

DNS & WHOIS Analyzer is a Python-based cybersecurity tool that collects domain information, analyzes DNS records, retrieves WHOIS registration details, and checks basic email security configurations.

The application provides an interactive web dashboard built using Streamlit and automatically generates JSON and PDF analysis reports.

---

## 🚀 Features

### 1. DNS Lookup

Collects important DNS records of a domain:

- A Records
- AAAA Records
- MX Records
- NS Records
- TXT Records

### 2. WHOIS Lookup

Retrieves domain registration information:

- Domain Name
- Registrar
- Creation Date
- Expiration Date
- Updated Date
- Domain Status
- Name Servers
- Registrant Information (when publicly available)

### 3. Email Security Analysis

Checks basic email security configurations:

- SPF Record Detection
- DMARC Record Detection
- SPF Policy Observation
- DMARC Policy Observation

### 4. Domain Validation

Validates domain name format before performing analysis.

### 5. Automatic Report Generation

Generates two types of reports:

- JSON Report
- PDF Security Report

### 6. Interactive Dashboard

The Streamlit dashboard provides:

- Domain search functionality
- DNS information display
- WHOIS information display
- Email security findings
- JSON report download
- PDF report download

---

## 🛠️ Technologies Used

| Technology          | Purpose                     |
| ------------------- | --------------------------- |
| Python              | Core programming language   |
| Streamlit           | Graphical user interface    |
| dnspython           | DNS record lookup           |
| python-whois        | WHOIS information retrieval |
| ReportLab           | PDF report generation       |
| JSON                | Structured report storage   |
| Regular Expressions | Domain validation           |

---

## 📂 Project Structure

```text
DNS_WHOIS_Analyzer/
│
├── venv/
│
├── main.py
├── app.py
├── dns_lookup.py
├── whois_lookup.py
├── security_analysis.py
├── pdf_report.py
│
├── requirements.txt
├── README.md
│
└── reports/
    ├── domain_report.json
    └── domain_security_report.pdf
```

---

## ⚙️ Installation and Setup

### Step 1: Clone the Repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

Replace the placeholder with your actual GitHub repository URL.

### Step 2: Open the Project Folder

```bash
cd DNS_WHOIS_Analyzer
```

### Step 3: Create a Virtual Environment

```bash
python -m venv venv
```

### Step 4: Activate the Virtual Environment

For Windows PowerShell:

```powershell
venv\Scripts\Activate.ps1
```

### Step 5: Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### Step 6: Run the Application

Launch the interactive dashboard:

```bash
python -m streamlit run app.py
```

Open the local URL displayed in your terminal, usually:

```text
http://localhost:8501
```

---

## 🖥️ How to Use

1. Launch the Streamlit application.
2. Enter a domain name, such as `google.com`.
3. Click the **Analyze Domain** button.
4. Wait for DNS and WHOIS information to load.
5. Explore the DNS Records tab.
6. View domain registration details in the WHOIS tab.
7. Check SPF and DMARC findings in the Security Analysis tab.
8. Download the generated JSON or PDF report.

---

## 📊 Sample Analysis

Example target domain:

```text
google.com
```

The application collects:

- DNS records
- WHOIS registration details
- SPF configuration
- DMARC configuration

The results are displayed in the dashboard and saved as downloadable reports.

---

## 📄 Generated Reports

The application automatically creates a `reports` folder.

It stores:

- JSON files containing structured analysis data.
- PDF files containing readable domain analysis reports.

These reports can be used for documentation and further analysis.

---

## 🔒 Security and Limitations

- The project performs passive DNS and WHOIS information gathering.
- It does not exploit vulnerabilities or attempt unauthorized access.
- SPF and DMARC checks are basic configuration observations, not a complete email security audit.
- WHOIS information may be restricted or privacy-protected.
- DNS responses can vary depending on DNS resolvers and network availability.
- A missing record does not necessarily indicate that a domain is compromised.

---

## 🎯 Project Objectives

- Understand DNS architecture and domain resolution.
- Learn how WHOIS information is retrieved.
- Understand SPF and DMARC email security mechanisms.
- Develop practical Python programming skills.
- Generate structured cybersecurity analysis reports.
- Build an interactive cybersecurity dashboard.

---

## 🔮 Future Enhancements

- Domain security scoring system.
- SSL/TLS certificate analysis.
- DNS propagation checking.
- Historical DNS analysis.
- Advanced security recommendations.
- More detailed visualization and analytics.

---

## 👩‍💻 Author

Developed as a Python and Cybersecurity project.

**Project Name:** DNS & WHOIS Analyzer

---

## ⚠️ Disclaimer

This project is intended for educational and informational purposes only.

It collects publicly accessible domain information and performs basic security configuration checks. It does not guarantee that a domain is secure or free from vulnerabilities.
