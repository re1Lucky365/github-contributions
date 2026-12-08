mayRunning Betterleaks, Gitleaks, and Semgrep locally and in CI on Git repositories gives you layered coverage: full Git history and pre-commit secret detection, high-throughput secret validation/redaction, and pattern/dataflow Static Application Security Testing (SAST).
> ⚠️ WARNING: Exposed Secrets Are Already Compromised
> If a scan finds a real key, token, or password in Git history, revoke and rotate the credential immediately before rewriting history (git filter-repo or BFG). Cleaning history removes the commit string but does not invalidate an already-exposed secret.
> 
1. Gitleaks: Full Git History & Pre-Commit Secret Scanning
Gitleaks inspects git log -p patches and working trees to catch secrets introduced in past commits—even if a later commit deleted them.
Local Commands
 * Scan full Git commit history on a local repository:
   gitleaks git -v /path/to/repo

   (On older/compatible invocations, gitleaks detect --source /path/to/repo --verbose is also used.)
 * Scan a specific commit range or branch:
   gitleaks git -v --log-opts="--all main~10..HEAD" /path/to/repo

 * Export a JSON report for triage or CI artifacts:
   gitleaks git --report-format json --report-path gitleaks-report.json /path/to/repo

 * Block secrets before commit by adding a .git/hooks/pre-commit script (chmod +x .git/hooks/pre-commit) that runs gitleaks protect --staged (or gitleaks git --staged depending on version).
GitHub Actions Example
name: Gitleaks Secret Scan
on: [push, pull_request]

jobs:
  gitleaks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0 # Required so Gitleaks can scan full Git history
      - uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}

2. Betterleaks: High-Throughput Scanning, Validation & Redaction
Betterleaks (MIT-licensed, maintained by the Gitleaks team) focuses on high-throughput scanning, prefilters, BPE false-positive filtering, and optional credential validation/analysis or log/text redaction.
Local Commands
 * Scan a local Git repository or directory (no external credential validation calls by default):
   betterleaks git -v /path/to/repo

 * Validate or analyze detected credentials when you explicitly want provider checks (-v / --validate or -a / --analyze, or BETTERLEAKS_VALIDATE=true / BETTERLEAKS_ANALYZE=true):
   betterleaks git -v --validate /path/to/repo

 * Redact secrets from logs or text streams before sharing or archiving:
   betterleaks redact app.log > app.redacted.log

 * Pin a custom .toml config instead of relying solely on shifting upstream defaults, and use .betterleaksignore or betterleaks fingerprint to track reviewed exceptions.
3. Semgrep: Open-Source SAST on Git Repositories
Semgrep scans source code and configuration files across languages using YAML rules. Community Edition rules (semgrep-rules) are open-source, while Pro/Registry rules can add cross-file and deep dataflow analysis.
Local Commands
 * Run default / community security rules against a repository:
   semgrep scan --config auto /path/to/repo

 * Run a specific ruleset or local custom YAML rule file (e.g., p/ci, p/secrets, p/security-audit, or ./custom-rules.yml):
   semgrep scan --config p/security-audit --config ./rules/ --error /path/to/repo

   (Using --error makes Semgrep exit non-zero when findings match, useful for local checks and CI gates.)
 * Output SARIF for code-scanning upload or IDE/editor integration:
   semgrep scan --config p/security-audit --sarif -o semgrep.sarif /path/to/repo

GitHub Actions Example
name: Semgrep SAST
on: [push, pull_request]

jobs:
  semgrep:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: semgrep/semgrep-action@v1
        with:
          config: >-
            p/security-audit
            p/secrets

Practical Workflow Tips
 * Use fetch-depth: 0 in CI for secret scanners: Shallow clones (fetch-depth: 1) hide prior commits from Git-history secret scans.
 * Separate fast PR checks from deep audits: Run fast staged/diff scans on every commit/PR, and run full-history secret scans + broader SAST rulesets on a schedule or default-branch push.
 * Scope suppressions tightly: Keep allowlists/ignores documented in .gitleaks.toml, .betterleaksignore, or inline rule ignores with a clear reason so real vulnerabilities are not masked.
43
Google Developer Platform


For you
Discover
Events
Benefits
Projects
Communities
Learning
Profile avatar
Robert Evans
Standard plan
Discover

Latest

All

Blog

Discussion

Yusuf Kenan Özer
2h ago
Project suspended (CONSUMER_SUSPENDED) with no email and no appeal button – Play Games Services 403
Discover how a developer is addressing a Google Cloud project suspension (CONSUMER_SUSPENDED) affecting Google Play Games Services, where no notification email or appeal option was provided in the console.



0xUU
4h ago
Billing account suspended – support promised a reply within 48h, still no response after 72+ hours
A developer shares a detailed timeline of an unexpected Google Cloud billing account suspension and subsequent closure despite maintaining a clean payment history. Read about the document verification challenges and support escalation request to preserve critical project data.



Kune Music
4h ago
Google OAuth returns the wrong YouTube channel despite correct default channel settings
A developer details a persistent issue where Google OAuth authorizes an unintended YouTube Brand Account rather than their specified default channel, even when testing with Google's official APIs Explorer. Explore the technical breakdown and join the discussion to share insights or workarounds.

1 reply


Atul Kumar Sahoo
5h ago
OAuth verification: "Request minimum scopes" failed, but the Trust & Safety email bounced
A developer encounters an issue during Google OAuth verification when the 'Request minimum scopes' check fails and the explanatory Trust & Safety email bounces due to Google Group settings. Discover how updating contact preferences and resolving scope verification issues can keep app approvals moving forward.



Li jason
10h ago
Closed Cloud Billing account still shows as Active in Google Payments — need backend cleanup to close Payments profile
A developer details an issue where a closed Google Cloud Billing account remains marked as active in the Google Payments Center, preventing payment card removal or profile closure. After encountering support limitations on the free tier, they request backend assistance from community moderators to resolve the stale account link.



webbuilder_26
11h ago
Closed Cloud Billing account still shows "Active" in Google Payments - how do I clear it?
Learn how developers are addressing an issue where a closed Google Cloud Billing account continues to show as active in the Google Payments center with no direct option to remove or cancel it.

4 replies


Anthony_Nasr
15h ago
Cloud Run min-instances=1 service replaced several times a day with no overlap (reason MANUAL_OR_CUSTOMER_MIN_INSTANCE)



News from Google
19h ago
Join Google and Kaggle’s new AI Evaluation Intensive
Ready to master evaluating AI models? Google and Kaggle have opened registration for a 5-day AI Evaluation Intensive course designed to help developers effectively benchmark and assess machine learning models.



Mayank Chauhan
19h ago
OAuth data access verification: privacy policy review pending


Larry Puzniak
22h ago
Supported read-only verification of a Cloud Logging permission under Allow, Deny and PAB


Renga Technologies
22h ago
Video Intelligence API enable fails with 403 AUTH_PERMISSION_DENIED (110002) despite Owner permissions


우영 길
22h ago
TRC Application Pending for 38 Days – Request for Assistance


xiao_xu
yesterday
Closed billing accounts still showing as Active in Payments Center - blocking AI subscription
A developer reports an issue where closed Google Cloud Billing accounts remain marked as active within the Google Payments Center, causing conflicts that block subscriptions to AI services like Gemini.

3 replies


Chandani Naik
yesterday
Multi-Agent AI Systems: Why Agent-to-Agent Coordination Needs Its Own Governance Layer
Discover why governing individual AI agents isn't enough to secure complex multi-agent workflows. Explore key architectural challenges—from context integrity to permission propagation—and learn why treating your orchestration layer as a first-class governance boundary is essential for reliable agentic systems.



雪凛 洛
yesterday
Google Cloud Platform access restricted - Appeal pending since Dec 1
A developer shares their experience dealing with a sudden, unexpected Google Cloud Platform account restriction and an open appeal pending since December 1. Learn how community members navigate console lockouts and seek manual reviews for pending access cases.

2 replies


Mohammed Azarudeen T
yesterday
Cloudsql Mandatory Maintenance
A developer seeks clarification on Cloud SQL mandatory maintenance schedules, asking whether manually applying the latest maintenance patch prior to the mandatory maintenance window prevents further downtime or automatic updates.

3 replies

for 38 Dayssince December 114943yesterdaysince Dec 1for 38 Dayssince December 1https://discuss.google.dev/t/trc-application-pending-for-38-days-request-for-assistance/420903https://discuss.google.dev/t/closed-billing-accounts-still-showing-as-active-in-payments-center-blocking-ai-subscription/420859https://discuss.google.dev/t/video-intelligence-api-enable-fails-with-403-auth-permission-denied-110002-despite-owner-permissions/420905https://discuss.google.dev/t/supported-read-only-verification-of-a-cloud-logging-permission-under-allow-deny-and-pab/420910# 1. Verify billing linkage
gcloud billing projects describe PROJECT_ID

# 2. Check effective org policies blocking API activation
gcloud resource-manager org-policies describe constraints/serviceusage.serviceUsageConsumer --project=PROJECT_ID --effective

# 3. Simulate exact permission across Allow, Deny, and PAB policies (GDP-10 / GDP-11)
gcloud policy-intelligence troubleshoot-policy iam //cloudresourcemanager.googleapis.com/projects/PROJECT_ID \
  --principal-email=PRINCIPAL_EMAIL \
  --permission=serviceusage.services.enable
gcloud projects describe PROJECT_ID
gcloud logging read 'protoPayload.serviceName="cloudresourcemanager.googleapis.com"' --project=PROJECT_ID --limit=25
gcloud logging read 'resource.type="cloud_run_revision" AND resource.labels.service_name="SERVICE_NAME" AND severity>=WARNING' --limit=50
# GCP & Developer Platform Feed Triage (2026-12-08)

## Scope
Technical classification and remediation reference compiled from public developer forum summaries on 2026-12-08.

## Summary Matrix
- **Billing & Payments Sync (4 entries):** Stale `Active` status in Google Payments Center after Cloud Billing closure (`GDP-05`, `GDP-06`, `GDP-13`); delayed support escalation on suspended billing account (`GDP-02`).
- **Access, Suspensions & IAM (5 entries):** `CONSUMER_SUSPENDED` Play Games 403 (`GDP-01`); `403 AUTH_PERMISSION_DENIED (110002)` on Video Intelligence API (`GDP-11`); Cloud Logging Allow/Deny/PAB verification (`GDP-10`); pending GCP access appeal (`GDP-15`); 38-day pending TRC application (`GDP-12`).
- **OAuth & Verification (3 entries):** Brand Account selection mismatch (`GDP-03`); bounced Trust & Safety verification email (`GDP-04`); pending privacy policy review (`GDP-09`).
- **Runtime & Database Operations (2 entries):** Cloud Run `MANUAL_OR_CUSTOMER_MIN_INSTANCE` recycling (`GDP-07`); Cloud SQL mandatory maintenance version behavior (`GDP-16`).
- **Architecture & Training (2 entries):** Multi-agent governance layer (`GDP-14`); Google & Kaggle AI Evaluation Intensive (`GDP-08`).
403on 2026-12-08forum2026-12-08privacy policy reviewgcloud projects describe PROJECT_ID
gcloud logging read 'protoPayload.serviceName="cloudresourcemanager.googleapis.com"' --project=PROJECT_ID --limit=25
protoPayload.serviceName="cloudresourcemanager.googleapis.com
# 1. Verify billing linkage
gcloud billing projects describe PROJECT_ID

# 2. Check effective org policies blocking API activation
gcloud resource-manager org-policies describe constraints/serviceusage.serviceUsageConsumer --project=PROJECT_ID --effective

# 3. Simulate exact permission across Allow, Deny, and PAB policies (GDP-10 / GDP-11)
gcloud policy-intelligence troubleshoot-policy iam //cloudresourcemanager.googleapis.com/projects/PROJECT_ID \
  --principal-email=PRINCIPAL_EMAIL \
  --permission=serviceusage.services.enable
cloudresourcemanager.googleapis.com/projects/PROJECT_ID
gcloud logging read 'resource.type="cloud_run_revision" AND resource.labels.service_name="SERVICE_NAME" AND severity>=WARNING' --limit=50
# GCP & Developer Platform Feed Triage (2026-12-08)

## Scope
Technical classification and remediation reference compiled from public developer forum summaries on 2026-12-08.

## Summary Matrix
- **Billing & Payments Sync (4 entries):** Stale `Active` status in Google Payments Center after Cloud Billing closure (`GDP-05`, `GDP-06`, `GDP-13`); delayed support escalation on suspended billing account (`GDP-02`).
- **Access, Suspensions & IAM (5 entries):** `CONSUMER_SUSPENDED` Play Games 403 (`GDP-01`); `403 AUTH_PERMISSION_DENIED (110002)` on Video Intelligence API (`GDP-11`); Cloud Logging Allow/Deny/PAB verification (`GDP-10`); pending GCP access appeal (`GDP-15`); 38-day pending TRC application (`GDP-12`).
- **OAuth & Verification (3 entries):** Brand Account selection mismatch (`GDP-03`); bounced Trust & Safety verification email (`GDP-04`); pending privacy policy review (`GDP-09`).
- **Runtime & Database Operations (2 entries):** Cloud Run `MANUAL_OR_CUSTOMER_MIN_INSTANCE` recycling (`GDP-07`); Cloud SQL mandatory maintenance version behavior (`GDP-16`).
- **Architecture & Training (2 entries):** Multi-agent governance layer (`GDP-14`); Google & Kaggle AI Evaluation Intensive (`GDP-08`).
2026-12-08
forum
on 2026-12-08
403protoPayload.serviceName="cloudresourcemanager.googleapis.comcloudresourcemanager.googleapis.com/projects/PROJECT_IDprotoPayload.serviceName="cloudresourcemanager.googleapis.com
![Profile views](https://gpvc.arturio.dev/BEPb) 
![GitHub top language](https://img.shields.io/github/languages/top/BEPb/github-contributions) 
![GitHub language count](https://img.shields.io/github/languages/count/BEPb/github-contributions)
![GitHub code size in bytes](https://img.shields.io/github/languages/code-size/BEPb/github-contributions)
![GitHub repo size](https://img.shields.io/github/repo-size/BEPb/github-contributions) 
![GitHub](https://img.shields.io/github/license/BEPb/github-contributions) 
![GitHub last commit](https://img.shields.io/github/last-commit/BEPb/github-contributions)
![GitHub User's stars](https://img.shields.io/github/stars/BEPb?style=social)
<p align="left">
<img src="https://visitor-badge.laobi.icu/badge?page_id=BEPb.github-contributions" alt="visitors"/>
</p>


![](./example/i_l_p.png)


Read this in other languages: [Russian](README.ru.md), [हिन्दी](README.hindi.md), [中國人](README.chinese.md)

# GitHub Contributions
If you want to beautify your GitHub activity history, then the capabilities of the Python script ``github_paint.py``
will help you replace contributions for the specified period.

## Redoing the activity on GitHub, drawing in the profile
As a source, you must prepare an image of 52 by 7 pixels in advance: it will
automatically converted into commits on your behalf to your separate repository.


This program itself initializes an empty repository with the README.md file and starts generating file updates with
adding contributions: YYYY-MM-DD HH:MM for each commit of your commit.

Uses the --date switch to create
commits in the past.

### How to use
1. Create a new empty GitHub repository. Do not include a README.md file and do not initialize the repository.
2. Clone this repository or copy the github_paint.py file and your commits drawing.
3. In the repository, open the html page Git.html and draw your drawing
4. Save your drawing
5. Convert it to 52x7
6. Change the lines in github_paint.py with the file name of your drawing and the last day of the year in which you will
   post your drawing
7. Run the github_paint.py program with the key (the address of your repository) as shown in the example below:

```commandline
python github_paint.py --repository = https: //github.com/user/repo.git
```
(HTTPS Method: Account Authentication)
The process takes not so much time (3-5 minutes).
7. Enjoy the result

> Note:
If you once used this script in the repository, then you will not be able to repeat it with the same repository.
You will have to create another repository or else you will get errors in the script logs.
Emphasis on using a repository that has not been initialized.


### Work examples:
1. Initial drawing `ГЕНОМ`:

![](./example/genom.png)

The same drawing but in 52x7 resolution:
![](./example/genom_mini.png)

Result:
![](./example/genom_res.png)

2. Initial drawing  `Я люблю Python`:

![](./example/i_l_p.png)

The same drawing but in 52x7 mode:
![](./example/i_l_p_mini.png)

Result:
![](./example/i_l_p_res.png)

2. Initial drawing  `Я люблю Python`:

![](./example/heart.png)

The same drawing but in 52x7 mode:
![](./example/heart_mini.png)

Result:
![](./example/heart_res.png)

3. Initial drawing  `I love you`:

![](./example/I_love_you.png)

The same drawing but in 52x7 mode:
![](./example/I_love_you_mini.png)

Result:

![](./example/I_love_you_res.png)

4. Initial drawing  `bugs, hex, sux`:

![](./example/bugs_hex_sux.png)

The same drawing but in 52x7 mode:
![](./example/bugs_hex_sux_mini.png)

Result:

![](./example/bugs_hex_sux_res.png)


5. Initial drawing  `do it`:

![](./example/do_it.png)

The same drawing but in 52x7 mode:
![](./example/do_it_mini.png)

Result:
![](./example/do_it_res.png)

6. Initial drawing `pacman`:

![](./example/pacman.png)

The same drawing but in 52x7 mode:
![](./example/pacman_mini.png)

Result:
![](./example/pacman_res.png)

7. Initial drawing  `send nudes`:

![](./example/send_nudes.png)

8. Initial drawing  `sex_drugs_alco`:

![](./example/sex_drugs_alco.png)

All examples of work are placed in the folder `example`
ps long-term plans to create a GUI application or html page where you can perform all operations from
drawing before uploading to the repository, but there is no time for this yet ..... so all enthusiasts  develop this 
project
I invite you to participate, create your own branch.

p.s.s. If you liked the project, do not forget to put a star, and if you are interested, then sign up as a follower.
