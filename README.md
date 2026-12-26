# Frontend

## 1. Giới thiệu dự án (Project Overview)

Hệ thống hỗ trợ tự động đọc email từ hộp thư Gmail, phân loại và lọc ra các email không cần thiết dựa trên cấu hình và AI (Gemini), thực hiện dọn dẹp (chuyển vào thùng rác), sau đó tổng hợp thành một email báo cáo gửi lại cho người dùng về số lượng và danh sách các email đã được xử lý.

---

## 2. Công nghệ sử dụng (Tech Stack)

### Backend
- **Language / Framework:** Java 25, Spring Boot, Maven
- **Database:** MongoDB 9.0.9 (MongoDB Compass / MongoDB Atlas) — Spring Data MongoDB (5.12 – 5.13)
- **Automation:** Spring Scheduler
- **AI Integration:** Gemini API (API Key)
- **Mail Integration:** Gmail API
- **Authorization:** OAuth 2.0

### Frontend
- **Framework / Build Tool:** React, TypeScript, Vite
- **Runtime:** NodeJS

### Tools
- **API Testing:** Postman

---

## 3. Phân công & Chức năng (Features)

### Member 1: Authentication & Mail Processing
- **Authentication:** Sign up, Login, Logout, Forgot / Reset Password
- **Profile:** Manage Profile
- **Mail Integration (Google OAuth 2.0):** Connect / Disconnect / Switch Gmail
- **Token Management:** Access & Refresh Token Management
- **Email Processing:**
  - Scan Emails
  - AI Email Classification
  - Move Emails to Trash
  - Manual Cleaning *(đang cân nhắc)*
  - Preview Cleaning (Dry Run)

### Member 2: Configuration & Automation
- **Manage Cleaning Settings:**
  - Loại email cần dọn (Which kind)
  - Lịch chạy dọn dẹp (Cleaning Schedule)
  - Bật / tắt tự động hóa (Automation enabled / disabled)
  - Bật / tắt gửi email báo cáo sau khi dọn (Send Report emails after cleaning)
  - Khác: 
- **Manage Whitelist / Blacklist:** Quản lý danh sách người gửi hoặc domain luôn được giữ lại hoặc ưu tiên dọn (giảm việc để model phải classify/clarify)
- **Automation & Reporting:**
  - Automatic Cleaning
  - Send Email Reports After Cleaning
- **Monitoring:**
  - View Cleaning History, History Details
  - Dashboard & Statistics (Cleaning Statistics, Automation Status, v.v.)

---

## 4. Yêu cầu môi trường (Prerequisites)

- Java 25
- Maven: 
- NodeJS: 
- MongoDB 9.0.9 (Local / Compass hoặc Atlas)
- Google Cloud Project (Gmail API & OAuth 2.0): 
- Gemini API Key: 

---

## 5. Cấu trúc thư mục (Project Structure)


---

## 6. Cấu hình biến môi trường (Environment Variables)


---

## 7. Hướng dẫn cài đặt & Chạy local (Getting Started)


---

## 8. Tài liệu API (API Documentation)


---

## 9. Quy tắc làm việc Git (Git Workflow)


---

## 10. Thành viên nhóm (Team Members)

- Member 1: CandiesDo
- Member 2: S-Khaiser
  
---


## Automated Gemini Code Review

GitHub Actions reviews the complete current PR on open, reopen, new commits and transition from draft to ready on any target branch. It retrieves the base and head commits and paginates the GitHub PR files API. The reviewer checks the diff against the PR description, with attention to React, TypeScript, API usage, Gmail privacy, account selection, cleaning behavior, accessibility, tests and documentation.

The existing repository secret `GEMINI_API` is already configured. The workflow maps it to the reviewer process as `GEMINI_API_KEY`. No additional API-key secret is required. The optional repository variable `GEMINI_MODEL` overrides the default [Gemini 3.1 Flash-Lite](https://ai.google.dev/gemini-api/docs/models/gemini-3.1-flash-lite).

### Reading the result

The reviewer maintains one marked GitHub Actions bot comment per PR and posts the **Gemini Code Review** status on the reviewed head commit. Runs for each PR publish in sequence. A superseded review stops at its next snapshot check, and the latest queued run reviews the current diff. Finding history matches the file, category and evidence across runs. A finding that disappears needs human verification before treating it as resolved.

| Status | Meaning |
| --- | --- |
| PASS | Required review coverage completed. Confirmed blockers were absent. Proceed to human review. |
| FAIL | At least one confirmed HIGH or CRITICAL finding requires attention. |
| INCOMPLETE | Coverage or publication failed. Inspect the limitations and Actions log. |

CRITICAL covers severe exposure or destructive behavior. HIGH covers significant defects. MEDIUM, LOW and INFO communicate material concerns, minor defects and optional improvements respectively. Findings include confidence, confirmation, evidence, affected side and lines, impact and a suggested fix.

### Cost and coverage

Small patches share requests. Larger patches split on numbered diff rows. A successful snapshot can be reused when the base and head commits, description, model and review configuration match. The base SHA pins both the prompt and the reviewer. Failed and incomplete reviews can run again. Gemini quotas and charges depend on the provider account.

| Optional repository variable | Default | Scope |
| --- | ---: | --- |
| REVIEW_MAX_FILES | 100 | Changed files per PR |
| REVIEW_MAX_REQUESTS | 12 | Provider attempts per run, including retries |
| REVIEW_INPUT_CHARS | 16000 | Serialized diff characters per request, plus instructions and bounded PR description |
| REVIEW_OUTPUT_TOKENS | 4096 | Maximum output tokens per request |
| REVIEW_TIMEOUT | 45 | Seconds per provider attempt |

Generated output, dependencies installed under node_modules and common binary assets are excluded. Manifest and lockfile changes are reviewed, with standard lockfile integrity digests compacted. Missing or truncated required patches, other binary changes, oversized inputs and withheld content can produce INCOMPLETE. The review uses the available diff and PR description. Human reviewers should verify cross-file assumptions and findings that depend on running the application.

### Permissions and sensitive data

The privileged workflow reads repository contents, writes PR comments and writes commit statuses. It checks out the trusted base commit and processes fork changes as data. It runs the Python reviewer without installing frontend dependencies. The model receives screened change data and has no tools. Trusted code validates its response, checks locations, computes the gate and renders model text in literal Markdown blocks.

Sensitive paths, recognizable credentials and private mail indicators are withheld. Detection is heuristic. Source text and PR descriptions accepted by the filter are transmitted to the configured Gemini service. Keep real mailbox data and credentials out of PRs. Treat model conclusions as advisory evidence for a human decision.

### Activation and troubleshooting

1. Land the workflow and reviewer on the trusted target branch and ensure repository Actions are enabled. Open a small documentation PR and check for the bot comment and head status. Push another commit and verify the same comment shows the latest SHA.
2. After the first status appears, a repository administrator can edit the branch protection rule or branch ruleset for the desired branches, enable required status checks, select **Gemini Code Review** from GitHub Actions, and save.
3. For INCOMPLETE, read the PR limitations and the failing Actions step. For authentication errors, check availability of the existing secret. For an unsupported model, check the repository variable. For HTTP 429, check provider quota and retry later. For budget or patch limits, split the PR or adjust the applicable budget. For publication errors, check Actions permissions and repository policy.
4. To retry a transient failure, open the failed run under **Actions** and select **Re-run jobs → Re-run failed jobs**. If the PR has changed, use the run for its current revision.

Run the offline tests from the Frontend repository root with Python 3.9 or later:

```sh
python -B -m unittest discover -s .github/scripts -v
```

The tests use mocked services. Frontend linting, type checking, unit tests and builds belong in separate unprivileged CI jobs when application scripts become available.

## Frontend CI

Pull requests to any branch run three parallel checks on open, reopen, new commits and transition to ready for review. A failure in one check leaves the others running. A newer run cancels the previous run for that PR.

| GitHub check | Local command | Package script responsibility |
| --- | --- | --- |
| ESLint | `npm run lint` | Run ESLint across JS, JSX, TS and TSX. Configure unused-variable and unused-import detection and the React Hooks rules as errors. |
| TypeScript Check | `npm run typecheck` | Run TypeScript with `--noEmit` for every relevant configuration, including application and Vite tooling code. |
| Build Validation | `npm run build` | Run the Vite production build and propagate its exit code. |

The frontend package has yet to be initialized. Until its prerequisites are committed, the checks fail and list what is missing. The initial CI configuration assumes a root npm project. If the project adopts a different manager, align installation and caching with its lockfile.

To reproduce CI locally, use the Node version recorded in `.nvmrc`, `.node-version`, or the root package manifest. From the repository root, run `npm ci --include=dev` using the committed npm lockfile, then run the three commands above. CI caches npm's download cache by lockfile and performs a clean install in each job.

When adding the frontend package, commit the validation tools as development dependencies along with their configuration and the Vite entry point. For a solution-style root tsconfig, have the typecheck script check its referenced projects individually, for example `tsc --noEmit -p tsconfig.app.json && tsc --noEmit -p tsconfig.node.json`. Checking an empty root project alone can miss errors. The jobs use the exit codes of the committed package scripts, so each script must run its validator and propagate failures.
