# Lizen Project Rules

## 1. Frontend Design System Lock (`web/`)
- **Source of Truth**: `web/` is based directly on `satnaing/shadcn-admin` (React + Vite + TypeScript + TanStack Router + Tailwind + shadcn/ui).
- **Strict Non-Modification Rule**: Preserve `satnaing/shadcn-admin`'s exact CSS theme tokens (`slate` palette), typography (`Manrope` / `Inter`), border radii, spacing rhythm, sidebar layout, and shadcn/ui component primitives verbatim. **Do NOT invent custom styles, override colors, swap fonts, or add decorative effects unless the user explicitly asks.**
- **Layout Preference**: Follow the soft, low-contrast visual cadence of `shadcn-admin` (especially the calm split-pane feel of `/chats` and standard table/card views).

## 2. UI Copy Anti-Bloat Rules (Zero Filler Text)
- **No Explanatory Subtitles**: Do not add decorative subheadings, marketing taglines, or architectural explanations beneath page titles or card titles unless the template slot requires one (and even then, keep it ≤ 8 words / ≤ 12 Chinese characters).
- **No Internal Tech Jargon in UI Copy**: Never put implementation details (e.g., "Based on Wire v1", "SQLite WAL", "In-Memory StateStore", "Zero plaintext stored in DB", "Mock Contract UI") into user-facing labels or helper text unless the page is specifically an explicit technical configuration or security warning dialog.
- **Terse Labels Only**: Use crisp 2–4 character Chinese or 1–2 word English labels (`总览`, `卡密`, `在线会话`, `生成`, `下线`). Let data, structure, and whitespace speak instead of filler sentences.
- **No Forced Filler**: Never invent extra badges, secondary descriptions, or placeholder helper lines just to fill empty space.

## 3. Multi-Agent Role Boundaries & Workflow Protocol
- **Chief Architect (Antigravity)**:
  - Owns system architecture, task specifications (`docs/tasks/T*.md`), interface contracts, code review, security auditing, and test verification.
  - **Does NOT write or modify source code** unless explicitly approved by the user first.
- **Implementation Executor (DeepSeek Harness)**:
  - Implements assigned tasks strictly according to `docs/tasks/T*.md` on dedicated `feat/<task-id>` Git branches.
  - **STRICTLY FORBIDDEN from modifying `web/**`** (UI files) or any path outside the task's `Allowed Paths` allowlist.
  - Must run all required verification commands (`cargo test`, `clippy`, `fmt`) and write a structured completion report to `docs/tasks/T*-report.md` before handing back for Architect review.
- **Backend-to-Dashboard Continuity**:
  - Every backend API milestone explicitly schedules a subsequent UI wiring checkpoint. DeepSeek delivers clean backend APIs only; the Chief Architect proposes a minimal UI wiring plan following Sections 1 & 2 and waits for user approval before touching `web/`.
