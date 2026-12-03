# Security & Bug Review (Updated — Login Activity Log & Seal Audit)

Reviewed against current workspace state (`224` unit tests passing; all findings below verified dynamically against an isolated build in `/tmp`).

## Verified Fixed in Recent Commits
- Per-user login serialization (`AttemptsLock`) prevents parallel login races (`src/vault/auth.rs:46-50`).
- `user_folder` checks `dir.check_folders()` and `access::check_dir` before touching `attempts.json` (`src/vault/auth.rs:40, 77-86`).
- Half-created user folders no longer record oversized-password failures (`src/vault/auth.rs:59-61`), and `create_user` clears leftover `attempts.json` on reuse (`src/vault/storage.rs:283-285`).
- Bounded `wait_for_lock` (500ms) prevents `events.log.lock` from hanging startup forever (`src/audit.rs:36, 545-557`).
- Master password NFKC min/max validation enforced in both `validation::master_password` and `storage::create_user_with_params` (`src/vault/validation.rs:118-130`, `src/vault/storage.rs:251`).
- Unicode layout/Bidi characters (`U+200E`..`U+2069`, `U+2028`, `U+2029`) rejected and `service` NFC-normalized (`src/vault/validation.rs:62-91`).
- `check_new_user` checks symlinks before prompting for a password (`src/vault/storage.rs:321-334`, `src/ui/mod.rs:332`), and startup `open_data_dir` shows specific setup/access messages (`src/ui/mod.rs:167-179`).
- Direct front-truncation of `events.log` caught at login (`src/audit.rs:638, 668-671`), and per-user warn-once recovery (`trusted_from`) verified across multiple users.

---

## Login Activity-Log Warning & Failed-Attempts Findings (Dynamically Confirmed)

### 1. High — Front-Truncation Bypass via `events.log.1`
- **Location:** `src/audit.rs:637-671`
- **Root Cause:** Deleting early lines directly from `events.log` is caught because `may_start_late` is `false` for `events.log`. However, `events.log.1` unconditionally sets `may_start_late = true` whenever `stored.seq > 1`.
- **Observed Dynamically:** Deleted the first 2 lines (`bob`'s history) before `alice`'s sealed entries and moved the remaining lines from `events.log` to `events.log.1` (unlinking `events.log`). `alice` logged in with **no warning banner** (`LogCheck::Clean`).
- **Recommended Fix:** Record the earliest known/expected `seq` (or whether rotation occurred) in `SealFile`, or require `events.log.1` to plausibly come from a real rotation rather than accepting arbitrary small `seq > 1` starts when `events.log` never reached `MAX_LOG_BYTES`.

### 2. High — Holding `flock` on `events.log.lock` Suppresses `"N failed unlock attempts"` With Zero Warning
- **Locations:** `src/audit.rs:270-291`, `src/audit.rs:545-557`, `src/vault/auth.rs:64-68`
- **Root Cause:** While `LOCK_EX` is held on `events.log.lock`, `Logger::append` times out after `LOCK_WAIT` (500ms) and silently drops `unlock_failed` log entries. Meanwhile, `attempts.json` *does* record the failed guesses, and `auth::login` deletes `attempts.json` (`lockout::clear`) upon successful login without comparing its count against the log.
- **Observed Dynamically:** Held `LOCK_EX` on `events.log.lock` while making 2 wrong password guesses against `alice`, then released the lock. `attempts.json` recorded `{"failures":2,...}`, `events.log` was untouched, and on login `alice` saw **no tamper warning and no failed-attempts message**.

### 3. High — Tail-Truncation (Rollback) Erases `"N failed unlock attempts"` With Zero Warning
- **Locations:** `src/audit.rs:423-432`, `src/vault/auth.rs:64-68`, `src/actions.rs:94-112`
- **Root Cause:** Entries appended after `alice`'s last `sealed_seq` are not covered by her `log.seal` MAC. Rolling `events.log` back to the snapshot at the end of her last session leaves a valid chain and valid seal while erasing all subsequent `unlock_failed` lines.
- **Observed Dynamically:** Snapshotted `events.log` after `alice` logged out, ran 2 wrong guesses (`attempts.json` had `failures: 2`), restored `events.log` to the snapshot, and logged in as `alice` → **zero warning and zero failed attempts shown**, and `attempts.json` was deleted.
- **Recommended Fix for Both #2 and #3:** Read the prior `failures` count from `attempts.json` in `auth::login` *before* calling `lockout::clear(&attempts)` and return it alongside `Session`. In `actions::login`, if `LogCheck::Clean { failed_attempts_since_last_session }` is **less than** `attempts.failures`, treat the log as tampered (`TamperProblem`) because failed-attempt log entries were either suppressed or rolled back!

### 4. Medium-High — Infinite Warning Loop on Every Login When `events.log.1` Lacks Trailing `\n` (or Is Corrupt/Oversized)
- **Location:** `src/audit.rs:638-656`
- **Root Cause:** `read_chain_from` runs `read_log(&path)?` and `bytes.strip_suffix(b"\n")` on `events.log.1` *before* checking `seal.trusted_from`. Even after `seal.trusted_from` moves into `events.log` on the first warning, every subsequent login fails on `events.log.1` before `resume_at` can skip past the already-acknowledged break.
- **Observed Dynamically:** Wrote `b'{"seq":1,"broken_no_newline":true}'` (no trailing `\n`) to `events.log.1` and logged in as `alice` 3 separate times → **`"Warning: the activity log was changed outside the app"` repeated on every single login** (violating warn-once until `events.log` eventually rotates past 1 MiB).
- **Recommended Fix:** If `trusted_from` matches a line in `events.log`, allow resuming from that line even when `events.log.1` fails `read_log` / newline checks.

### 5. Medium — Schema-Invalid Forged JSON Lines Appended After `sealed_seq` Are Accepted & Sealed Over
- **Locations:** `src/audit.rs:193-199`, `src/audit.rs:663-665`
- **Root Cause:** `struct Stored` only deserializes `{ seq, user, event, prev }` without `#[serde(deny_unknown_fields)]` and without validating `ts`, `level`, known `event` names, or required event extras.
- **Observed Dynamically:** Appended `{"seq":N,"user":"alice","event":"unlock_failed","extra_garbage":"injected","prev":"..."}` (missing `ts`, `level`, `reason`, `failures`) → accepted as `Clean`, displayed `"1 failed unlock attempts..."`, and permanently sealed into `alice`'s chain.
- **Recommended Fix:** Validate the full log line schema (`ts`, `level`, valid `event`, valid extras, `#[serde(deny_unknown_fields)]`) inside `read_chain_from`, returning `TamperProblem::ChainBroken` on malformed entries.

### 6. Medium — Loose Permissions (`0644`/`0666`) & Symlinks on `log.seal`, `events.log.1`, and `events.log`
- **Locations:** `src/audit.rs:484-492`, `src/audit.rs:687-695`, `src/ui/mod.rs:198-201`, `src/ui/mod.rs:490`
- **Observed Dynamically:**
  - `chmod 0666 log.seal` and `chmod 0666 events.log.1` → accepted with zero warning and zero `Access denied` (`read_seal` and `read_log` never call `access::check_file`).
  - Symlink at `log.seal` → silently unlinked and replaced (`write_atomically`), reporting the log-tamper warning instead of `"Access denied"`.
  - `chmod 0644 events.log` → prints `"Logging unavailable"` before the startup menu (which `clear_screen()` `\x1b[2J\x1b[H` immediately wipes from view on login), still reads the `0644` file via `read_log`, advances `log.seal`, and drops all new audit events (`available == false`).
- **Recommended Fix:** Check `log.seal`, `events.log.1`, and `events.log.lock` with `access::check_file` (refusing symlinks/loose modes rather than overwriting or trusting them), and also check `access::check_file` inside `read_log`.

### 7. Low — Log-Session Edge Cases
- **`ActiveSeal` left active if first-session vault save fails (`src/actions.rs:131-141`):** On first login (`!vault.log_sealed()`), `log.begin_session` sets `*self.active_seal() = Some(seal)` before `storage::save` persists `log_sealed = true`. If `storage::save` fails, `start_log_session` returns `Err` without calling `log.end_session()`.
- **Legitimate 2 MiB rotation reports external tampering:** If another user generates > 2 MiB of legitimate events while `alice` is away, `alice`'s sealed entry rotates out of `events.log.1` (`SealedEntryMissing`), displaying `"Warning: the activity log was changed outside the app"`.

---

## Remaining Open Items From Earlier Rounds

1. **`attempts.json` skips `access::check_file` & replaces symlinks/FIFOs (`src/vault/lockout.rs:56-144`):** Although `user_dir` is now checked, `attempts.json` itself is still trusted if `0666` and silently replaced if it is a symlink or FIFO inside `user_dir`.
2. **Ancestor symlinks in `SECUREVAULT_HOME` (`src/paths.rs:142-156, 183-195`):** `create_private_dir` uses `recursive(true)` and `check_folders()` only checks `self.0` and `users/`, allowing `SECUREVAULT_HOME=/tmp/evil_link/securevault` to pass. Also, a dangling symlink or regular file at `self.0` fails in `create_private_dir` as `AccessError::Io` instead of `AccessError::Denied`.
3. **Hard links (`nlink != 1`), special mode bits (`0o7000`), and `read_file` TOCTOU (`src/vault/access.rs:84-103`, `src/vault/storage.rs:152-165`):** `check_file` accepts `nlink > 1` and `setuid`/`setgid` bits; `read_file` still opens `vault.json` without `O_NOFOLLOW | O_NONBLOCK` + `fstat`.
4. **Deserialized vault entries aren't re-validated (`src/vault/storage.rs:181`, `src/vault/models.rs:7-21`):** `Vault` and `Credential` lack `#[serde(deny_unknown_fields)]` and don't run `validation::*` or duplicate-service checks on load.
5. **Non-TTY `stdin=/dev/null` with controlling TTY (`src/ui/mod.rs:187`):** Running `password_manager </dev/null` from an interactive shell hangs because `crossterm` opens `/dev/tty`; checking `io::stdin().is_terminal()` at startup avoids hanging on redirected stdin.
6. **Clipboard & signal minor gaps (`src/ui/clipboard.rs:66-110`, `src/ui/mod.rs:206-209`):** `clear_if_pending` drops `pending` even if `clear()` fails, retains plaintext in RAM instead of a keyed hash, spawns a new sleeping thread per `copy()`, and skips signal-handler registration when headless (`clipboard.is_none()`).
