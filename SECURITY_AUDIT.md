# SECURITY AUDIT: ThreatNode Full Codebase (New Project)

**Risk Assessment: HIGH**

All files are newly created — no prior git history. Audit covers the entire codebase.

---

## Findings

---

### 1. **DOM-Based XSS via `innerHTML`** (Severity: **Critical**)

- **Location:** `extension/content_scripts/phishing_shield.js:61-64`
- **The Exploit:** The `url` variable is derived from `form.action`, which is fully attacker-controlled. A malicious page can set `form.action` to:
  ```html
  <form action='"><img src=x onerror=alert(document.cookie)>'>
    <input type="password">
    <button>Login</button>
  </form>
  ```
  When ThreatNode blocks this form, `showBlockBanner(url)` injects the payload via `innerHTML`, executing arbitrary JavaScript in the page context with the extension's content-script privileges.
- **The Fix:** Replace `innerHTML` with DOM API construction:
  ```js
  const code = document.createElement("code");
  code.textContent = url;
  banner.appendChild(code);
  ```

---

### 2. **Path Traversal via `file_path` Parameter** (Severity: **Critical**)

- **Location:** `backend/main.py:65` — `DownloadRequest.file_path`
- **The Exploit:** `file_path` is accepted as-is from the extension with no validation. When real file analysis is implemented (reading files from disk), an attacker controlling the extension message bus or a malicious page triggering a download event can supply:
  ```json
  {"file_name": "passwd", "file_path": "/etc/passwd"}
  {"file_name": "creds", "file_path": "C:\\Users\\victim\\.ssh\\id_rsa"}
  ```
  The backend will read and potentially process arbitrary files. Even though current logic only checks extensions, the `file_path` is logged and will be used in future `subprocess` calls — enabling **command injection** if passed unsanitized to `run_external_tool()`.
- **The Fix:** Validate `file_path` against a whitelist of allowed directories (e.g., the user's Downloads folder):
  ```python
  import os
  ALLOWED_DIRS = [os.path.expanduser("~/Downloads")]
  
  def validate_path(file_path: str) -> bool:
      resolved = os.path.realpath(file_path)
      return any(resolved.startswith(os.path.realpath(d)) for d in ALLOWED_DIRS)
  ```
  Reject requests where `validate_path()` returns `False`.

---

### 3. **Command Injection via `run_external_tool`** (Severity: **Critical**)

- **Location:** `backend/main.py:83-104`
- **The Exploit:** `run_external_tool(command: list[str])` passes its argument directly to `create_subprocess_exec`. If any caller constructs the command list using user-supplied data (e.g., file_path, file_name), an attacker can inject shell metacharacters. While `subprocess_exec` is safer than `shell=True`, on Windows, `CreateProcess` can still be abused with filenames containing spaces, pipes, or special characters when the underlying tool uses `cmd.exe`.
  
  Future code like `run_external_tool(["yara", rule_path, req.file_path])` where `req.file_path = "; rm -rf /"` is a direct injection if any downstream tool re-invokes a shell.
- **The Fix:**
  1. **Validate and sanitize all inputs** before passing to `run_external_tool`.
  2. Add path validation (F2 fix above).
  3. Add an allowlist of permitted tool binaries:
     ```python
     ALLOWED_TOOLS = {"yara", "file", "ssdeep"}
     
     async def run_external_tool(command: list[str], ...):
         tool_name = os.path.basename(command[0])
         if tool_name not in ALLOWED_TOOLS:
             raise ValueError(f"Unauthorized tool: {tool_name}")
         # ... rest of function
     ```

---

### 4. **CORS Misconfiguration — Overly Permissive + Broken** (Severity: **High**)

- **Location:** `backend/main.py:31-40`
- **The Exploit (two issues):**
  1. `chrome-extension://*` is **not a valid CORS origin** per the spec. Starlette's `CORSMiddleware` won't match it, so legitimate extension requests may fail.
  2. `allow_headers=["*"]` combined with `allow_credentials=True` is a dangerous pattern. If a real origin is matched, an attacker's site could exfiltrate credentials via CORS.

  Since this backend will eventually query external threat intel APIs and access the local filesystem, a CORS bypass = full compromise.
- **The Fix:**
  ```python
  # Use regex-based origin matching
  from starlette.middleware.cors import CORSMiddleware
  
  app.add_middleware(
      CORSMiddleware,
      allow_origin_regex=r"^chrome-extension://[a-z]{32}$",
      allow_methods=["POST", "GET", "OPTIONS"],
      allow_headers=["Content-Type"],
      allow_credentials=False,  # No cookies needed for local API
  )
  ```

---

### 5. **No Input Validation / Length Limits on IOC Values** (Severity: **High**)

- **Location:** `backend/main.py:44-46` — `IOCRequest`
- **The Exploit:** The `value` field accepts arbitrary-length strings with no format validation. An attacker can:
  - Send a **multi-GB string** as `value` → memory exhaustion / DoS.
  - Send malformed IOCs that will be passed to future external APIs or subprocesses → injection chain.
  - Flood with requests (no rate limit) → resource exhaustion.
- **The Fix:** Add Pydantic validators:
  ```python
  from pydantic import BaseModel, field_validator
  import re
  
  class IOCRequest(BaseModel):
      type: str
      value: str
  
      @field_validator("type")
      @classmethod
      def validate_type(cls, v):
          if v not in ("ip", "hash", "domain"):
              raise ValueError("type must be ip, hash, or domain")
          return v
  
      @field_validator("value")
      @classmethod
      def validate_value(cls, v):
          if len(v) > 256:
              raise ValueError("value too long")
          return v.strip()
  ```

---

### 6. **No Authentication on Backend API** (Severity: **High**)

- **Location:** All endpoints in `backend/main.py`
- **The Exploit:** The API is bound to `127.0.0.1:8000` but has **zero authentication**. Any local process, malicious browser tab (via CORS if misconfigured), or malware on the same machine can:
  - Flood the IOC check endpoint (future: exhaust external API quotas).
  - Send crafted `file_path` values to `download/quarantine` (see F2).
  - Manipulate verdicts if a write endpoint is added later.
- **The Fix:** Add a shared secret as a bearer token (generated at install, stored in `chrome.storage`):
  ```python
  from fastapi import Depends, HTTPException
  from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
  
  security = HTTPBearer()
  API_TOKEN = os.environ["THREATNODE_API_TOKEN"]
  
  async def verify_token(creds: HTTPAuthorizationCredentials = Depends(security)):
      if creds.credentials != API_TOKEN:
          raise HTTPException(status_code=401)
  
  @app.post("/api/v1/ioc/check", dependencies=[Depends(verify_token)])
  async def check_ioc(req: IOCRequest): ...
  ```

---

### 7. **Sensitive File Path Logged in Plain Text** (Severity: **Medium**)

- **Location:** `backend/main.py:153` — `logger.info(f"Download quarantine: {req.file_name} ({req.file_path})")`
- **The Exploit:** Full local file paths are logged, potentially exposing usernames, directory structures, and sensitive file names in log files. If logs are shipped to a SIEM or shared, this leaks PII.
- **The Fix:** Log only a hash or truncated basename:
  ```python
  logger.info(f"Download quarantine: {req.file_name}")
  ```

---

### 8. **Extension Has Excessive Permissions** (Severity: **Medium**)

- **Location:** `extension/manifest.json:6-16`
- **The Exploit:** Permissions include `webRequest`, `<all_urls>`, `scripting`, and `storage` — more than currently needed. The principle of least privilege dictates that:
  - `webRequest` is unused in the current codebase (no `onBeforeRequest` listeners).
  - `scripting` is unused (content scripts are declarative in `manifest.json`).
  - `<all_urls>` in `host_permissions` when `content_scripts.matches` already grants access.
  
  Over-permissioned extensions are flagged by Chrome Web Store review and are higher-value targets if compromised.
- **The Fix:** Remove `webRequest` and `scripting` until actually used. Narrow `host_permissions` to just the backend:
  ```json
  "host_permissions": ["http://127.0.0.1:8000/*"]
  ```

---

### 9. **IOC Scanner Regex Matches SHA-256/SHA-1 False Positives** (Severity: **Medium**)

- **Location:** `extension/content_scripts/ioc_scanner.js:14`
- **The Exploit:** The MD5 regex `/\b[a-fA-F0-9]{32}\b/g` also matches **any 32-char hex substring** of SHA-256 hashes, UUIDs (without dashes), CSS color codes in bulk, etc. This causes:
  - **False positive API floods** — dozens of non-IOC strings sent to the backend per page.
  - **Information leakage** — random hex strings from pages sent to a server.
- **The Fix:** Add negative lookahead/lookbehind to reject longer hex strings:
  ```js
  md5: /\b(?![a-fA-F0-9]{33})[a-fA-F0-9]{32}\b(?![a-fA-F0-9])/g,
  ```

---

### 10. **Phishing Shield Fail-Open Design** (Severity: **Medium**)

- **Location:** `extension/content_scripts/phishing_shield.js:48-52`
- **The Exploit:** If the API call fails (network error, backend down, timeout), the catch block **submits the form anyway**:
  ```js
  } catch (err) {
      form.dataset.tnShielded = "";
      form.submit(); // FAIL OPEN — phishing form submits
  }
  ```
  An attacker who can cause the API to be unavailable (e.g., local DoS, DNS rebinding to consume the backend) can bypass phishing protection entirely.
- **The Fix:** Fail closed — block submission and show a warning:
  ```js
  } catch (err) {
      console.error("[ThreatNode] Phishing check failed:", err);
      showBlockBanner("Backend unreachable — submission blocked for safety");
      // Do NOT call form.submit()
  }
  ```
  Optionally add a user override button with explicit consent.

---

### 11. **Service Worker In-Memory Handler Map — No Content Validation** (Severity: **Low**)

- **Location:** `extension/background.js:41-61`
- **The Exploit:** The message listener accepts any `msg.payload` from any content script without schema validation. A compromised content script (via XSS on a page) can send crafted payloads:
  ```js
  chrome.runtime.sendMessage({
      action: "CHECK_IOC",
      payload: { type: "__proto__", value: "polluted" }
  });
  ```
  While this doesn't directly exploit the current code, prototype pollution or unexpected keys passed to `JSON.stringify` → backend can cause edge-case failures as the codebase grows.
- **The Fix:** Validate payload shape in the message router before forwarding.

---

## Observations

- **No HTTPS:** Backend runs on plain `http://127.0.0.1:8000`. Acceptable for localhost-only, but if the backend ever binds to `0.0.0.0` or is proxied, all traffic (including future API keys for VirusTotal, etc.) is in cleartext.
- **No Content Security Policy:** The extension `manifest.json` has no `content_security_policy` field. While MV3 defaults are restrictive, explicitly declaring CSP prevents accidental relaxation.
- **Mock data in production code:** `MOCK_BAD_IPS`, `MOCK_BAD_HASHES`, `MOCK_BAD_URLS` are hardcoded sets. When real data sources are added, ensure mock data is removed or gated behind a `DEBUG` flag — attackers can use known-clean mock responses to bypass detection.
- **No request/response logging sanitization:** As endpoints grow, establish a pattern of sanitizing logged data to prevent log injection (newlines, ANSI escape codes in IOC values).
- **`form.submit()` after clearing shield flag:** The pattern of clearing `tnShielded` and calling `submit()` could be exploited by a page that watches for attribute changes via `MutationObserver` to detect ThreatNode's presence (extension fingerprinting).
