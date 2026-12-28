"""MailForge Core load test profile (Locust).

Exercises the critical paths with realistic traffic weights while keeping
inbound arrival-to-visibility target < 10 s (p95):
  - Login / session auth
  - Alias creation
  - Temporary inbox creation + OTP wait
  - Inbox list & search
  - HMAC-signed POST /internal/v1/ingest

Usage (staging/local ONLY — never point at production without approval):
  MF_LOAD_EMAIL=tester@external.example MF_LOAD_PASSWORD=... \\
  MF_INGEST_HMAC_SECRET=... MF_LOAD_RECIPIENT=canary@mailforge.local \\
  locust -f loadtest/locustfile.py --host http://127.0.0.1:8000
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time

from locust import HttpUser, between, task


def _build_ingest_headers(recipient: str, sender: str, body: bytes, secret: str) -> dict[str, str]:
    timestamp = str(int(time.time()))
    body_sha256 = hashlib.sha256(body).hexdigest()
    payload = f"{timestamp}\n{recipient}\n{sender}\n{body_sha256}".encode()
    signature = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return {
        "Content-Type": "message/rfc822",
        "X-MF-Recipient": recipient,
        "X-MF-Sender": sender,
        "X-MF-Timestamp": timestamp,
        "X-MF-Signature": f"v1={signature}",
    }


class MailForgeUser(HttpUser):
    wait_time = between(1.0, 4.0)

    def on_start(self) -> None:
        self.csrf_token: str | None = None
        self.api_key: str | None = os.getenv("MF_LOAD_API_KEY")
        self.temp_inbox_id: str | None = None

        email = os.getenv("MF_LOAD_EMAIL")
        password = os.getenv("MF_LOAD_PASSWORD")
        if email and password and not self.api_key:
            with self.client.post(
                "/auth/login",
                json={"email": email, "password": password},
                name="POST /auth/login",
                catch_response=True,
            ) as resp:
                if resp.status_code == 200:
                    self.csrf_token = self.client.cookies.get("mf_csrf")
                else:
                    resp.failure(f"login returned {resp.status_code}")

    def _auth_headers(self, *, mutating: bool = False) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        elif mutating and self.csrf_token:
            headers["X-CSRF-Token"] = self.csrf_token
        return headers

    @task(4)
    def list_messages(self) -> None:
        self.client.get(
            "/api/v1/messages?limit=20",
            headers=self._auth_headers(),
            name="GET /api/v1/messages",
        )

    @task(2)
    def search_messages(self) -> None:
        self.client.get(
            "/api/v1/messages?q=verification&limit=10",
            headers=self._auth_headers(),
            name="GET /api/v1/messages?q=",
        )

    @task(1)
    def create_alias(self) -> None:
        idem_key = f"load-{secrets.token_hex(8)}"
        headers = self._auth_headers(mutating=True)
        headers["Idempotency-Key"] = idem_key
        self.client.post(
            "/api/v1/aliases",
            json={"notes": "loadtest"},
            headers=headers,
            name="POST /api/v1/aliases",
        )

    @task(1)
    def create_temp_and_wait_otp(self) -> None:
        with self.client.post(
            "/api/v1/temporary-inboxes",
            json={"ttl_seconds": 3600},
            headers=self._auth_headers(mutating=True),
            name="POST /api/v1/temporary-inboxes",
            catch_response=True,
        ) as resp:
            if resp.status_code in (200, 201):
                data = resp.json()
                inbox_id = data.get("id")
                if inbox_id:
                    self.temp_inbox_id = str(inbox_id)
            elif resp.status_code in (409, 429):
                resp.success()  # Expected quota ceiling (max 3 live temp inboxes)

        if self.temp_inbox_id:
            self.client.get(
                f"/api/v1/temporary-inboxes/{self.temp_inbox_id}/wait?for=otp&timeout=2",
                headers=self._auth_headers(),
                name="GET /api/v1/temporary-inboxes/{id}/wait",
            )

    @task(2)
    def ingest_signed_eml(self) -> None:
        secret = os.getenv("MF_INGEST_HMAC_SECRET")
        recipient = os.getenv("MF_LOAD_RECIPIENT")
        if not secret or not recipient:
            return
        nonce = secrets.token_hex(6)
        eml = (
            f"From: noreply@loadtest.example\r\n"
            f"To: {recipient}\r\n"
            f"Subject: Your verification code\r\n"
            f"Message-ID: <load-{nonce}@loadtest.example>\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            f"Your verification code is 482910. Ref {nonce}.\r\n"
        ).encode()
        headers = _build_ingest_headers(recipient, "noreply@loadtest.example", eml, secret)
        with self.client.post(
            "/internal/v1/ingest",
            data=eml,
            headers=headers,
            name="POST /internal/v1/ingest",
            catch_response=True,
        ) as resp:
            if resp.status_code in (200, 202):
                resp.success()
            else:
                resp.failure(f"ingest returned {resp.status_code}")
