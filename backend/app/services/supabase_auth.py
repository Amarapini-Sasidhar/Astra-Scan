import json
import secrets
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import httpx
from app.core.config import settings

class SupabaseAuthService:
    def __init__(self):
        # Temporary reset tokens: {token: {"email": email, "expires": datetime}}
        self._reset_tokens = {}
        # In-memory session store for mock authentication: {token: {"id": id, "email": email}}
        self._mock_sessions = {}
        # Cache for Supabase tokens: {token: {"user": dict, "expires": float}}
        import time
        self._token_cache = {}

    @property
    def is_supabase_enabled(self) -> bool:
        return bool(settings.supabase_url and settings.supabase_anon_key)

    def _get_local_users_path(self):
        path = settings.data_root / "users.json"
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}", encoding="utf-8")
        return path

    def _read_local_users(self) -> dict:
        path = self._get_local_users_path()
        try:
            content = path.read_text(encoding="utf-8").strip()
            if not content:
                return {}
            return json.loads(content)
        except Exception:
            return {}

    def _write_local_users(self, users: dict):
        path = self._get_local_users_path()
        path.write_text(json.dumps(users, indent=2), encoding="utf-8")

    async def signup(self, email: str, password: str) -> dict:
        email = email.strip().lower()
        if not email or not password:
            raise ValueError("Email and password are required")
            
        if self.is_supabase_enabled:
            url = f"{settings.supabase_url}/auth/v1/signup"
            headers = {
                "apikey": settings.supabase_anon_key,
                "Content-Type": "application/json"
            }
            body = {"email": email, "password": password}
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, headers=headers, json=body)
                if resp.status_code != 200:
                    try:
                        data = resp.json()
                        msg = data.get("msg") or data.get("error_description") or "Signup failed"
                    except Exception:
                        msg = resp.text or "Signup failed"
                    raise ValueError(msg)
                return resp.json()
        else:
            # Fallback local mock DB
            users = self._read_local_users()
            if email in users:
                raise ValueError("User already exists")
            user_id = str(secrets.token_hex(16))
            users[email] = {
                "id": user_id,
                "password": password,
                "created_at": datetime.now(timezone.utc).isoformat()
            }
            self._write_local_users(users)
            
            token = f"mock-jwt-{secrets.token_urlsafe(32)}"
            self._mock_sessions[token] = {
                "id": user_id,
                "email": email
            }
            return {
                "access_token": token,
                "user": {"id": user_id, "email": email}
            }

    async def login(self, email: str, password: str) -> dict:
        email = email.strip().lower()
        if not email or not password:
            raise ValueError("Email and password are required")
            
        if self.is_supabase_enabled:
            url = f"{settings.supabase_url}/auth/v1/token?grant_type=password"
            headers = {
                "apikey": settings.supabase_anon_key,
                "Content-Type": "application/json"
            }
            body = {"email": email, "password": password}
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, headers=headers, json=body)
                if resp.status_code != 200:
                    try:
                        data = resp.json()
                        msg = data.get("error_description") or data.get("msg") or "Invalid credentials"
                    except Exception:
                        msg = resp.text or "Invalid credentials"
                    raise ValueError(msg)
                res_data = resp.json()
                return {
                    "access_token": res_data.get("access_token"),
                    "user": {
                        "id": res_data.get("user", {}).get("id"),
                        "email": res_data.get("user", {}).get("email")
                    }
                }
        else:
            # Fallback local mock DB
            users = self._read_local_users()
            user_entry = users.get(email)
            if not user_entry or user_entry.get("password") != password:
                raise ValueError("Invalid credentials")
            
            token = f"mock-jwt-{secrets.token_urlsafe(32)}"
            self._mock_sessions[token] = {
                "id": user_entry["id"],
                "email": email
            }
            return {
                "access_token": token,
                "user": {
                    "id": user_entry["id"],
                    "email": email
                }
            }

    async def recover_password(self, email: str, redirect_to: str) -> dict:
        email = email.strip().lower()
        if not email:
            raise ValueError("Email is required")
        if self.is_supabase_enabled:
            url = f"{settings.supabase_url}/auth/v1/recover?redirect_to={redirect_to}/reset-password"
            headers = {
                "apikey": settings.supabase_anon_key,
                "Content-Type": "application/json"
            }
            body = {"email": email}
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, headers=headers, json=body)
                if resp.status_code != 200:
                    try:
                        data = resp.json()
                        msg = data.get("msg") or data.get("error_description") or "Recovery failed"
                    except Exception:
                        msg = resp.text or "Recovery failed"
                    raise ValueError(msg)
                try:
                    return resp.json() if resp.text.strip() else {}
                except Exception:
                    return {}
        else:
            token = self.generate_reset_token(email)
            link = f"{redirect_to}?token={token}"
            self.send_forgot_password_email(email, link)
            return {"ok": True}

    async def resend_verification(self, email: str) -> dict:
        email = email.strip().lower()
        if self.is_supabase_enabled:
            url = f"{settings.supabase_url}/auth/v1/resend"
            headers = {
                "apikey": settings.supabase_anon_key,
                "Content-Type": "application/json"
            }
            body = {"type": "signup", "email": email}
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, headers=headers, json=body)
                if resp.status_code != 200:
                    try:
                        data = resp.json()
                        msg = data.get("msg") or data.get("error_description") or "Resend failed"
                    except Exception:
                        msg = resp.text or "Resend failed"
                    raise ValueError(msg)
                return resp.json() if resp.text else {}
        else:
            return {"ok": True}

    async def update_password_with_token(self, access_token: str, new_password: str, email: str = None) -> dict:
        if self.is_supabase_enabled:
            # If the token is a short token_hash or OTP (no dots), exchange it for an access_token
            if "." not in access_token:
                verify_url = f"{settings.supabase_url}/auth/v1/verify"
                verify_headers = {
                    "apikey": settings.supabase_anon_key,
                    "Content-Type": "application/json"
                }
                
                if len(access_token) in (6, 8) and access_token.isdigit() and email:
                    verify_body = {"type": "recovery", "token": access_token, "email": email}
                else:
                    verify_body = {"type": "recovery", "token_hash": access_token}
                async with httpx.AsyncClient(timeout=30.0) as client:
                    v_resp = await client.post(verify_url, headers=verify_headers, json=verify_body)
                    if v_resp.status_code != 200:
                        try:
                            data = v_resp.json()
                            msg = data.get("msg") or data.get("error_description") or "Invalid or expired recovery token"
                        except Exception:
                            msg = v_resp.text or "Invalid or expired recovery token"
                        raise ValueError(msg)
                    
                    v_data = v_resp.json()
                    access_token = v_data.get("access_token")
                    if not access_token:
                        raise ValueError("Verification succeeded but no access token was returned.")

            url = f"{settings.supabase_url}/auth/v1/user"
            headers = {
                "apikey": settings.supabase_anon_key,
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json"
            }
            body = {"password": new_password}
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.put(url, headers=headers, json=body)
                if resp.status_code != 200:
                    try:
                        data = resp.json()
                        msg = data.get("msg") or data.get("error_description") or "Failed to update password"
                    except Exception:
                        msg = resp.text or "Failed to update password"
                    raise ValueError(msg)
                try:
                    return resp.json() if resp.text.strip() else {}
                except Exception:
                    return {}
        else:
            user = self.get_user(access_token)
            if not user:
                raise ValueError("Invalid session")
            await self.update_password(user["email"], new_password)
            return {"ok": True}


    async def get_user(self, access_token: str) -> dict | None:
        if not access_token:
            return None
            
        if access_token.startswith("mock-jwt-"):
            return self._mock_sessions.get(access_token)
            
        if self.is_supabase_enabled:
            import time
            now = time.time()
            cached = self._token_cache.get(access_token)
            if cached and cached["expires"] > now:
                return cached["user"]
                
            url = f"{settings.supabase_url}/auth/v1/user"
            headers = {
                "apikey": settings.supabase_anon_key,
                "Authorization": f"Bearer {access_token}"
            }
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.get(url, headers=headers)
                if resp.status_code != 200:
                    return None
                user_data = resp.json()
                user_obj = {
                    "id": user_data.get("id"),
                    "email": user_data.get("email")
                }
                self._token_cache[access_token] = {"user": user_obj, "expires": now + 300}
                return user_obj
        else:
            return None

    def logout(self, access_token: str):
        if access_token and access_token in self._mock_sessions:
            del self._mock_sessions[access_token]

    def generate_reset_token(self, email: str) -> str:
        email = email.strip().lower()
        token = str(secrets.randbelow(90000000) + 10000000)
        expires = datetime.now(timezone.utc) + timedelta(minutes=15)
        self._reset_tokens[token] = {
            "email": email,
            "expires": expires
        }
        return token

    def verify_reset_token(self, token: str) -> str | None:
        entry = self._reset_tokens.get(token)
        if not entry:
            return None
        if datetime.now(timezone.utc) > entry["expires"]:
            del self._reset_tokens[token]
            return None
        return entry["email"]

    async def update_password(self, email: str, new_password: str):
        email = email.strip().lower()
        if self.is_supabase_enabled:
            if not settings.supabase_service_role_key:
                raise ValueError("Supabase service role key is not configured; cannot reset password")
            list_url = f"{settings.supabase_url}/auth/v1/admin/users"
            headers = {
                "apikey": settings.supabase_service_role_key,
                "Authorization": f"Bearer {settings.supabase_service_role_key}",
                "Content-Type": "application/json"
            }
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.get(list_url, headers=headers)
                if resp.status_code != 200:
                    try:
                        data = resp.json()
                        msg = data.get("msg") or "Failed to query user database"
                    except Exception:
                        msg = resp.text or "Failed to query user database"
                    raise ValueError(msg)
                
                users_data = resp.json()
                user_id = None
                for u in users_data.get("users", []):
                    if u.get("email") == email:
                        user_id = u.get("id")
                        break
                
                if not user_id:
                    raise ValueError("Target user profile not found in directory")
                
                update_url = f"{settings.supabase_url}/auth/v1/admin/users/{user_id}"
                body = {"password": new_password}
                resp = await client.put(update_url, headers=headers, json=body)
                if resp.status_code != 200:
                    try:
                        data = resp.json()
                        msg = data.get("msg") or "Failed to update profile passphrase"
                    except Exception:
                        msg = resp.text or "Failed to update profile passphrase"
                    raise ValueError(msg)
        else:
            users = self._read_local_users()
            if email not in users:
                raise ValueError("Target user profile not found in directory")
            users[email]["password"] = new_password
            self._write_local_users(users)

    def send_forgot_password_email(self, email: str, reset_token: str) -> bool:
        if not settings.smtp_enabled or not settings.smtp_host or not settings.smtp_from:
            print(f"\n[DEVELOPMENT RESET OTP]: {reset_token}\n")
            return False
            
        message = EmailMessage()
        message["From"] = settings.smtp_from
        message["To"] = email
        message["Subject"] = "Astra-Scan Access Password Reset Code"
        
        body_text = f"""Hello,

A password reset was requested for your Astra-Scan account.
Please enter the following 8-digit secure code into the desktop application:

{reset_token}

If you did not request this, please ignore this email. This code will expire in 15 minutes.

Secure Scanning Node
"""
        message.set_content(body_text)
        
        if settings.smtp_use_ssl:
            with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=20) as client:
                if settings.smtp_username:
                    client.login(settings.smtp_username, settings.smtp_password)
                client.send_message(message)
        else:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as client:
                if settings.smtp_use_tls:
                    client.starttls()
                if settings.smtp_username:
                    client.login(settings.smtp_username, settings.smtp_password)
                client.send_message(message)
        return True

auth_service = SupabaseAuthService()
