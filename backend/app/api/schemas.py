from pydantic import BaseModel, Field, model_validator


class HealthResponse(BaseModel):
    ok: bool
    app: str
    version: str
    mode: str


class AboutResponse(BaseModel):
    app: str
    version: str
    creator: str
    product_track: str
    architecture: list[str]
    inspirations: list[str]


class TargetAuthContext(BaseModel):
    cookies: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    bearer_token: str | None = None
    login_url: str | None = None
    username: str | None = None
    password: str | None = None
    username_field: str = "username"
    password_field: str = "password"
    extra_fields: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_login_bundle(self):
        if self.login_url and (self.username is None or self.password is None):
            raise ValueError("login_url requires both username and password")
        if (self.username is not None or self.password is not None) and not self.login_url:
            raise ValueError("username/password login bootstrap requires login_url")
        return self


class ScanCreateRequest(BaseModel):
    target: str = Field(min_length=3, max_length=2048)
    auth: TargetAuthContext | None = None
    port_probe_profile: str = "enterprise-likely"
    port_probe_ports: list[int] = Field(default_factory=list)
    custom_payload_files: list[dict[str, str]] = Field(default_factory=list)
    critical_alert_email: str | None = Field(default=None, max_length=320)
    use_headless_browser: bool = Field(default=False, description="Enable headless browser for JavaScript-heavy testing")


class ScanSummaryResponse(BaseModel):
    id: str
    target: str
    status: str
    phase: str
    progress: int
    created_at: str
    updated_at: str
    findings_count: int


class ScanDetailResponse(BaseModel):
    id: str
    target: str
    status: str
    phase: str
    progress: int
    created_at: str
    updated_at: str
    findings: list[dict]
    endpoints: list[dict]
    logs: list[dict]
    summary: dict
    error: str | None = None
    reports: dict[str, str] = Field(default_factory=dict)


class ScanControlResponse(BaseModel):
    ok: bool
    scan_id: str
    status: str
    phase: str


class ScheduleCreateRequest(BaseModel):
    target: str = Field(min_length=3, max_length=2048)
    scheduled_at: str = Field(min_length=10, max_length=64)
    auth: TargetAuthContext | None = None
    port_probe_profile: str = "enterprise-likely"
    port_probe_ports: list[int] = Field(default_factory=list)
    custom_payload_files: list[dict[str, str]] = Field(default_factory=list)
