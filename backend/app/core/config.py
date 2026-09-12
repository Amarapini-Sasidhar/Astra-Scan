import os
import shutil
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


SEPARATE_ROOT = Path(__file__).resolve().parents[2]
USER_DATA_ROOT = Path(os.getenv("LOCALAPPDATA", str(SEPARATE_ROOT))) / "Astra-Scan"


class Settings(BaseSettings):
    app_name: str = "Astra-Scan"
    app_version: str = "0.2.0"
    environment: str = "development"
    host: str = "127.0.0.1"
    port: int = 8011
    data_root: Path = USER_DATA_ROOT / "runtime-data"

    # SMTP settings (used for scan alerts, forgot-password, and admin notifications)
    smtp_enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    smtp_to: str = ""
    smtp_use_tls: bool = True
    smtp_use_ssl: bool = False
    smtp_minimum_severity: str = "critical"
    smtp_attach_reports: bool = True

    # Admin notification email — receives registration and scan activity alerts
    # If blank, falls back to smtp_from (the sender account)
    admin_email: str = ""

    # Nuclei scanner settings
    nuclei_path: str = shutil.which("nuclei") or ""
    nuclei_templates_dir: str = ""
    nuclei_severities: str = "info,low,medium,high,critical"
    nuclei_include_tags: str = "cves,vulnerabilities,misconfigurations,exposures,sqli,xss,ssrf,rce,lfi,rfi,xxe,cmdi,ssti,deserialization,redirect,traversal,cors,csp,clickjacking,info-disclosure,headers,sensitive,backup,source-code,directory-listing,debug,git,env,secrets,tokens,credentials,tech,fingerprint,waf,wordpress,drupal,joomla,magento,laravel,spring,struts,tomcat,panel,dashboard,api,cloud,buckets,takeover,osint,recon,jira,jenkins,gitlab,github,confluence,grafana,kibana,elasticsearch,prometheus,splunk,docker,kubernetes,apache,nginx,exchange,sharepoint,citrix,vmware,vpn,database"
    nuclei_exclude_tags: str = "fuzz,dast,default-login,login,bruteforce,auth-bypass,authentication-bypass,unauthenticated-rce"
    nuclei_rate_limit: int = 25
    nuclei_timeout_seconds: int = 10
    nuclei_retries: int = 1
    nuclei_max_targets: int = 12
    nuclei_scan_timeout_seconds: int = 180

    # Supabase Auth settings
    supabase_url: str = ""
    supabase_anon_key: str = ""
    supabase_service_role_key: str = ""

    model_config = SettingsConfigDict(env_file=".env", env_prefix="ASTRA_", extra="ignore")


@lru_cache
def get_settings() -> Settings:
    loaded = Settings()
    loaded.data_root.mkdir(parents=True, exist_ok=True)
    return loaded


settings = get_settings()
