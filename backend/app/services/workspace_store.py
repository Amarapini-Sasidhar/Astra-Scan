import json
import uuid
from pathlib import Path
from typing import Any

from app.core.config import settings


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


class WorkspaceStore:
    def __init__(self) -> None:
        self.root = settings.data_root / "workspaces"
        self.root.mkdir(parents=True, exist_ok=True)
        self.projects_file = self.root / "projects.json"
        self.policies_file = self.root / "policies.json"
        self.seed_default_policy()

    def _read_json(self, path: Path, default: Any) -> Any:
        if not path.exists():
            return default
        return json.loads(path.read_text(encoding="utf-8"))

    def _write_json(self, path: Path, data: Any) -> None:
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def list_projects(self) -> list[dict[str, Any]]:
        rows = self._read_json(self.projects_file, [])
        return sorted(rows, key=lambda item: item.get("updated_at", ""), reverse=True)

    def create_project(self, name: str, target_scope: str, description: str = "") -> dict[str, Any]:
        rows = self.list_projects()
        project = {
            "id": str(uuid.uuid4()),
            "name": name.strip(),
            "target_scope": target_scope.strip(),
            "description": description.strip(),
            "created_at": _now(),
            "updated_at": _now(),
            "default_policy_id": "policy-standard",
        }
        rows.append(project)
        self._write_json(self.projects_file, rows)
        return project

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        for item in self.list_projects():
            if item.get("id") == project_id:
                return item
        return None

    def list_policies(self) -> list[dict[str, Any]]:
        rows = self._read_json(self.policies_file, [])
        return sorted(rows, key=lambda item: (not item.get("system", False), item.get("name", "")))

    def create_policy(self, name: str, description: str, config: dict[str, Any], project_id: str | None = None, system: bool = False, policy_id: str | None = None) -> dict[str, Any]:
        rows = [row for row in self.list_policies() if row.get("id") != policy_id]
        policy = {
            "id": policy_id or str(uuid.uuid4()),
            "name": name.strip(),
            "description": description.strip(),
            "project_id": project_id,
            "system": system,
            "config": config,
            "created_at": _now(),
            "updated_at": _now(),
        }
        rows.append(policy)
        self._write_json(self.policies_file, rows)
        return policy

    def get_policy(self, policy_id: str | None) -> dict[str, Any] | None:
        if not policy_id:
            return None
        for item in self.list_policies():
            if item.get("id") == policy_id:
                return item
        return None

    def seed_default_policy(self) -> None:
        if any(item.get("id") == "policy-standard" for item in self.list_policies()):
            return
        self.create_policy(
            "Standard Native Assessment",
            "Balanced crawl plus passive and active validation.",
            {"max_pages": 30, "max_candidates": 20, "max_forms": 10, "enable_passive": True, "enable_active": True, "enable_form_attacks": True},
            system=True,
            policy_id="policy-standard",
        )


workspace_store = WorkspaceStore()
