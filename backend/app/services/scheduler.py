import asyncio
from contextlib import suppress

from app.services.scan_launcher import launch_scan
from app.services.schedule_store import schedule_store


class NativeScheduler:
    def __init__(self, interval_seconds: float = 5.0) -> None:
        self.interval_seconds = interval_seconds
        self._task: asyncio.Task | None = None

    def start(self) -> None:
        if self._task and not self._task.done():
            return
        self._task = asyncio.create_task(self._run(), name="native-scheduler")

    async def stop(self) -> None:
        if not self._task:
            return
        self._task.cancel()
        with suppress(asyncio.CancelledError):
            await self._task
        self._task = None

    async def _run(self) -> None:
        while True:
            due = schedule_store.due()
            for item in due:
                try:
                    record = await launch_scan(
                        item["target"],
                        source="schedule",
                        auth_context=item.get("auth"),
                        scan_config=item.get("scan_config") or {},
                        owner_user_id=item.get("owner_user_id"),
                        owner_email=item.get("owner_email"),
                    )
                    schedule_store.mark_launched(item["id"], record.id)
                except Exception as exc:
                    schedule_store.mark_failed(item["id"], str(exc))
            await asyncio.sleep(self.interval_seconds)


native_scheduler = NativeScheduler()
