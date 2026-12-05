"""Seed a synthetic ledger so the README screenshots show a realistic console
without a single real hostname, secret, or vault item."""

import json
import os
import pathlib
import time

here = pathlib.Path(__file__).resolve().parent.parent
out = here / "docs" / "images"
out.mkdir(parents=True, exist_ok=True)
tmp = pathlib.Path(os.environ.get("SHOT_DIR", here / "tmp"))
tmp.mkdir(parents=True, exist_ok=True)
now = int(time.time())

reqs = [
    {
        "id": "8f3c1a2b9d4e",
        "term": "prod-db / postgres",
        "reason": "部署脚本要连生产库，跑一次迁移",
        "item_id": "0c1d2e3f-4a5b-6c7d-8e9f-000000000001",
        "item_name": "prod-db / postgres",
        "status": "pending",
        "created_at": now - 120,
        "expires_at": now + 86400,
        "decided_at": 0,
        "used_at": 0,
        "agent": "claude-code",
        "decided_by": "",
    },
    {
        "id": "5b7e0c4d1a63",
        "term": "stripe / live secret key",
        "reason": "对账脚本读退款记录",
        "item_id": "0c1d2e3f-4a5b-6c7d-8e9f-000000000002",
        "item_name": "stripe / live secret key",
        "status": "pending",
        "created_at": now - 1800,
        "expires_at": now + 86400,
        "decided_at": 0,
        "used_at": 0,
        "agent": "codex",
        "decided_by": "",
    },
    {
        "id": "c2a9f84e7b10",
        "term": "registry.example.com / deploy token",
        "reason": "推送镜像",
        "item_id": "0c1d2e3f-4a5b-6c7d-8e9f-000000000003",
        "item_name": "registry / deploy token",
        "status": "used",
        "created_at": now - 7200,
        "expires_at": now + 86400,
        "decided_at": now - 7100,
        "used_at": now - 7000,
        "agent": "claude-code",
        "decided_by": "ntfy:Pixel 9",
    },
    {
        "id": "9e4b2d6a0f57",
        "term": "smtp / relay password",
        "reason": "发测试邮件",
        "item_id": "0c1d2e3f-4a5b-6c7d-8e9f-000000000004",
        "item_name": "smtp / relay password",
        "status": "denied",
        "created_at": now - 14400,
        "expires_at": now + 86400,
        "decided_at": now - 14300,
        "used_at": 0,
        "agent": "codex",
        "decided_by": "ntfy:iPad Air",
    },
    {
        "id": "3d1f7c8b2e94",
        "term": "grafana / admin",
        "reason": "导入看板",
        "item_id": "0c1d2e3f-4a5b-6c7d-8e9f-000000000005",
        "item_name": "grafana / admin",
        "status": "cloned",
        "created_at": now - 172800,
        "expires_at": now + 86400,
        "decided_at": now - 172000,
        "used_at": 0,
        "agent": "claude-code",
        "decided_by": "web",
    },
]

devices = [
    {
        "id": "a1b2c3d4",
        "name": "Pixel 9",
        "owner": "owner",
        "topic": "wg-pixel-9-a1b2c3d4",
        "created_at": now - 604800,
        "revoked": False,
        "last_sent": now - 120,
        "sends": 37,
        "last_error": "",
    },
    {
        "id": "e5f60718",
        "name": "iPad Air",
        "owner": "owner",
        "topic": "wg-ipad-air-e5f60718",
        "created_at": now - 432000,
        "revoked": False,
        "last_sent": now - 14300,
        "sends": 12,
        "last_error": "",
    },
    {
        "id": "9999aaaa",
        "name": "old-phone",
        "owner": "",
        "topic": "wg-old-phone-9999aaaa",
        "created_at": now - 2592000,
        "revoked": True,
        "last_sent": now - 1209600,
        "sends": 4,
        "last_error": "",
    },
]

(tmp / "shot-requests.jsonl").write_text(
    "\n".join(json.dumps(r, ensure_ascii=False) for r in reqs) + "\n", encoding="utf-8"
)
(tmp / "shot-devices.jsonl").write_text(
    "\n".join(json.dumps(d, ensure_ascii=False) for d in devices) + "\n", encoding="utf-8"
)
print("seeded", len(reqs), "requests and", len(devices), "devices")
