"""User-facing copy for vault-broker, kept out of the server module.

Two locales ship: `zh` (default) and `en`. A deployment selects one with
``BROKER_LANG=zh|en``. Agent-facing strings (tool names, JSON payloads) stay in
English on purpose — they are part of the machine contract, not the UI.

Missing keys fall back to English, so adding a key only requires touching the
dictionary you can translate.
"""

from __future__ import annotations

DEFAULT = "zh"
SUPPORTED = ("zh", "en")

EN: dict[str, str] = {
    # ---- decision results (rendered in /ui, /approve and returned to the UI)
    "decide.no_request": "request not found",
    "decide.not_pending": "request is {status}; it cannot be decided again",
    "decide.once_ok": "approved: single use, valid for {minutes} minutes",
    "decide.clone_failed": "clone failed: {error}",
    "decide.cloned": "cloned into the collection: {name}",
    "decide.clone_error": "clone failed: {error}",
    "decide.denied": "denied",
    "decide.unknown": "unknown action",
    # ---- notifications
    "notify.title": "Password access request: {term}",
    "notify.body_default": "an agent requests a password from the personal vault",
    "notify.body": "{reason}\nrequest {rid}",
    "action.once": "Use once",
    "action.clone": "Clone",
    "action.deny": "Deny",
    "push.test_title": "Test notification",
    "push.test_body": "the vault-broker push channel works",
    # ---- owner console
    "ui.subtitle": "collection access approvals",
    "ui.request_line": "request {rid} · agent: {agent} · {when}",
    "ui.reason": "reason: {reason}",
    "ui.personal_hit": "personal vault match: {name}",
    "ui.none": "none",
    "ui.btn_once": "Use once ({minutes} min)",
    "ui.btn_clone": "Clone into collection",
    "ui.btn_deny": "Deny",
    "ui.empty_title": "no pending requests",
    "ui.empty_body": "requests for personal-vault passwords show up here.",
    "ui.history": "recent decisions",
    "ui.col_term": "item",
    "ui.col_status": "status",
    "ui.col_time": "time",
    "ui.push_section": "phone / desktop notifications",
    "ui.push_checking": "checking…",
    "ui.push_enable": "Enable notifications",
    "ui.push_test": "Send a test",
    "ui.push_hint": (
        "iPhone: open this page in Safari → Share → Add to Home Screen → launch it "
        "from the home-screen icon, then tap “Enable notifications”."
    ),
    # ---- push UI state (injected into the service-worker registration script)
    "push.unsupported": "this browser does not support Web Push",
    "push.not_registered": "not registered yet",
    "push.on": "enabled on this device",
    "push.off": "not enabled",
    "push.denied": "permission denied",
    "push.failed": "failed: ",
    "push.sent": "test sent",
    # ---- approve page
    "approve.page_title": "vault-broker approval",
    "approve.title": "Password access request",
    "approve.subtitle": "tap one button; the link stops working afterwards",
    "approve.done": "done",
    "approve.failed": "failed",
    "approve.can_close": "you can close this page",
    "approve.open_console": "open the console",
    "approve.request": "request {rid}",
    "approve.item": "item: {term}",
    "approve.meta": "agent: {agent} · reason: {reason}",
    "approve.invalid_sig": "invalid or expired link",
    # ---- PWA
    "pwa.name": "vault-broker approvals",
    "pwa.short_name": "Approvals",
}

ZH: dict[str, str] = {
    "decide.no_request": "请求不存在",
    "decide.not_pending": "请求已是 {status} 状态，不能重复操作",
    "decide.once_ok": "已批准：一次性使用，{minutes} 分钟内有效",
    "decide.clone_failed": "克隆失败：{error}",
    "decide.cloned": "已克隆进集合：{name}",
    "decide.clone_error": "克隆失败：{error}",
    "decide.denied": "已拒绝",
    "decide.unknown": "未知操作",
    "notify.title": "密码访问申请：{term}",
    "notify.body_default": "agent 请求访问个人库密码",
    "notify.body": "{reason}\n请求 {rid}",
    "action.once": "一次性",
    "action.clone": "克隆进集合",
    "action.deny": "拒绝",
    "push.test_title": "测试通知",
    "push.test_body": "vault-broker 推送通道正常",
    "ui.subtitle": "集合访问审批",
    "ui.request_line": "请求 {rid} · 来源 agent: {agent} · {when}",
    "ui.reason": "理由：{reason}",
    "ui.personal_hit": "个人库命中：{name}",
    "ui.none": "无",
    "ui.btn_once": "一次性使用（{minutes} 分钟）",
    "ui.btn_clone": "克隆进集合",
    "ui.btn_deny": "拒绝",
    "ui.empty_title": "暂无待审批请求",
    "ui.empty_body": "agent 请求个人库密码时会出现在这里。",
    "ui.history": "最近处理",
    "ui.col_term": "条目",
    "ui.col_status": "状态",
    "ui.col_time": "时间",
    "ui.push_section": "手机/桌面通知",
    "ui.push_checking": "检查中…",
    "ui.push_enable": "开启通知",
    "ui.push_test": "发一条测试",
    "ui.push_hint": (
        "iPhone：Safari 打开本页 → 分享 → 添加到主屏幕 → 从主屏图标进入后再点“开启通知”。"
    ),
    "push.unsupported": "此浏览器不支持 Web Push",
    "push.not_registered": "尚未注册通知",
    "push.on": "已在本设备开启",
    "push.off": "尚未开启",
    "push.denied": "权限被拒绝",
    "push.failed": "失败：",
    "push.sent": "已发送测试",
    "approve.page_title": "vault-broker 审批",
    "approve.title": "密码访问申请",
    "approve.subtitle": "点一个按钮即可，操作一次后失效",
    "approve.done": "已处理",
    "approve.failed": "处理失败",
    "approve.can_close": "可以关闭这个页面了",
    "approve.open_console": "打开审批台",
    "approve.request": "请求 {rid}",
    "approve.item": "条目：{term}",
    "approve.meta": "来源 agent：{agent} · 理由：{reason}",
    "approve.invalid_sig": "签名无效或已过期",
    "pwa.name": "vault-broker 审批",
    "pwa.short_name": "审批",
}

LOCALES: dict[str, dict[str, str]] = {"en": EN, "zh": ZH}


def load(lang: str | None) -> dict[str, str]:
    """Full string table for `lang`, falling back to English for missing keys."""
    table = dict(EN)
    table.update(LOCALES.get((lang or DEFAULT).lower(), {}))
    return table
