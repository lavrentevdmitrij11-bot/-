"""Список сервисов ИИ, доступ к которым в РФ ограничен.

Два разных повода попасть в список:
  * блокировка по SNI на ТСПУ (chatgpt.com — эпизодически, с 09.2026);
  * отказ самого сервиса для российских IP (OpenAI, Anthropic, Google) —
    это лечится только сменой egress, см. docs/neyroseti-rf-2026-kak-blokiruyut.md.

Правило = суффикс домена: "openai.com" покрывает openai.com и *.openai.com.
Матчинг только по хосту из CONNECT/SNI, никакого DNS-резолва.
"""

from __future__ import annotations

import fnmatch
from typing import Iterable, List, Optional

GROUPS = {
    "openai": [
        "chatgpt.com", "chat.openai.com", "openai.com", "ab.chatgpt.com",
        "api.chatgpt.com", "auth.openai.com", "auth0.openai.com",
        "cdn.auth0.com", "platform.openai.com", "operator.chatgpt.com",
        "sora.chatgpt.com", "sora.com", "videos.openai.com",
        "cdn.oaistatic.com", "persistent.oaistatic.com", "oaistatic.com",
        "files.oaiusercontent.com", "oaiusercontent.com",
        "tcr9i.chat.openai.com", "webrtc.chatgpt.com",
        "android.chat.openai.com", "livekit.cloud", "statsigapi.net",
    ],
    "anthropic": [
        "claude.ai", "anthropic.com", "claudeusercontent.com",
        "console.anthropic.com", "api.anthropic.com",
    ],
    "google-ai": [
        "gemini.google.com", "aistudio.google.com", "ai.google.dev",
        "generativelanguage.googleapis.com", "cloudcode-pa.googleapis.com",
        "notebooklm.google.com", "alkalimakersuite-pa.clients6.google.com",
    ],
    "microsoft": [
        "copilot.microsoft.com", "githubcopilot.com", "api.githubcopilot.com",
        "copilot-proxy.githubusercontent.com", "edgeservices.bing.com",
    ],
    "others": [
        "perplexity.ai", "huggingface.co", "hf.co", "mistral.ai",
        "chat.mistral.ai", "x.ai", "grok.com", "deepseek.com",
        "chat.deepseek.com", "poe.com", "character.ai", "midjourney.com",
        "runwayml.com", "elevenlabs.io", "stability.ai", "replicate.com",
        "together.xyz", "openrouter.ai", "groq.com", "fireworks.ai",
        "cohere.ai", "jina.ai", "lmsys.org", "lmarena.ai", "chat.lmsys.org",
        "cursor.sh", "cursor.com", "codeium.com", "windsurf.com",
        "v0.dev", "bolt.new", "lovable.dev", "manus.im", "kimi.com",
        "qwen.ai", "chat.qwen.ai", "z.ai", "chatglm.cn", "bigmodel.cn",
        "suno.com", "udio.com", "gamma.app", "sider.ai", "monica.im",
    ],
}


def default_hosts() -> List[str]:
    out: List[str] = []
    for hosts in GROUPS.values():
        for h in hosts:
            if h not in out:
                out.append(h)
    return out


class HostMatcher:
    """Суффиксный матчер: 'openai.com' ловит и 'api.openai.com'."""

    def __init__(self, rules: Optional[Iterable[str]] = None, match_all: bool = False):
        self.match_all = match_all
        self.rules = [r.strip().lower().lstrip(".") for r in (rules or []) if r.strip()]
        self.patterns = [r for r in self.rules if "*" in r or "?" in r]
        self.suffixes = [r for r in self.rules if "*" not in r and "?" not in r]

    def match(self, host: str) -> bool:
        if self.match_all:
            return True
        if not host:
            return False
        host = host.lower().rstrip(".")
        if host.startswith("["):            # IPv6-литерал
            return False
        try:
            int(host.split(".")[-1])
            return False                    # голый IPv4 — не матчим
        except ValueError:
            pass
        for p in self.patterns:
            if fnmatch.fnmatch(host, p):
                return True
        for s in self.suffixes:
            if host == s or host.endswith("." + s):
                return True
        return False

    def __bool__(self) -> bool:
        return self.match_all or bool(self.rules)
