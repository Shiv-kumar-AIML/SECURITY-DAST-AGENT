"""
Base Agent class for the DAST multi-agent security testing system.
All specialized agents inherit from this class.
Provides: LLM access, reasoning chains, shared memory, skill loading, inter-agent messaging.
"""
import threading
from typing import Optional, List, Dict
from ..llm_provider import LLMProvider
from ..models import Finding, ScanResult


class SharedMemory:
    """
    Thread-safe shared knowledge base between agents.
    Agents write findings and context here; other agents can read them.
    """

    def __init__(self, max_messages: int = 1000):
        self._store: Dict[str, dict] = {}
        self._messages: List[dict] = []
        self._lock = threading.RLock()
        self._max_messages = max_messages

    def write(self, agent_name: str, key: str, value):
        with self._lock:
            if agent_name not in self._store:
                self._store[agent_name] = {}
            self._store[agent_name][key] = value

    def read(self, agent_name: str, key: str = None):
        with self._lock:
            if key:
                return self._store.get(agent_name, {}).get(key)
            return self._store.get(agent_name, {})

    def read_all(self) -> Dict[str, dict]:
        with self._lock:
            return self._store.copy()

    def send_message(self, from_agent: str, to_agent: str, content: str, msg_type: str = "info"):
        with self._lock:
            self._messages.append({
                "from": from_agent, "to": to_agent,
                "type": msg_type, "content": content,
            })
            if len(self._messages) > self._max_messages:
                self._messages = self._messages[-self._max_messages:]

    def get_messages(self, agent_name: str) -> List[dict]:
        with self._lock:
            return [m for m in self._messages if m["to"] == agent_name or m["to"] == "all"]

    def get_context_summary(self, exclude_agent: str = "") -> str:
        with self._lock:
            parts = []
            for agent_name, data in self._store.items():
                if agent_name == exclude_agent:
                    continue
                parts.append(f"\n### Knowledge from [{agent_name}]:")
                for key, value in data.items():
                    if isinstance(value, str):
                        parts.append(f"**{key}**: {value[:2000]}")
                    elif isinstance(value, list):
                        parts.append(f"**{key}**: {len(value)} items")
                        for item in value[:5]:
                            parts.append(f"  - {str(item)[:200]}")
                    elif isinstance(value, dict):
                        parts.append(f"**{key}**: {str(value)[:500]}")
            return "\n".join(parts)


class BaseAgent:
    """
    Base class for all DAST security agents.
    Provides: LLM access, reasoning chains, shared memory, skill loading.
    """

    name: str = "base_agent"
    role: str = "Base DAST Agent"
    description: str = "A generic DAST security agent"

    def __init__(self, llm: LLMProvider, memory: SharedMemory, skills_dir=None):
        self.llm = llm
        self.memory = memory
        self.skills_dir = skills_dir
        self.reasoning_log: List[str] = []

    def think(self, thought: str):
        self.reasoning_log.append(f"[{self.name}] 💭 {thought}")

    def conclude(self, conclusion: str):
        self.reasoning_log.append(f"[{self.name}] ✅ {conclusion}")

    def warn(self, warning: str):
        self.reasoning_log.append(f"[{self.name}] ⚠️ {warning}")

    def share_knowledge(self, key: str, value):
        self.memory.write(self.name, key, value)

    def read_peer_knowledge(self, peer_name: str = None, key: str = None):
        if peer_name:
            return self.memory.read(peer_name, key)
        return self.memory.read_all()

    def get_peer_context(self) -> str:
        return self.memory.get_context_summary(exclude_agent=self.name)

    def send_to_agent(self, to_agent: str, message: str, msg_type: str = "info"):
        self.memory.send_message(self.name, to_agent, message, msg_type)

    def get_my_messages(self) -> List[dict]:
        return self.memory.get_messages(self.name)

    def load_skill(self, skill_filename: str) -> str:
        if not self.skills_dir:
            return ""
        from pathlib import Path
        skill_path = Path(self.skills_dir) / skill_filename
        if not skill_path.exists():
            return ""
        with open(skill_path, 'r', encoding='utf-8') as f:
            return f.read()

    def run_with_reasoning(self, prompt: str, system_prompt: str = None) -> str:
        self.think(f"Analyzing with prompt ({len(prompt)} chars)")
        sys_prompt = system_prompt or f"You are {self.role}. {self.description}"
        response = self.llm.reason(prompt, system=sys_prompt)
        self.conclude(f"Analysis complete ({len(response)} chars response)")
        return response

    def execute(self, scan_result: ScanResult, **kwargs) -> dict:
        raise NotImplementedError("Subclasses must implement execute()")

    def get_reasoning_log(self) -> str:
        return "\n".join(self.reasoning_log)
