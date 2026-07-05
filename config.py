"""
BugHunter Configuration System
"""
import os
import json
from dataclasses import dataclass, field, asdict
from pathlib import Path

CONFIG_DIR = Path.home() / ".config" / "bughunter"
CONFIG_FILE = CONFIG_DIR / "config.json"
RESULTS_DIR = Path(__file__).parent / "results"

NVIDIA_MODELS = [
    "meta/llama-3.1-8b-instruct",
    "meta/llama-3.1-70b-instruct",
    "meta/llama-3.3-70b-instruct",
    "meta/llama-3.2-11b-vision-instruct",
    "nvidia/llama-3.1-nemotron-70b-instruct",
    "nvidia/llama-3.3-nemotron-super-49b-v1.5",
    "meta/llama-4-maverick-17b-128e-instruct",
    "mistralai/mistral-large-2-instruct",
    "google/gemma-2-27b-it",
    "qwen/qwen2.5-72b-instruct",
]

OLLAMA_MODELS = [
    "llama3.3",
    "llama3.1",
    "llama3.2",
    "codellama",
    "mistral",
    "qwen2.5",
    "gemma2",
    "deepseek-r1",
]


@dataclass
class LLMConfig:
    provider: str = "nvidia"
    nvidia_api_key: str = ""
    nvidia_model: str = "meta/llama-3.1-8b-instruct"
    nvidia_fallback_model: str = "meta/llama-3.1-8b-instruct"
    nvidia_base_url: str = "https://integrate.api.nvidia.com/v1"
    ollama_base_url: str = "http://localhost:11434/v1"
    ollama_model: str = "llama3.3"
    ollama_fallback_model: str = "llama3.1"
    temperature: float = 0.3
    max_tokens: int = 4096


@dataclass
class ScannerConfig:
    nmap_path: str = "nmap"
    nuclei_path: str = "nuclei"
    httpx_path: str = "httpx"
    subfinder_path: str = "subfinder"
    nmap_default_args: str = "-sV -sC -O --open"
    nuclei_severity: str = "low,medium,high,critical"
    scan_timeout: int = 600
    concurrent_scans: int = 3


@dataclass
class AgentConfig:
    max_iterations: int = 15
    auto_exploit: bool = False
    verbose: bool = True
    save_results: bool = True
    output_format: str = "json"


@dataclass
class BugHunterConfig:
    llm: LLMConfig = field(default_factory=LLMConfig)
    scanner: ScannerConfig = field(default_factory=ScannerConfig)
    agent: AgentConfig = field(default_factory=AgentConfig)

    @classmethod
    def load(cls) -> "BugHunterConfig":
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)

        if CONFIG_FILE.exists():
            with open(CONFIG_FILE) as f:
                data = json.load(f)
            cfg = cls()
            if "llm" in data:
                for k, v in data["llm"].items():
                    if hasattr(cfg.llm, k):
                        setattr(cfg.llm, k, v)
            if "scanner" in data:
                for k, v in data["scanner"].items():
                    if hasattr(cfg.scanner, k):
                        setattr(cfg.scanner, k, v)
            if "agent" in data:
                for k, v in data["agent"].items():
                    if hasattr(cfg.agent, k):
                        setattr(cfg.agent, k, v)
            return cfg

        cfg = cls()
        env_nvidia = os.environ.get("NVIDIA_API_KEY", "")
        if env_nvidia:
            cfg.llm.nvidia_api_key = env_nvidia
        cfg.save()
        return cfg

    def save(self):
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        with open(CONFIG_FILE, "w") as f:
            json.dump(asdict(self), f, indent=2)

    def validate(self) -> list[str]:
        errors = []
        if self.llm.provider == "nvidia" and not self.llm.nvidia_api_key:
            errors.append("NVIDIA API key not set. Set NVIDIA_API_KEY env var or configure in ~/.config/bughunter/config.json")
        return errors
