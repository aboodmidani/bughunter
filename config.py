"""
BugHunter Configuration System
"""
import os
import json
from dataclasses import dataclass, field, asdict
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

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
            try:
                with open(CONFIG_FILE) as f:
                    data = json.load(f)
            except (json.JSONDecodeError, OSError):
                data = {}
            cfg = cls()
            for section_name, section in [("llm", cfg.llm), ("scanner", cfg.scanner), ("agent", cfg.agent)]:
                if section_name in data:
                    for k, v in data[section_name].items():
                        if hasattr(section, k):
                            current = getattr(section, k)
                            try:
                                if isinstance(current, int) and not isinstance(current, bool):
                                    v = int(v)
                                elif isinstance(current, float):
                                    v = float(v)
                                elif isinstance(current, bool):
                                    v = v if isinstance(v, bool) else str(v).lower() in ("true", "1", "yes", "on")
                            except (ValueError, TypeError):
                                pass
                            setattr(section, k, v)
            return cfg

        cfg = cls()
        env_nvidia = os.environ.get("NVIDIA_API_KEY", "")
        if env_nvidia:
            cfg.llm.nvidia_api_key = env_nvidia
        cfg.save()
        return cfg

    def save(self):
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        config_path = CONFIG_DIR / "config.json"
        import tempfile
        fd, tmp_path = tempfile.mkstemp(dir=str(CONFIG_DIR), suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(asdict(self), f, indent=2)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, config_path)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def validate(self) -> list[str]:
        errors = []
        if self.llm.provider == "nvidia" and not self.llm.nvidia_api_key:
            errors.append("NVIDIA API key not set. Set NVIDIA_API_KEY env var or configure in ~/.config/bughunter/config.json")
        return errors
