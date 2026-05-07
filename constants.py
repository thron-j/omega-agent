#!/usr/bin/env python3
# constants.py - Global Constants for Haven + Omega Framework
# Part of the Unified AI Caviar-Powered Cybersecurity Platform

import os
import logging
from typing import Dict, Any

# Version information
AGENT_VERSION = "2.1.0"
FRAMEWORK_VERSION = "2.1.0"
PROTOCOL_VERSION = "2.1"
COMMS_VERSION = "2.1"
PEER_PROTOCOL_VERSION = "2.1"
RECON_VERSION = "2.1"

# Build and release information
BUILD_ID = "20250516"
BUILD_TYPE = "production"  # or "development", "beta", etc.
RELEASE_DATE = "2025-05-16"

# Default paths - environment-aware
DEFAULT_CONFIG_DIR = os.path.join(
    os.getenv('OMEGA_HOME') or 
    os.getenv('APPDATA') or 
    os.getenv('XDG_CONFIG_HOME') or 
    os.path.join(os.path.expanduser("~"), ".config"),
    "omega_haven"
)
DEFAULT_CONFIG_PATH = os.path.join(DEFAULT_CONFIG_DIR, "config.yml")
DEFAULT_LICENSE_PATH = os.path.join(DEFAULT_CONFIG_DIR, "license.key")
DEFAULT_LOG_DIR = os.path.join(DEFAULT_CONFIG_DIR, "logs")
DEFAULT_DATA_DIR = os.path.join(DEFAULT_CONFIG_DIR, "data")

# Create dirs if they don't exist (for easier deployment)
for dir_path in [DEFAULT_CONFIG_DIR, DEFAULT_LOG_DIR, DEFAULT_DATA_DIR]:
    try:
        os.makedirs(dir_path, exist_ok=True)
    except:
        pass  # Ignore errors - will be handled during actual operations

# Logging levels
LOG_LEVELS = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL
}

# Tier-specific constants
TIER_CONSTRAINTS = {
    "free": {
        "max_endpoints": 5,
        "max_alerts_per_day": 100,
        "retention_days": 7,
        "model_size": "small",  # MiniLM-lite
        "max_memory_usage": 256 * 1024 * 1024  # 256MB
    },
    "pro": {
        "max_endpoints": 1000,
        "max_alerts_per_day": None,  # Unlimited
        "retention_days": 90,
        "model_size": "full",  # Full Diamond Model
        "max_memory_usage": 2 * 1024 * 1024 * 1024  # 2GB
    },
    "legacy": {
        "max_endpoints": 100,
        "max_alerts_per_day": 500,
        "retention_days": 30,
        "model_size": "medium",  # Quantized MiniLM
        "max_memory_usage": 512 * 1024 * 1024  # 512MB
    }
}

# AI model paths by tier
MODEL_PATHS = {
    "free": {
        "detection": os.path.join(DEFAULT_DATA_DIR, "ai_models/minilm-lite.onnx"),
        "tokenizer": os.path.join(DEFAULT_DATA_DIR, "ai_models/tokenizer_config.json")
    },
    "pro": {
        "detection": os.path.join(DEFAULT_DATA_DIR, "ai_models/diamond_model.onnx"),
        "explanation": os.path.join(DEFAULT_DATA_DIR, "ai_models/flan-t5-base.onnx"),
        "tokenizer": os.path.join(DEFAULT_DATA_DIR, "ai_models/tokenizer_config.json")
    },
    "legacy": {
        "detection": os.path.join(DEFAULT_DATA_DIR, "ai_models/minilm-int8.onnx"),
        "tokenizer": os.path.join(DEFAULT_DATA_DIR, "ai_models/tokenizer_config.json")
    }
}

# Default values for different components
DEFAULT_RECON_CONFIG = {
    "collect_processes": True,
    "collect_network": True,
    "collect_system_info": True,
    "max_processes": 500,
    "cache_ttl": 300
}

DEFAULT_PEER_CONFIG = {
    "enabled": False,
    "peer_port": 51713,
    "stealth_mode": True,
    "discover_on_startup": True,
    "periodic_discovery": True,
    "discovery_interval": 3600
}

# Common file extensions to monitor
SUSPICIOUS_EXTENSIONS = [
    # Executables
    ".exe", ".dll", ".sys", ".ocx", ".com", ".scr", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".js", 
    # Scripts
    ".py", ".rb", ".pl", ".php", ".jsp", ".asp", ".aspx",
    # Archives that could contain malware
    ".zip", ".rar", ".7z", ".tar", ".gz",
    # Office documents with macros
    ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm",
    # PDF (can contain malicious JS)
    ".pdf"
]

# Common registry keys to monitor (Windows)
SUSPICIOUS_REGISTRY_KEYS = [
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved",
    r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender"
]

# Networking constants
DEFAULT_HAVEN_PORT = 8443
DEFAULT_PEER_PORT = 51713
DEFAULT_TIMEOUT = 30

# Exit codes
EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_CONFIG_ERROR = 2
EXIT_LICENSE_ERROR = 3

# Add OS-specific constants
if os.name == 'nt':  # Windows
    import winreg
    REGISTRY_HIVES = {
        "HKLM": winreg.HKEY_LOCAL_MACHINE,
        "HKCU": winreg.HKEY_CURRENT_USER,
        "HKCR": winreg.HKEY_CLASSES_ROOT,
        "HKU": winreg.HKEY_USERS,
        "HKCC": winreg.HKEY_CURRENT_CONFIG
    }
    
    # Windows service constants
    SERVICE_AUTO_START = 2
    SERVICE_DEMAND_START = 3
    SERVICE_DISABLED = 4
    
    # Windows API constants
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    
    # Add to constants dictionary
    WINDOWS_CONSTANTS = {
        "REGISTRY_HIVES": REGISTRY_HIVES,
        "SERVICE_AUTO_START": SERVICE_AUTO_START,
        "SERVICE_DEMAND_START": SERVICE_DEMAND_START,
        "SERVICE_DISABLED": SERVICE_DISABLED,
        "PROCESS_QUERY_INFORMATION": PROCESS_QUERY_INFORMATION,
        "PROCESS_VM_READ": PROCESS_VM_READ
    }
elif os.name == 'posix':  # Linux/macOS
    # Unix constants
    UNIX_PERMISSIONS = {
        "READ": 4,
        "WRITE": 2,
        "EXECUTE": 1,
        "USER_SHIFT": 6,
        "GROUP_SHIFT": 3,
        "OTHER_SHIFT": 0
    }
    
    # Common paths
    UNIX_PATHS = {
        "SYSTEM_LOG": "/var/log/syslog" if os.path.exists("/var/log/syslog") else "/var/log/messages",
        "AUDIT_LOG": "/var/log/audit/audit.log",
        "CRON_LOG": "/var/log/cron",
        "AUTH_LOG": "/var/log/auth.log" if os.path.exists("/var/log/auth.log") else "/var/log/secure"
    }
    
    # Add to constants dictionary
    UNIX_CONSTANTS = {
        "PERMISSIONS": UNIX_PERMISSIONS,
        "PATHS": UNIX_PATHS
    }

# Function to get a constant with fallback
def get_constant(name: str, default: Any = None) -> Any:
    """Get a constant by name with an optional default value."""
    return globals().get(name, default)