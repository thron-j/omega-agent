#!/usr/bin/env python3
# omega_agent.py - Decentralized Edge Detection Agent for Haven + Omega Framework
# Part of the Unified AI Caviar-Powered Cybersecurity Platform
#
# This agent acts as the "eyes and ears" of the security system on the host,
# continuously monitoring system activity in real time and providing on-device
# threat detection and response capabilities.

import os
import sys
import time
import logging
import platform
import threading
import uuid
import json
import queue
import signal
import traceback
import hashlib
import random
import subprocess
import psutil
from typing import Dict, List, Optional, Tuple, Any, Union
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

# Auto-detection and dependency management functions
def is_legacy_environment() -> bool:
    # RAM < 2GB or CPU cores <= 2
    mem_ok = psutil.virtual_memory().total < 2 * 1024**3
    cpu_ok = psutil.cpu_count(logical=False) <= 2
    os_ok = False

    # Windows 7 or older (major < 10)
    if platform.system() == "Windows":
        try:
            version = sys.getwindowsversion()
            os_ok = version.major < 10
        except:
            os_ok = True
    elif platform.system() == "Linux":
        try:
            kernel = platform.release().split(".")
            os_ok = int(kernel[0]) < 3 or (int(kernel[0]) == 3 and int(kernel[1]) < 10)
        except:
            os_ok = True
    return mem_ok or cpu_ok or os_ok

def get_required_packages(legacy: bool) -> dict:
    if legacy:
        return {
            "psutil": "5.9.0",
            "pywin32": "301",
            "onnxruntime": "1.12.1",
            "yara-python": "4.1.3",
            "netifaces": "0.11.0",
            "scapy": "2.4.5"
        }
    else:
        return {
            "psutil": "latest",
            "pywin32": "latest",
            "onnxruntime": "latest",
            "yara-python": "latest",
            "netifaces": "latest",
            "scapy": "latest"
        }

def install_missing_packages(package_dict: dict):
    for package, version in package_dict.items():
        try:
            __import__(package.replace("-", "_"))
        except ImportError:
            pkg_string = f"{package}=={version}" if version != "latest" else package
            subprocess.call([sys.executable, "-m", "pip", "install", pkg_string])

# Import directly from flat structure
try:
    from recon_module import ReconModule
    from comms_client import CommsClient
    from crypto_utils import CryptoUtils
    from memory_scan import MemoryScanner
    from peer_network import PeerNetwork
    from config_loader import ConfigLoader
    from license_checker import LicenseChecker
    from shared_utils import SecureLogger
    from constants import DEFAULT_CONFIG_PATH, AGENT_VERSION, LOG_LEVELS
    from system_tools import SystemTools

    # Class aliases for compatibility
    SystemMonitor = SystemTools
    ProcessMonitor = SystemTools
    FileMonitor = SystemTools
    RegistryMonitor = SystemTools
    NetworkMonitor = SystemTools
except ImportError as e:
    print(f"Critical import error: {e}")
    print(f"Missing module: {str(e).split()[-1]}")
    sys.exit(1)

class OmegaAgent:
    """
    Omega Agent - Decentralized intelligent sensor and first responder that
    provides real-time protection at the edge as part of the Haven+Omega framework.
    
    Running with kernel-level privileges, it acts as the "eyes and ears" of the
    security system on its host, monitoring system activity and responding to threats.
    """
    
    def __init__(self, config_path: str = DEFAULT_CONFIG_PATH):
        """Initialize the Omega Agent with configuration and core components."""
        # Unique identifier and host information
        self.agent_id = str(uuid.uuid4())
        self.hostname = platform.node()
        self.platform = platform.system()
        self.version = AGENT_VERSION
        
        # Load configuration
        self.config_loader = ConfigLoader(config_path)
        self.config = self.config_loader.load()
        
        # Auto-detect environment and set mode
        legacy_mode = is_legacy_environment()
        self.config["use_quantized_model"] = legacy_mode
        self.config["ml_enabled"] = True
        self.config["license_mode"] = "legacy" if legacy_mode else "pro"
        
        # Initialize secure logging
        log_level = self.config.get("log_level", "INFO")
        self.logger = SecureLogger(
            name="OmegaAgent",
            level=LOG_LEVELS.get(log_level, logging.INFO),
            agent_id=self.agent_id
        )
        
        self.logger.info(f"Initializing Omega Agent v{self.version} on {self.hostname} ({self.platform})")
        self.logger.info(f"Environment classified as: {'Legacy' if legacy_mode else 'Pro'} mode")
        
        # Install needed dependencies
        install_missing_packages(get_required_packages(legacy_mode))
        
        # Initialize license validation
        self.license_checker = LicenseChecker(self.config.get("license_path"))
        self.license_status = self._validate_license()
        
        self.logger.info(f"License mode: {self.license_status['license_mode']}")
        
        # Telemetry buffer and processing queues
        self.telemetry_buffer = queue.Queue(maxsize=self.config.get("buffer_size", 1000))
        self.command_queue = queue.Queue()
        
        # Initialize cryptographic utilities
        self.crypto = CryptoUtils(
            cert_path=self.config.get("cert_path"),
            key_path=self.config.get("key_path"),
            ca_path=self.config.get("ca_path")
        )
        
        # Initialize communication client for Haven
        self.comms = CommsClient(
            server_url=self.config.get("haven_url"),
            agent_id=self.agent_id,
            crypto=self.crypto,
            cert_verify=self.config.get("verify_cert", True)
        )
        
        # Initialize system tools
        self.system_tools = SystemTools(logger=self.logger)
        
        # Initialize monitoring components
        self._initialize_monitoring_components()
        
        # Initialize reconnaissance module (with Pro features if licensed)
        recon_config = self.config.get("recon", {})
        if not self.license_status["has_pro_features"]:
            # Limit features for free tier
            recon_config["collect_event_logs"] = False
            recon_config["collect_registry"] = False
            recon_config["collect_installed_software"] = False
        
        self.recon = ReconModule(recon_config, logger=self.logger)
        
        # Optional peer-to-peer communication (if enabled and licensed)
        self.peer_network = None
        if self.config.get("peer_network", {}).get("enabled", False) and self.license_status["has_pro_features"]:
            self.logger.info("Initializing peer network (Pro feature)")
            self.peer_network = PeerNetwork(
                agent_id=self.agent_id,
                config=self.config.get("peer_network", {}),
                crypto=self.crypto,
                logger=self.logger
            )
        elif self.config.get("peer_network", {}).get("enabled", False):
            self.logger.info("Peer network requires Pro license - disabled")
        
        # Detection engines (local threat analysis)
        self.detection_engines = self._initialize_detection_engines()
        
        # Response actions available to the agent
        self.response_actions = {
            "kill_process": self._kill_process,
            "quarantine_file": self._quarantine_file,
            "block_network": self._block_network,
            "isolate_host": self._isolate_host,
            "collect_evidence": self._collect_evidence,
        }
        
        # Initialize thread pool for concurrent processing
        thread_pool_size = self.config.get("thread_pool_size", min(32, (os.cpu_count() or 4) * 2))
        if self.license_status["is_legacy_mode"]:
            # Reduce thread pool size for legacy mode
            thread_pool_size = min(8, (os.cpu_count() or 2))
            
        self._thread_pool = ThreadPoolExecutor(max_workers=thread_pool_size)
        
        # For ML model performance tracking
        self.model_performance = {
            "ml_model": {
                "true_positives": 0,
                "false_positives": 0,
                "true_negatives": 0,
                "false_negatives": 0,
                "precision": 1.0,
                "recall": 1.0,
                "f1_score": 1.0
            }
        }
        
        # Detection feedback history
        self.detection_feedback = {}
        
        # For health monitoring
        self.health_stats = {
            "last_self_check": 0,
            "total_events_processed": 0,
            "total_alerts": 0,
            "total_responses": 0,
            "total_errors": 0,
            "component_errors": {},
            "memory_usage": []
        }
        
        # Store baseline file hashes for integrity checking
        self._initialize_integrity_baselines()
        
        # Operational state
        self.running = False
        self.threads = []
        
        # Register signal handlers for graceful shutdown
        signal.signal(signal.SIGTERM, self._handle_shutdown)
        signal.signal(signal.SIGINT, self._handle_shutdown)
        
        # Track system resource usage for adaptive behavior
        self.resource_state = {
            "is_legacy": self.license_status["is_legacy_mode"] or self._check_if_legacy_system(),
            "last_cpu_check": 0,
            "last_cpu_usage": 0,
            "last_memory_check": 0,
            "last_memory_usage": 0,
            "throttling_active": False
        }
        
        # Initialize secure storage for sensitive data
        self._initialize_secure_storage()
        
        self.logger.info("Omega Agent initialization complete")
    
    def _validate_license(self) -> Dict[str, Any]:
        """Validate the license key and determine available features."""
        license_path = self.config.get("license_path")
        license_mode = self.config.get("license_mode", "free").lower()
        
        # Default status (free tier)
        status = {
            "valid": True, 
            "license_mode": "free",
            "has_pro_features": False,
            "is_legacy_mode": False,
            "expiration_date": None,
            "details": {}
        }
        
        # Check if Pro license is configured
        if license_mode == "pro" and license_path and os.path.exists(license_path):
            try:
                # Validate license key
                validation_result = self.license_checker.validate_license()
                
                if validation_result and validation_result.get("valid", False):
                    # Valid Pro license
                    status = {
                        "valid": True,
                        "license_mode": "pro",
                        "has_pro_features": True,
                        "is_legacy_mode": validation_result.get("legacy_mode", False),
                        "expiration_date": validation_result.get("expiration_date"),
                        "details": validation_result
                    }
                else:
                    # Invalid license - fallback to free mode
                    status = {
                        "valid": False,
                        "license_mode": "free",
                        "has_pro_features": False,
                        "is_legacy_mode": False,
                        "details": validation_result or {"error": "Invalid license"}
                    }
            except Exception as e:
                # License validation error - fallback to free mode
                status = {
                    "valid": False,
                    "license_mode": "free",
                    "has_pro_features": False,
                    "is_legacy_mode": False,
                    "details": {"error": str(e)}
                }
        
        # Override with explicit legacy mode if configured
        if license_mode == "legacy" and status["has_pro_features"]:
            status["is_legacy_mode"] = True
        
        return status
    
    def _initialize_monitoring_components(self) -> None:
        """Initialize monitoring components based on license tier."""
        # Initialize memory scanner
        memory_scanner_config = self.config.get("memory_scanner", {})
        if not self.license_status["has_pro_features"]:
            # Limit memory scanning for free tier (basic only)
            memory_scanner_config["deep_scan_enabled"] = False
            memory_scanner_config["ml_detection_enabled"] = False
            memory_scanner_config["max_memory_scans_per_cycle"] = 2  # Limit scans
        elif self.license_status["is_legacy_mode"]:
            # Legacy mode has some limitations
            memory_scanner_config["ml_detection_enabled"] = True
            memory_scanner_config["use_quantized_model"] = True  # Use INT8 model
            memory_scanner_config["max_memory_scans_per_cycle"] = 3  # Moderate limit
        
        self.memory_scanner = MemoryScanner(memory_scanner_config, self.logger)
    
    def _initialize_detection_engines(self) -> Dict[str, Any]:
        """Initialize the local detection engines based on configuration and license tier."""
        engines = {}
        
        # Load YARA rules for memory and file scanning (all tiers)
        if self.config.get("yara_enabled", True):
            try:
                import yara
                yara_rules_path = self.config.get("yara_rules_path", "data/yara_rules")
                if os.path.exists(yara_rules_path):
                    engines["yara"] = yara.compile(yara_rules_path)
                    self.logger.info(f"Loaded YARA rules from {yara_rules_path}")
                else:
                    self.logger.warning(f"YARA rules path {yara_rules_path} does not exist")
            except ImportError:
                self.logger.warning("YARA module not available. Memory scanning will be limited.")
        
        # Load ML model based on tier
        if self.config.get("ml_enabled", False):  # Only true for Pro and Legacy tiers
            try:
                import onnxruntime as ort
                
                # Get model path based on tier
                model_path = self.config.get("model_path")
                
                if model_path and os.path.exists(model_path):
                    # Configure session options based on tier
                    sess_options = ort.SessionOptions()
                    
                    providers = []
                    if self.license_status["has_pro_features"] and self.config.get("use_gpu", False):
                        # Use GPU for Pro tier if available
                        self.logger.info("Attempting to use GPU for inference")
                        providers = ['CUDAExecutionProvider', 'CPUExecutionProvider']
                    else:
                        # Use CPU for Free and Legacy tiers
                        providers = ['CPUExecutionProvider']
                    
                    # Create inference session
                    engines["ml_model"] = ort.InferenceSession(model_path, sess_options, providers=providers)
                    
                    # Load explanation model for Pro tier
                    explanation_path = self.config.get("explanation_model_path")
                    if self.license_status["has_pro_features"] and explanation_path and os.path.exists(explanation_path):
                        engines["explanation_model"] = ort.InferenceSession(explanation_path, sess_options, providers=providers)
                        self.logger.info(f"Loaded explanation model from {explanation_path}")
                    
                    self.logger.info(f"Loaded ML model from {model_path} ({self.license_status['license_mode']} tier)")
                else:
                    self.logger.warning(f"ML model path not configured or doesn't exist")
            except ImportError:
                self.logger.warning("ONNX Runtime not available. ML-based detection disabled.")
        
        # Load rule-based detection engine (all tiers)
        rule_path = self.config.get("detection_rules_path", "data/detection_rules.json")
        if os.path.exists(rule_path):
            try:
                with open(rule_path, 'r') as f:
                    engines["rules"] = json.load(f)
                self.logger.info(f"Loaded detection rules from {rule_path}")
            except Exception as e:
                self.logger.error(f"Failed to load detection rules: {e}")
        else:
            self.logger.warning(f"Detection rules path {rule_path} does not exist")
            engines["rules"] = {"process": [], "network": [], "file": [], "registry": []}
        
        return engines
    
    def _initialize_integrity_baselines(self) -> None:
        """Initialize baseline file hashes for integrity checking."""
        self.baseline_hashes = {}
        baseline_path = self.config.get("integrity_baseline_path")
        
        if baseline_path and os.path.exists(baseline_path):
            try:
                with open(baseline_path, 'r') as f:
                    self.baseline_hashes = json.load(f)
                self.logger.info(f"Loaded {len(self.baseline_hashes)} integrity baselines")
            except Exception as e:
                self.logger.error(f"Failed to load integrity baselines: {e}")
        else:
            # Generate baseline hashes if not existing
            self.logger.info("Generating initial integrity baselines")
            critical_files = [
                # Include main executable files
                {"path": __file__, "name": "omega_agent"},
                {"path": os.path.join(os.path.dirname(__file__), "comms_client.py"), "name": "comms_client"},
                {"path": os.path.join(os.path.dirname(__file__), "crypto_utils.py"), "name": "crypto_utils"},
                {"path": os.path.join(os.path.dirname(__file__), "system_tools.py"), "name": "system_tools"},
                {"path": os.path.join(os.path.dirname(__file__), "memory_scan.py"), "name": "memory_scan"},
                {"path": os.path.join(os.path.dirname(__file__), "peer_network.py"), "name": "peer_network"}
            ]
            
            for file_info in critical_files:
                if os.path.exists(file_info["path"]):
                    try:
                        sha256_hash = hashlib.sha256()
                        with open(file_info["path"], "rb") as f:
                            for chunk in iter(lambda: f.read(4096), b""):
                                sha256_hash.update(chunk)
                        self.baseline_hashes[file_info["name"]] = sha256_hash.hexdigest()
                    except Exception as e:
                        self.logger.warning(f"Failed to hash {file_info['name']}: {e}")
            
            # Save baselines if directory exists
            if baseline_path:
                try:
                    os.makedirs(os.path.dirname(baseline_path), exist_ok=True)
                    with open(baseline_path, 'w') as f:
                        json.dump(self.baseline_hashes, f, indent=2)
                    self.logger.info(f"Saved {len(self.baseline_hashes)} integrity baselines")
                except Exception as e:
                    self.logger.error(f"Failed to save integrity baselines: {e}")
    
    def _check_integrity(self) -> Dict[str, Any]:
        """Check integrity of critical files."""
        integrity_report = {
            "timestamp": time.time(),
            "overall_status": True,
            "details": {}
        }
        
        for name, expected_hash in self.baseline_hashes.items():
            path = None
            if name == "omega_agent":
                path = __file__
            elif name in ["comms_client", "crypto_utils", "system_tools", "memory_scan", "peer_network"]:
                path = os.path.join(os.path.dirname(__file__), f"{name}.py")
            
            if path and os.path.exists(path):
                try:
                    sha256_hash = hashlib.sha256()
                    with open(path, "rb") as f:
                        for chunk in iter(lambda: f.read(4096), b""):
                            sha256_hash.update(chunk)
                    current_hash = sha256_hash.hexdigest()
                    
                    match = current_hash == expected_hash
                    integrity_report["details"][name] = {
                        "path": path,
                        "status": match,
                        "current_hash": current_hash,
                        "expected_hash": expected_hash
                    }
                    
                    if not match:
                        integrity_report["overall_status"] = False
                except Exception as e:
                    integrity_report["details"][name] = {
                        "path": path,
                        "status": False,
                        "error": str(e)
                    }
                    integrity_report["overall_status"] = False
        
        if not integrity_report["overall_status"]:
            self.logger.warning("Integrity check failed! Some files may have been modified.")
        
        return integrity_report
    
    def _check_if_legacy_system(self) -> bool:
        """Determine if running on a legacy or resource-constrained system."""
        return self.system_tools.is_legacy_host()
    
    def _initialize_secure_storage(self) -> None:
        """Initialize secure storage for sensitive data."""
        try:
            storage_path = self.config.get("secure_storage_path")
            if not storage_path:
                self.logger.debug("Secure storage not configured")
                return
                
            os.makedirs(os.path.dirname(storage_path), exist_ok=True)
            
            # Initialize secure storage
            self.secure_storage = {}
            
            # Load existing data if available
            if os.path.exists(storage_path):
                try:
                    with open(storage_path, 'rb') as f:
                        encrypted_data = f.read()
                    
                    # Decrypt data
                    data_json = self.crypto.decrypt_data(encrypted_data).decode('utf-8')
                    self.secure_storage = json.loads(data_json)
                    
                    self.logger.info("Loaded secure storage data")
                except Exception as e:
                    self.logger.warning(f"Failed to load secure storage: {e}")
        except Exception as e:
            self.logger.error(f"Error initializing secure storage: {e}")
    
    # Add implementation for required response actions
    def _kill_process(self, pid: int, force: bool = False) -> Dict[str, Any]:
        """Kill a process by PID."""
        self.logger.info(f"Killing process {pid} (force={force})")
        success = self.system_tools.kill_process(pid, force)
        return {
            "action": "kill_process",
            "pid": pid,
            "success": success,
            "timestamp": time.time()
        }
    
    def _quarantine_file(self, file_path: str) -> Dict[str, Any]:
        """Quarantine a suspicious file."""
        self.logger.info(f"Quarantining file: {file_path}")
        # Implementation would move file to quarantine location and record metadata
        quarantine_dir = os.path.join(os.path.dirname(self.config.get("secure_storage_path", "")), "quarantine")
        os.makedirs(quarantine_dir, exist_ok=True)
        
        try:
            # Create a unique name for the quarantined file
            file_hash = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    file_hash.update(chunk)
            
            file_digest = file_hash.hexdigest()
            quarantine_name = f"{file_digest}_{os.path.basename(file_path)}"
            quarantine_path = os.path.join(quarantine_dir, quarantine_name)
            
            # Move file to quarantine
            import shutil
            shutil.move(file_path, quarantine_path)
            
            return {
                "action": "quarantine_file",
                "original_path": file_path,
                "quarantine_path": quarantine_path,
                "file_hash": file_digest,
                "success": True,
                "timestamp": time.time()
            }
        except Exception as e:
            self.logger.error(f"Failed to quarantine file {file_path}: {e}")
            return {
                "action": "quarantine_file",
                "original_path": file_path,
                "success": False,
                "error": str(e),
                "timestamp": time.time()
            }
    
    def _block_network(self, target: str, direction: str = "both") -> Dict[str, Any]:
        """Block network traffic to/from a target."""
        self.logger.info(f"Blocking network traffic to/from {target} (direction={direction})")
        # This would implement firewall rules or other network blocking
        # For now, just return success placeholder
        return {
            "action": "block_network",
            "target": target,
            "direction": direction,
            "success": True,  # Placeholder
            "timestamp": time.time()
        }
    
    def _isolate_host(self) -> Dict[str, Any]:
        """Isolate the host from the network except for Haven communication."""
        self.logger.info(f"Isolating host from network")
        # This would implement network isolation
        # For now, just return success placeholder
        return {
            "action": "isolate_host",
            "success": True,  # Placeholder
            "timestamp": time.time()
        }
    
    def _collect_evidence(self, process_id: Optional[int] = None, 
                         file_path: Optional[str] = None) -> Dict[str, Any]:
        """Collect forensic evidence about a threat."""
        evidence = {
            "action": "collect_evidence",
            "timestamp": time.time(),
            "system_info": self.system_tools.get_system_info(),
            "evidence_id": str(uuid.uuid4())
        }
        
        if process_id:
            self.logger.info(f"Collecting evidence for process {process_id}")
            evidence["process_info"] = self.system_tools.get_process_by_pid(process_id)
            # Collect memory dump if possible
            evidence["memory_dump"] = self.memory_scanner.dump_process_memory(process_id)
        
        if file_path:
            self.logger.info(f"Collecting evidence for file {file_path}")
            evidence["file_info"] = self.system_tools.get_file_info(file_path)
            # Add file hash
            try:
                evidence["file_hash"] = self.system_tools.compute_file_hash(file_path)
            except Exception as e:
                self.logger.warning(f"Failed to compute file hash: {e}")
        
        return evidence
    
    def _handle_shutdown(self, sig=None, frame=None) -> None:
        """Handle shutdown signals."""
        self.logger.info(f"Received shutdown signal{f': {sig}' if sig else ''}")
        self.stop()
    
    def start(self) -> None:
        """Start the Omega agent and all monitoring threads."""
        if self.running:
            self.logger.warning("Agent is already running")
            return
        
        self.logger.info(f"Starting Omega Agent ({self.license_status['license_mode']} tier)")
        self.running = True
        
        # ENHANCEMENT: Verify system integrity before starting
        integrity_report = self._check_integrity()
        if not integrity_report["overall_status"]:
            self.logger.warning("Integrity check failed - some files may have been modified!")
            # We'll continue anyway but report the issue
            self._queue_telemetry("integrity_warning", integrity_report)
        
        # Register with Haven server if configured
        if self.config.get("haven_url"):
            self._register_with_haven()
        
        # Start monitoring threads (simplified for flat structure)
        self.threads = []
        
        # Add thread to perform system monitoring
        self.threads.append(threading.Thread(target=self._system_monitoring_loop, name="system_monitor", daemon=True))
        
        # Add thread for memory scanning
        self.threads.append(threading.Thread(target=self._memory_scanning_loop, name="memory_scanner", daemon=True))
        
        # Communication threads
        if self.config.get("haven_url"):
            self.threads.append(threading.Thread(target=self._telemetry_transmission_loop, name="telemetry_sender", daemon=True))
            self.threads.append(threading.Thread(target=self._command_polling_loop, name="command_poller", daemon=True))
            self.threads.append(threading.Thread(target=self._heartbeat_loop, name="heartbeat", daemon=True))
        
        # Start peer network if enabled (Pro feature)
        if self.peer_network:
            self.threads.append(threading.Thread(target=self._peer_network_loop, name="peer_network", daemon=True))
        
        # Start health monitoring thread
        self.threads.append(threading.Thread(target=self._health_monitoring_loop, name="health_monitor", daemon=True))
        
        # Start all threads
        for thread in self.threads:
            thread.start()
            self.logger.debug(f"Started thread: {thread.name}")
        
        self.logger.info(f"Omega Agent started with {len(self.threads)} monitoring threads")
    
    def stop(self) -> None:
        """Stop the Omega agent and all monitoring threads gracefully."""
        if not self.running:
            return
        
        self.logger.info("Stopping Omega Agent")
        self.running = False
        
        # Stop thread pool
        self._thread_pool.shutdown(wait=False)
        
        # Wait for all threads to complete
        for thread in self.threads:
            if thread.is_alive():
                self.logger.debug(f"Waiting for thread to stop: {thread.name}")
                thread.join(timeout=5)
        
        # Clean up peer network
        if self.peer_network:
            self.peer_network.stop()
        
        # Save secure storage
        if hasattr(self, 'secure_storage'):
            self._save_secure_storage()
        
        # Final cleanup
        self.logger.info("Omega Agent stopped")
    
    def _register_with_haven(self) -> bool:
        """Register this agent with the Haven SIEM server."""
        self.logger.info(f"Registering with Haven server at {self.config.get('haven_url')}")
        
        registration_data = {
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "platform": self.platform,
            "ip_address": self.recon.get_local_ip(),
            "version": self.version,
            "license_mode": self.license_status["license_mode"],
            "capabilities": {
                "yara_enabled": "yara" in self.detection_engines,
                "ml_enabled": "ml_model" in self.detection_engines,
                "memory_scanning": True
            }
        }
        
        try:
            response = self.comms.register(registration_data)
            if response and response.get("status") == "success":
                self.logger.info("Successfully registered with Haven")
                return True
            else:
                self.logger.error(f"Registration failed: {response}")
                return False
        except Exception as e:
            self.logger.error(f"Registration error: {e}")
            return False
    
    # Placeholder for monitoring loops - would implement actual loops here
    def _system_monitoring_loop(self):
        """Main system monitoring loop."""
        self.logger.info("Starting system monitoring")
        while self.running:
            try:
                # Collect system metrics and check for anomalies
                time.sleep(5)  # Example polling interval
            except Exception as e:
                self.logger.error(f"Error in system monitoring: {e}")
                time.sleep(10)  # Back off on error
    
    def _memory_scanning_loop(self):
        """Memory scanning loop."""
        self.logger.info("Starting memory scanning")
        while self.running:
            try:
                # Scan suspicious processes
                time.sleep(30)  # Example scanning interval
            except Exception as e:
                self.logger.error(f"Error in memory scanning: {e}")
                time.sleep(60)  # Back off on error
    
    def _telemetry_transmission_loop(self):
        """Telemetry transmission loop."""
        self.logger.info("Starting telemetry transmission")
        while self.running:
            try:
                # Send queued telemetry to Haven
                time.sleep(10)  # Example transmission interval
            except Exception as e:
                self.logger.error(f"Error in telemetry transmission: {e}")
                time.sleep(30)  # Back off on error
    
    def _command_polling_loop(self):
        """Command polling loop."""
        self.logger.info("Starting command polling")
        while self.running:
            try:
                # Poll for commands from Haven
                time.sleep(15)  # Example polling interval
            except Exception as e:
                self.logger.error(f"Error in command polling: {e}")
                time.sleep(60)  # Back off on error
    
    def _heartbeat_loop(self):
        """Heartbeat loop."""
        self.logger.info("Starting heartbeat")
        while self.running:
            try:
                # Send heartbeat to Haven
                time.sleep(300)  # Example heartbeat interval (5 minutes)
            except Exception as e:
                self.logger.error(f"Error in heartbeat: {e}")
                time.sleep(60)  # Back off on error
    
    def _peer_network_loop(self):
        """Peer network communication loop."""
        self.logger.info("Starting peer network")
        try:
            # Start peer network
            self.peer_network.start()
            
            # Process messages while running
            while self.running:
                try:
                    # Process peer messages
                    messages = self.peer_network.receive_messages()
                    for msg_type, msg_data in messages:
                        self._handle_peer_message(msg_type, msg_data)
                    
                    time.sleep(1)
                except Exception as e:
                    self.logger.error(f"Error processing peer messages: {e}")
                    time.sleep(10)  # Back off on error
        except Exception as e:
            self.logger.error(f"Error in peer network: {e}")
        finally:
            # Stop peer network
            if self.peer_network:
                self.peer_network.stop()
    
    def _handle_peer_message(self, msg_type: str, msg_data: Dict[str, Any]):
        """Handle messages from peer network."""
        self.logger.debug(f"Received peer message: {msg_type}")
        # Implementation would handle different message types
    
    def _health_monitoring_loop(self):
        """Health monitoring loop."""
        self.logger.info("Starting health monitoring")
        while self.running:
            try:
                # Check component health
                self.health_stats["last_self_check"] = time.time()
                
                # Sample memory usage
                process = None
                try:
                    import psutil
                    process = psutil.Process(os.getpid())
                    memory_info = process.memory_info()
                    self.health_stats["memory_usage"].append({
                        "timestamp": time.time(),
                        "rss": memory_info.rss,
                        "vms": memory_info.vms
                    })
                    
                    # Keep only recent samples (last 100)
                    if len(self.health_stats["memory_usage"]) > 100:
                        self.health_stats["memory_usage"] = self.health_stats["memory_usage"][-100:]
                except Exception as e:
                    self.logger.debug(f"Error sampling memory usage: {e}")
                
                # Sleep for a while
                time.sleep(300)  # 5 minutes
            except Exception as e:
                self.logger.error(f"Error in health monitoring: {e}")
                time.sleep(60)  # Back off on error
    
    def _queue_telemetry(self, event_type: str, data: Dict[str, Any]) -> None:
        """Queue telemetry for transmission to Haven."""
        try:
            telemetry = {
                "type": event_type,
                "timestamp": time.time(),
                "agent_id": self.agent_id,
                "data": data
            }
            
            self.telemetry_buffer.put(telemetry, block=False)
            self.health_stats["total_events_processed"] += 1
        except queue.Full:
            self.logger.warning("Telemetry buffer full, dropping event")
        except Exception as e:
            self.logger.error(f"Error queueing telemetry: {e}")
    
    def _save_secure_storage(self) -> None:
        """Save secure storage to disk."""
        storage_path = self.config.get("secure_storage_path")
        if not storage_path or not hasattr(self, 'secure_storage'):
            return
            
        try:
            # Encrypt and save
            data_json = json.dumps(self.secure_storage)
            encrypted_data = self.crypto.encrypt_data(data_json.encode())
            
            with open(storage_path, 'wb') as f:
                f.write(encrypted_data)
                
            self.logger.debug("Saved secure storage data")
        except Exception as e:
            self.logger.error(f"Error saving secure storage: {e}")


if __name__ == "__main__":
    # Parse command-line arguments
    import argparse
    parser = argparse.ArgumentParser(description="Omega Agent for Haven+Omega Cybersecurity Framework")
    parser.add_argument("--config", help="Path to configuration file", default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--debug", help="Enable debug logging", action="store_true")
    parser.add_argument("--license", help="Path to license key file")
    parser.add_argument("--mode", help="Operation mode (free, pro, legacy)", default="free", choices=["free", "pro", "legacy"])
    args = parser.parse_args()
    
    # Create and start agent
    try:
        agent = OmegaAgent(config_path=args.config)
        
        # Override config if debug mode specified
        if args.debug:
            agent.config["log_level"] = "DEBUG"
            agent.logger.setLevel(logging.DEBUG)
        
        # Override license path if specified
        if args.license:
            agent.config["license_path"] = args.license
            agent.license_status = agent._validate_license()
        
        # Override license mode if specified
        if args.mode:
            agent.config["license_mode"] = args.mode
            if args.mode != agent.license_status["license_mode"]:
                agent.license_status = agent._validate_license()
        
        agent.start()
        
        # Keep main thread alive
        while True:
            time.sleep(1)
            
    except KeyboardInterrupt:
        print("\nShutting down Omega Agent...")
        if 'agent' in locals():
            agent.stop()
        sys.exit(0)
    except Exception as e:
        print(f"Critical error: {e}")
        traceback.print_exc()
        sys.exit(1)