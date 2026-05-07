#!/usr/bin/env python3
# memory_scan.py - Memory Scanning Module for Haven + Omega Framework
# Part of the Unified AI Caviar-Powered Cybersecurity Platform
#
# Provides memory scanning capabilities to detect fileless malware,
# injected code, and suspicious memory patterns on endpoints.

import os
import sys
import time
import logging
import threading
import traceback
import tempfile
import hashlib
import random
import math
from typing import Dict, List, Any, Optional, Union, Tuple, Set

try:
    import psutil
    
    # Optional YARA support
    try:
        import yara
        HAVE_YARA = True
    except ImportError:
        HAVE_YARA = False
        
    # Platform-specific memory access
    if sys.platform == 'win32':
        try:
            import ctypes
            import ctypes.wintypes
            
            # Windows-specific access to process memory
            try:
                import win32process
                import win32con
                import win32security
                import win32api
                HAVE_WIN32 = True
            except ImportError:
                HAVE_WIN32 = False
        except ImportError:
            pass
    
except ImportError as e:
    raise ImportError(f"Required packages not installed: {e}. Run 'pip install psutil'")

# Import from flat structure
from shared_utils import SecureLogger

class MemoryScanner:
    """
    Memory Scanner for detecting malicious code and patterns in process memory.
    
    Provides capabilities for:
    - Scanning process memory for suspicious patterns
    - Detecting injected code and fileless malware
    - Memory dumping for forensic analysis
    - YARA rule matching against memory regions
    """
    
    def __init__(self, config: Dict[str, Any] = None, logger: Optional[logging.Logger] = None):
        """
        Initialize memory scanner.
        
        Args:
            config: Configuration parameters
            logger: Logger instance
        """
        self.config = config or {}
        
        # Set up logger
        self.logger = logger or logging.getLogger(__name__)
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)
        
        # Initialize YARA if available
        self.yara_rules = None
        if HAVE_YARA:
            yara_rules_path = self.config.get("yara_rules_path")
            if yara_rules_path and os.path.exists(yara_rules_path):
                try:
                    self.yara_rules = yara.compile(yara_rules_path)
                    self.logger.info(f"Loaded YARA rules from {yara_rules_path}")
                except Exception as e:
                    self.logger.error(f"Failed to load YARA rules: {e}")
        else:
            self.logger.warning("YARA not available. Memory scanning will be limited.")
        
        # Cache of already scanned processes to avoid redundancy
        self.scan_cache = {}
        self.max_cache_size = self.config.get("max_cache_size", 100)
        self.cache_ttl = self.config.get("cache_ttl", 3600)  # 1 hour TTL by default
        
        # Platform-specific settings
        self.system = sys.platform
        self.is_windows = self.system == 'win32'
        self.is_linux = self.system.startswith('linux')
        self.is_macos = self.system == 'darwin'
        
        # Configure memory scanning parameters
        self.scan_batch_size = self.config.get("scan_batch_size", 10)
        self.max_memory_size = self.config.get("max_memory_size", 1024 * 1024 * 100)  # Default 100MB max
        self.min_region_size = self.config.get("min_region_size", 4096)  # Default 4KB minimum
        self.process_timeout = self.config.get("process_timeout", 30)  # Default 30 seconds timeout
        
        # Performance monitoring
        self.performance_stats = {
            "scans_performed": 0,
            "processes_scanned": 0,
            "detections": 0,
            "errors": 0,
            "total_scan_time": 0,
            "avg_scan_time": 0,
            "last_scan_time": 0
        }
        
        # Process scanning logic
        self.suspicious_processes = self.config.get("suspicious_processes", [
            "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", 
            "rundll32.exe", "regsvr32.exe", "mshta.exe", "certutil.exe"
        ])
        
        # Thread pool for parallel scanning
        self.max_threads = min(self.config.get("max_threads", 4), (os.cpu_count() or 2))
        self.active_threads = 0
        self.thread_lock = threading.Lock()
        
        # ML-enabled detection
        self.ml_detection_enabled = self.config.get("ml_detection_enabled", False)
        if self.ml_detection_enabled:
            self._initialize_ml_model()
        
        self.logger.debug("Memory Scanner initialized")
    
    def _initialize_ml_model(self) -> bool:
        """Initialize ML detection model if enabled."""
        if not self.ml_detection_enabled:
            return False
            
        try:
            import numpy as np
            
            # Try to load model - different depending on configuration
            if self.config.get("use_quantized_model", False):
                # Use int8 quantized model for legacy systems
                try:
                    import onnxruntime as ort
                    model_path = self.config.get("quantized_model_path")
                    if model_path and os.path.exists(model_path):
                        session_options = ort.SessionOptions()
                        self.ml_model = ort.InferenceSession(model_path, session_options)
                        self.logger.info(f"Loaded quantized ML model from {model_path}")
                        return True
                except ImportError:
                    self.logger.warning("ONNX Runtime not available. ML detection disabled.")
            else:
                # Use full model for pro systems
                try:
                    import onnxruntime as ort
                    model_path = self.config.get("model_path")
                    if model_path and os.path.exists(model_path):
                        session_options = ort.SessionOptions()
                        self.ml_model = ort.InferenceSession(model_path, session_options)
                        self.logger.info(f"Loaded ML model from {model_path}")
                        return True
                except ImportError:
                    self.logger.warning("ONNX Runtime not available. ML detection disabled.")
        except ImportError:
            self.logger.warning("NumPy not available. ML detection disabled.")
        
        # If we get here, ML initialization failed
        self.ml_detection_enabled = False
        return False
    
    def health_check(self) -> Dict[str, Any]:
        """
        Perform self-diagnostic and return health status.
        
        Returns:
            Dictionary with health status information
        """
        status = {
            "healthy": True,
            "yara_available": HAVE_YARA,
            "win32_api_available": HAVE_WIN32 if self.is_windows else None,
            "memory_access_tested": False,
            "cache_entries": len(self.scan_cache),
            "performance_stats": self.performance_stats
        }
        
        # Test memory access on a safe process
        try:
            # Try to access memory of current process
            current_pid = os.getpid()
            test_process = psutil.Process(current_pid)
            
            # Just try to get memory maps
            test_process.memory_maps()
            status["memory_access_tested"] = True
        except Exception as e:
            status["healthy"] = False
            status["memory_access_error"] = str(e)
        
        return status
    
    def scan_process(self, pid: int) -> Dict[str, Any]:
        """
        Scan a process memory for suspicious patterns.
        
        Args:
            pid: Process ID to scan
        
        Returns:
            Dictionary with scan results
        """
        start_time = time.time()
        self.performance_stats["scans_performed"] += 1
        
        # Initialize result structure
        result = {
            "pid": pid,
            "timestamp": start_time,
            "suspicious": False,
            "confidence": 0.0,
            "detection_type": None,
            "details": {},
            "scan_complete": False,
            "recommended_action": None,
            "scan_error": None
        }
        
        try:
            # Check if process exists
            process = psutil.Process(pid)
            
            # Update result with basic process info
            result["process_name"] = process.name()
            result["cmdline"] = process.cmdline()
            result["username"] = process.username()
            result["create_time"] = process.create_time()
            
            # Check cache for recent scan results
            cache_key = f"{pid}_{process.create_time()}"
            if cache_key in self.scan_cache:
                cached_result = self.scan_cache[cache_key]
                # Check if cache is still valid
                if time.time() - cached_result["timestamp"] < self.cache_ttl:
                    # Update timestamp but keep other results
                    cached_result["timestamp"] = time.time()
                    # Update cache entry
                    self.scan_cache[cache_key] = cached_result
                    
                    self.logger.debug(f"Using cached scan result for PID {pid}")
                    return cached_result
            
            # First pass: quick checks that don't require full memory scan
            quick_result = self._quick_scan(process)
            if quick_result["suspicious"]:
                # Update with quick scan results
                result.update(quick_result)
                self.performance_stats["detections"] += 1
                
                # We still want to cache this result
                self._update_cache(cache_key, result)
                
                scan_duration = time.time() - start_time
                self._update_performance_stats(scan_duration)
                return result
            
            # Full memory scan
            full_result = self._full_scan(process)
            
            # Combine results
            result.update(full_result)
            result["scan_complete"] = True
            
            # Update the cache with new scan result
            if full_result["suspicious"]:
                self.performance_stats["detections"] += 1
                
            self._update_cache(cache_key, result)
            
        except psutil.NoSuchProcess:
            result["scan_error"] = "Process no longer exists"
            result["scan_complete"] = False
            self.performance_stats["errors"] += 1
        except psutil.AccessDenied:
            result["scan_error"] = "Access denied to process memory"
            result["scan_complete"] = False
            self.performance_stats["errors"] += 1
        except Exception as e:
            result["scan_error"] = str(e)
            result["scan_complete"] = False
            self.logger.error(f"Error scanning process {pid}: {e}")
            self.logger.debug(traceback.format_exc())
            self.performance_stats["errors"] += 1
        
        # Update performance stats
        scan_duration = time.time() - start_time
        self._update_performance_stats(scan_duration)
        
        return result
    
    def _update_performance_stats(self, scan_duration: float) -> None:
        """Update performance statistics after a scan."""
        self.performance_stats["total_scan_time"] += scan_duration
        self.performance_stats["last_scan_time"] = time.time()
        
        # Calculate new average
        self.performance_stats["avg_scan_time"] = (
            self.performance_stats["total_scan_time"] / 
            self.performance_stats["scans_performed"]
        )
    
    def _update_cache(self, cache_key: str, result: Dict[str, Any]) -> None:
        """Update the scan cache with a new result."""
        # Add to cache
        self.scan_cache[cache_key] = result
        
        # Clean up cache if it's getting too large
        if len(self.scan_cache) > self.max_cache_size:
            # Remove oldest entries
            oldest_keys = sorted(
                self.scan_cache.keys(), 
                key=lambda k: self.scan_cache[k]["timestamp"]
            )[:len(self.scan_cache) - self.max_cache_size]
            
            for key in oldest_keys:
                del self.scan_cache[key]
    
    def _quick_scan(self, process: psutil.Process) -> Dict[str, Any]:
        """
        Perform a quick scan of the process without full memory analysis.
        
        Args:
            process: Process to scan
        
        Returns:
            Dictionary with quick scan results
        """
        result = {
            "suspicious": False,
            "confidence": 0.0,
            "detection_type": None,
            "details": {}
        }
        
        try:
            # Get process information
            with process.oneshot():
                # Check for suspicious executable paths
                try:
                    exe = process.exe()
                    result["details"]["executable"] = exe
                    
                    # Check for temporary or unusual execution paths
                    if any(suspicious_path in exe.lower() for suspicious_path in 
                          [r'\temp', r'\tmp', r'\windows\fonts', r'\windows\debug']):
                        result["suspicious"] = True
                        result["confidence"] = 0.7
                        result["detection_type"] = "suspicious_path"
                        result["recommended_action"] = "kill_process"
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    pass
                
                # Check for suspicious command line arguments
                try:
                    cmdline = process.cmdline()
                    if cmdline:
                        cmdline_str = " ".join(cmdline)
                        
                        # Check for encoded commands or suspicious patterns
                        suspicious_patterns = [
                            "-enc ", "-encoded", "-e ", "IEX(", 
                            "Invoke-Expression", "frombase64string", "hidden",
                            "bypass", "downloadstring", "bitsadmin", "certutil -urlcache"
                        ]
                        
                        if any(pattern in cmdline_str.lower() for pattern in suspicious_patterns):
                            result["suspicious"] = True
                            result["confidence"] = 0.8
                            result["detection_type"] = "suspicious_cmdline"
                            result["recommended_action"] = "kill_process"
                            result["details"]["suspicious_cmdline"] = cmdline_str
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    pass
                
                # Check for unusual parent-child relationships
                try:
                    parent = process.parent()
                    if parent:
                        result["details"]["parent_process"] = {
                            "pid": parent.pid,
                            "name": parent.name()
                        }
                        
                        # Check for suspicious parent-child relationships
                        suspicious_relationships = [
                            ("chrome.exe", "powershell.exe"),
                            ("chrome.exe", "cmd.exe"),
                            ("excel.exe", "powershell.exe"),
                            ("word.exe", "cmd.exe"),
                            ("outlook.exe", "powershell.exe"),
                            ("explorer.exe", "rundll32.exe")
                        ]
                        
                        relationship = (parent.name().lower(), process.name().lower())
                        if relationship in suspicious_relationships:
                            result["suspicious"] = True
                            result["confidence"] = 0.75
                            result["detection_type"] = "suspicious_process_chain"
                            result["recommended_action"] = "collect_evidence"
                except (psutil.AccessDenied, psutil.ZombieProcess, psutil.NoSuchProcess):
                    pass
                
                # Check for unusual network connections
                try:
                    connections = process.connections()
                    if connections:
                        for conn in connections:
                            if conn.status == 'ESTABLISHED' and hasattr(conn, 'raddr') and conn.raddr:
                                result["details"].setdefault("connections", []).append({
                                    "local_addr": f"{conn.laddr.ip}:{conn.laddr.port}" if hasattr(conn.laddr, 'ip') else str(conn.laddr),
                                    "remote_addr": f"{conn.raddr.ip}:{conn.raddr.port}" if hasattr(conn.raddr, 'ip') else str(conn.raddr),
                                    "status": conn.status
                                })
                            
                                # Check for connections to unusual ports
                                if hasattr(conn.raddr, 'port'):
                                    unusual_ports = [4444, 8080, 1337, 6666, 31337]
                                    if conn.raddr.port in unusual_ports:
                                        result["suspicious"] = True
                                        result["confidence"] = 0.7
                                        result["detection_type"] = "suspicious_network_connection"
                                        result["recommended_action"] = "block_network"
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    pass
        
        except Exception as e:
            self.logger.debug(f"Error in quick scan of process {process.pid}: {e}")
        
        return result
    
    def _full_scan(self, process: psutil.Process) -> Dict[str, Any]:
        """
        Perform a full scan of process memory.
        
        Args:
            process: Process to scan
        
        Returns:
            Dictionary with scan results
        """
        result = {
            "suspicious": False,
            "confidence": 0.0,
            "detection_type": None,
            "details": {},
            "memory_regions_scanned": 0,
            "suspicious_regions": []
        }
        
        # Platform-specific memory scanning approach
        try:
            if self.is_windows:
                result.update(self._scan_windows_process(process))
            elif self.is_linux:
                result.update(self._scan_linux_process(process))
            elif self.is_macos:
                result.update(self._scan_macos_process(process))
            else:
                self.logger.warning(f"Unsupported platform: {self.system}")
        except Exception as e:
            self.logger.error(f"Error in full memory scan of process {process.pid}: {e}")
            self.logger.debug(traceback.format_exc())
        
        # Update process scan count
        self.performance_stats["processes_scanned"] += 1
        
        return result
    
    def _scan_windows_process(self, process: psutil.Process) -> Dict[str, Any]:
        """
        Scan a Windows process memory.
        
        Args:
            process: Process to scan
        
        Returns:
            Dictionary with scan results
        """
        result = {
            "suspicious": False,
            "confidence": 0.0,
            "detection_type": None,
            "details": {},
            "memory_regions_scanned": 0,
            "suspicious_regions": []
        }
        
        # Skip if we don't have YARA or Windows API access
        if not HAVE_YARA or not HAVE_WIN32:
            result["scan_error"] = "Missing required libraries for Windows memory scanning"
            return result
        
        try:
            # Get process handle with appropriate access rights
            handle = None
            try:
                handle = win32process.OpenProcess(
                    win32con.PROCESS_QUERY_INFORMATION | win32con.PROCESS_VM_READ,
                    False,
                    process.pid
                )
            except Exception as e:
                result["scan_error"] = f"Failed to open process: {e}"
                return result
            
            if not handle:
                result["scan_error"] = "Failed to get process handle"
                return result
            
            # Scan memory regions
            try:
                # Get memory regions
                regions = []
                address = 0
                
                # Use VirtualQueryEx to enumerate memory regions
                while True:
                    try:
                        memory_info = win32process.VirtualQueryEx(handle, address)
                        if not memory_info:
                            break
                            
                        # Get region information
                        base_address = memory_info[0]
                        region_size = memory_info[1]
                        protection = memory_info[2]
                        state = memory_info[3]
                        
                        # Only scan committed memory with read access
                        is_committed = (state & win32con.MEM_COMMIT) != 0
                        is_readable = (protection & win32con.PAGE_READONLY) != 0 or \
                                      (protection & win32con.PAGE_READWRITE) != 0 or \
                                      (protection & win32con.PAGE_EXECUTE_READ) != 0 or \
                                      (protection & win32con.PAGE_EXECUTE_READWRITE) != 0
                        
                        if is_committed and is_readable and region_size >= self.min_region_size:
                            # Limit the size for performance reasons
                            scan_size = min(region_size, self.max_memory_size)
                            
                            regions.append({
                                "base_address": base_address,
                                "size": scan_size,
                                "protection": protection
                            })
                        
                        # Move to next region
                        address = base_address + region_size
                        
                        # Safety limit on number of regions
                        if len(regions) > 1000:
                            break
                    except Exception as e:
                        # Move on to the next region
                        address += 4096  # Move by typical page size
                        if address > 0x7FFFFFFF0000:  # Basic upper limit for 64-bit
                            break
                
                # Log the number of regions to scan
                self.logger.debug(f"Found {len(regions)} memory regions to scan in process {process.pid}")
                
                # Scan each memory region
                regions_scanned = 0
                suspicious_regions = []
                
                # Randomly sample regions if there are too many
                if len(regions) > self.scan_batch_size:
                    regions = random.sample(regions, self.scan_batch_size)
                
                for region in regions:
                    try:
                        base_address = region["base_address"]
                        size = region["size"]
                        protection = region["protection"]
                        
                        # Read memory
                        memory_data = win32process.ReadProcessMemory(handle, base_address, size)
                        if not memory_data or len(memory_data) < 10:
                            continue
                        
                        # Apply detection methods
                        detections = self._apply_memory_detection(memory_data, base_address, protection)
                        
                        if detections["suspicious"]:
                            suspicious_regions.append({
                                "base_address": hex(base_address),
                                "size": size,
                                "protection": protection,
                                "detection_type": detections["detection_type"],
                                "confidence": detections["confidence"]
                            })
                            
                            # Set the overall result as suspicious
                            result["suspicious"] = True
                            result["confidence"] = max(result["confidence"], detections["confidence"])
                            result["detection_type"] = result["detection_type"] or detections["detection_type"]
                            
                            # Set recommended action based on confidence
                            if detections["confidence"] >= 0.9:
                                result["recommended_action"] = "kill_process"
                            elif detections["confidence"] >= 0.7:
                                result["recommended_action"] = "collect_evidence"
                            else:
                                result["recommended_action"] = "collect_evidence"
                        
                        regions_scanned += 1
                    except Exception as e:
                        self.logger.debug(f"Error scanning memory region at {hex(base_address)}: {e}")
                
                # Update results
                result["memory_regions_scanned"] = regions_scanned
                result["suspicious_regions"] = suspicious_regions
                result["details"]["regions_found"] = len(regions)
                
            finally:
                # Clean up
                if handle:
                    win32api.CloseHandle(handle)
        
        except Exception as e:
            self.logger.error(f"Error in Windows memory scan of process {process.pid}: {e}")
            self.logger.debug(traceback.format_exc())
            result["scan_error"] = str(e)
        
        return result
    
    def _scan_linux_process(self, process: psutil.Process) -> Dict[str, Any]:
        """
        Scan a Linux process memory.
        
        Args:
            process: Process to scan
        
        Returns:
            Dictionary with scan results
        """
        result = {
            "suspicious": False,
            "confidence": 0.0,
            "detection_type": None,
            "details": {},
            "memory_regions_scanned": 0,
            "suspicious_regions": []
        }
        
        # Skip if we don't have YARA
        if not HAVE_YARA:
            result["scan_error"] = "YARA not available for memory scanning"
            return result
        
        try:
            # Get memory maps
            maps = process.memory_maps(grouped=False)
            
            # Filter to relevant regions
            regions_to_scan = []
            for region in maps:
                path = region.path
                
                # Skip special and file-backed regions unless they're executable
                is_special = path.startswith('[')
                is_executable = 'x' in region.perms
                is_readable = 'r' in region.perms
                
                # Include if:
                # 1. It's readable and either executable or anonymous (not file-backed)
                # 2. It's not too small
                if is_readable and (is_executable or (not path or is_special)) and int(region.rss) >= 4:  # 4KB minimum
                    regions_to_scan.append(region)
            
            # Randomly sample regions if there are too many
            if len(regions_to_scan) > self.scan_batch_size:
                regions_to_scan = random.sample(regions_to_scan, self.scan_batch_size)
            
            # Log the number of regions to scan
            self.logger.debug(f"Found {len(regions_to_scan)} memory regions to scan in process {process.pid}")
            
            # Scan memory regions
            regions_scanned = 0
            suspicious_regions = []
            
            # Direct memory access via /proc
            maps_file = f"/proc/{process.pid}/maps"
            mem_file = f"/proc/{process.pid}/mem"
            
            if os.path.exists(maps_file) and os.path.exists(mem_file):
                try:
                    # Open memory file
                    with open(mem_file, 'rb') as mem_f:
                        for region in regions_to_scan:
                            try:
                                # Parse address range
                                addr_range = region.addr.split('-')
                                start_addr = int(addr_range[0], 16)
                                end_addr = int(addr_range[1], 16)
                                size = end_addr - start_addr
                                
                                # Skip if too large
                                if size > self.max_memory_size:
                                    continue
                                
                                # Read memory
                                mem_f.seek(start_addr)
                                memory_data = mem_f.read(size)
                                
                                if not memory_data or len(memory_data) < 10:
                                    continue
                                
                                # Apply detection methods
                                perms = 0
                                if 'r' in region.perms: perms |= 1
                                if 'w' in region.perms: perms |= 2
                                if 'x' in region.perms: perms |= 4
                                
                                detections = self._apply_memory_detection(memory_data, start_addr, perms)
                                
                                if detections["suspicious"]:
                                    suspicious_regions.append({
                                        "address_range": region.addr,
                                        "path": region.path,
                                        "permissions": region.perms,
                                        "detection_type": detections["detection_type"],
                                        "confidence": detections["confidence"]
                                    })
                                    
                                    # Set the overall result as suspicious
                                    result["suspicious"] = True
                                    result["confidence"] = max(result["confidence"], detections["confidence"])
                                    result["detection_type"] = result["detection_type"] or detections["detection_type"]
                                    
                                    # Set recommended action based on confidence
                                    if detections["confidence"] >= 0.9:
                                        result["recommended_action"] = "kill_process"
                                    elif detections["confidence"] >= 0.7:
                                        result["recommended_action"] = "collect_evidence"
                                    else:
                                        result["recommended_action"] = "collect_evidence"
                                
                                regions_scanned += 1
                            except Exception as e:
                                self.logger.debug(f"Error scanning memory region {region.addr}: {e}")
                except Exception as e:
                    self.logger.error(f"Error accessing process memory via /proc: {e}")
            
            # Update results
            result["memory_regions_scanned"] = regions_scanned
            result["suspicious_regions"] = suspicious_regions
            result["details"]["regions_found"] = len(regions_to_scan)
        
        except Exception as e:
            self.logger.error(f"Error in Linux memory scan of process {process.pid}: {e}")
            self.logger.debug(traceback.format_exc())
            result["scan_error"] = str(e)
        
        return result
    
    def _scan_macos_process(self, process: psutil.Process) -> Dict[str, Any]:
        """
        Scan a macOS process memory.
        
        Args:
            process: Process to scan
        
        Returns:
            Dictionary with scan results
        """
        # On macOS, we have limited memory inspection capabilities
        # This is a simplified version that uses memory mapping information
        result = {
            "suspicious": False,
            "confidence": 0.0,
            "detection_type": None,
            "details": {},
            "memory_regions_scanned": 0,
            "suspicious_regions": []
        }
        
        try:
            # Check suspicious patterns in process information
            # Similar to quick scan, but tailored for macOS
            with process.oneshot():
                # Get suspicious executable locations
                try:
                    exe = process.exe()
                    result["details"]["executable"] = exe
                    
                    # Check for suspicious paths
                    if any(suspicious_path in exe.lower() for suspicious_path in 
                          ['/tmp/', '/private/tmp', '/var/folders', '/dev/shm']):
                        result["suspicious"] = True
                        result["confidence"] = 0.7
                        result["detection_type"] = "suspicious_path"
                        result["recommended_action"] = "kill_process"
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    pass
                    
                # Check for suspicious parent relationships
                try:
                    parent = process.parent()
                    if parent:
                        result["details"]["parent_process"] = {
                            "pid": parent.pid,
                            "name": parent.name()
                        }
                        
                        # Check for suspicious parent-child relationships
                        suspicious_relationships = [
                            ("safari", "sh"),
                            ("firefox", "bash"),
                            ("chrome", "zsh"),
                            ("mail", "python"),
                            ("preview", "perl")
                        ]
                        
                        relationship = (parent.name().lower(), process.name().lower())
                        if relationship in suspicious_relationships:
                            result["suspicious"] = True
                            result["confidence"] = 0.75
                            result["detection_type"] = "suspicious_process_chain"
                            result["recommended_action"] = "collect_evidence"
                except (psutil.AccessDenied, psutil.ZombieProcess, psutil.NoSuchProcess):
                    pass
                
                # Look for suspicious command line arguments
                try:
                    cmdline = process.cmdline()
                    if cmdline:
                        cmdline_str = " ".join(cmdline)
                        
                        # Check for encoded commands or suspicious patterns
                        suspicious_patterns = [
                            "-enc ", "-encoded", "-e ", "eval(",
                            "exec(", "curl -s", "wget", "base64",
                            "ssh", "nc ", "netcat", "reverse shell"
                        ]
                        
                        if any(pattern in cmdline_str.lower() for pattern in suspicious_patterns):
                            result["suspicious"] = True
                            result["confidence"] = 0.8
                            result["detection_type"] = "suspicious_cmdline"
                            result["recommended_action"] = "kill_process"
                            result["details"]["suspicious_cmdline"] = cmdline_str
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    pass
                
                # Check for unusual network connections
                try:
                    connections = process.connections()
                    if connections:
                        for conn in connections:
                            if conn.status == 'ESTABLISHED' and hasattr(conn, 'raddr') and conn.raddr:
                                result["details"].setdefault("connections", []).append({
                                    "local_addr": f"{conn.laddr.ip}:{conn.laddr.port}" if hasattr(conn.laddr, 'ip') else str(conn.laddr),
                                    "remote_addr": f"{conn.raddr.ip}:{conn.raddr.port}" if hasattr(conn.raddr, 'ip') else str(conn.raddr),
                                    "status": conn.status
                                })
                                
                                # Check for connections to unusual ports
                                if hasattr(conn.raddr, 'port'):
                                    unusual_ports = [4444, 8080, 1337, 6666, 31337]
                                    if conn.raddr.port in unusual_ports:
                                        result["suspicious"] = True
                                        result["confidence"] = 0.7
                                        result["detection_type"] = "suspicious_network_connection"
                                        result["recommended_action"] = "block_network"
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    pass
            
            # Currently, on macOS we don't do direct memory scanning due to SIP restrictions
            result["details"]["note"] = "Limited memory scanning on macOS due to platform restrictions"
            
        except Exception as e:
            self.logger.error(f"Error in macOS scan of process {process.pid}: {e}")
            self.logger.debug(traceback.format_exc())
            result["scan_error"] = str(e)
        
        return result
    
    def _apply_memory_detection(self, memory_data: bytes, base_address: int, 
                               protection: int) -> Dict[str, Any]:
        """
        Apply various detection methods to memory data.
        
        Args:
            memory_data: Memory data to analyze
            base_address: Base address of the memory region
            protection: Memory protection flags
        
        Returns:
            Dictionary with detection results
        """
        result = {
            "suspicious": False,
            "confidence": 0.0,
            "detection_type": None,
            "indicators": []
        }
        
        # Skip if data is too small
        if len(memory_data) < 10:
            return result
        
        # 1. Apply YARA rules if available
        if self.yara_rules:
            try:
                matches = self.yara_rules.match(data=memory_data)
                if matches:
                    # Get the highest severity match
                    highest_severity = 0
                    match_info = []
                    
                    for match in matches:
                        # Extract metadata
                        severity = match.meta.get("severity", 0) if hasattr(match, "meta") else 0
                        highest_severity = max(highest_severity, severity)
                        
                        match_info.append({
                            "rule": match.rule,
                            "severity": severity,
                            "tags": match.tags if hasattr(match, "tags") else []
                        })
                    
                    # Map severity to confidence
                    # Assume severity is 0-5 scale
                    confidence = min(1.0, highest_severity / 5.0 + 0.5)
                    
                    result["suspicious"] = True
                    result["confidence"] = confidence
                    result["detection_type"] = "yara_match"
                    result["indicators"].append({
                        "type": "yara_match", 
                        "matches": match_info
                    })
                    
                    return result  # Early return on YARA match
            except Exception as e:
                self.logger.debug(f"YARA matching error: {e}")
        
        # 2. Apply ML detection if enabled
        if self.ml_detection_enabled and hasattr(self, 'ml_model'):
            try:
                # Extract features for ML detection
                features = self._extract_ml_features(memory_data, protection)
                
                # Run inference
                if features:
                    import numpy as np
                    
                    # Convert to numpy array
                    feature_array = np.array([features], dtype=np.float32)
                    
                    # Run model
                    inputs = {
                        self.ml_model.get_inputs()[0].name: feature_array
                    }
                    
                    # Get prediction
                    outputs = self.ml_model.run(None, inputs)
                    score = outputs[0][0][0]  # Malicious score
                    
                    # Convert to confidence value
                    confidence = float(score)
                    
                    if confidence > 0.6:  # Threshold for reporting
                        result["suspicious"] = True
                        result["confidence"] = confidence
                        result["detection_type"] = "ml_detection"
                        result["indicators"].append({
                            "type": "ml_detection",
                            "score": confidence
                        })
                        
                        return result  # Early return on ML detection
            except Exception as e:
                self.logger.debug(f"ML detection error: {e}")
        
        # 3. Shellcode detection
        # Look for typical shellcode patterns
        shellcode_patterns = [
            b"\xfc\xe8\x82\x00\x00\x00\x60\x89",  # Metasploit shellcode
            b"\x31\xc0\x50\x68\x2f\x2f\x73\x68",  # /bin/sh shellcode
            b"\xb8\x2a\x00\x00\x00\x5f\xe8",      # Common assembly pattern
            b"\x90\x90\x90\x90\x90\x90"           # NOP sled (6+ in a row)
        ]
        
        for pattern in shellcode_patterns:
            if pattern in memory_data:
                result["suspicious"] = True
                result["confidence"] = 0.85
                result["detection_type"] = "shellcode_pattern"
                result["indicators"].append({
                    "type": "shellcode", 
                    "pattern": pattern.hex()
                })
                return result  # Early return on shellcode match
        
        # 4. PE/ELF header detection in non-image memory
        # Look for PE headers in unexpected locations
        if b"MZ" in memory_data[:10] and b"PE\x00\x00" in memory_data[:200]:
            # This looks like a PE header
            # Check if the protection flags allow execution
            is_executable = (protection & 4) != 0  # Windows PAGE_EXECUTE or Linux 'x'
            
            if is_executable:
                result["suspicious"] = True
                result["confidence"] = 0.8
                result["detection_type"] = "pe_header_in_executable_memory"
                result["indicators"].append({
                    "type": "pe_header", 
                    "address": hex(base_address)
                })
                return result
        
        # Look for ELF headers
        if memory_data[:4] == b"\x7fELF":
            # This looks like an ELF header
            result["suspicious"] = True
            result["confidence"] = 0.8
            result["detection_type"] = "elf_header_in_memory"
            result["indicators"].append({
                "type": "elf_header", 
                "address": hex(base_address)
            })
            return result
        
        # 5. Check for encoded/encrypted data
        # High entropy can indicate encryption/encoding
        if len(memory_data) > 1000:
            entropy = self._calculate_entropy(memory_data[:1000])
            if entropy > 7.8:  # Very high entropy
                # Only flag as suspicious if region is executable
                is_executable = (protection & 4) != 0  # Windows PAGE_EXECUTE or Linux 'x'
                if is_executable:
                    result["suspicious"] = True
                    result["confidence"] = 0.6
                    result["detection_type"] = "high_entropy_executable_memory"
                    result["indicators"].append({
                        "type": "high_entropy", 
                        "value": entropy, 
                        "address": hex(base_address)
                    })
        
        # 6. Check for strings indicative of exploitation
        suspicious_strings = [
            b"powershell",
            b"cmd.exe",
            b"rundll32",
            b"CreateRemoteThread",
            b"VirtualAlloc",
            b"HeapCreate",
            b"WinExec",
            b"CreateProcess",
            b"ShellExecute",
            b"eval(",
            b"meterpreter",
            b"beacon",
            b"reverse_shell",
            b"exec(",
            b"system("
        ]
        
        found_strings = []
        for pattern in suspicious_strings:
            if pattern in memory_data:
                found_strings.append(pattern.decode('latin-1'))
        
        if found_strings:
            result["suspicious"] = True
            result["confidence"] = 0.7
            result["detection_type"] = "suspicious_strings"
            result["indicators"].append({
                "type": "strings", 
                "found": found_strings
            })
        
        return result
    
    def _extract_ml_features(self, memory_data: bytes, protection: int) -> List[float]:
        """
        Extract features for ML-based detection.
        
        Args:
            memory_data: Memory data to analyze
            protection: Memory protection flags
        
        Returns:
            List of normalized features
        """
        try:
            # This is a simplified feature extraction
            # In a real implementation, this would be more sophisticated
            
            # Calculate basic statistics
            if len(memory_data) < 100:
                return None
                
            # Calculate entropy
            entropy = self._calculate_entropy(memory_data[:1000] if len(memory_data) > 1000 else memory_data)
            
            # Calculate byte frequency distribution
            byte_counts = [0] * 256
            for b in memory_data[:1000]:
                byte_counts[b] += 1
            
            # Normalize byte counts
            total_bytes = min(len(memory_data), 1000)
            byte_freqs = [count / total_bytes for count in byte_counts]
            
            # Calculate some statistical features
            avg_byte = sum(i * count for i, count in enumerate(byte_counts)) / total_bytes
            std_dev = math.sqrt(sum((i - avg_byte) ** 2 * count for i, count in enumerate(byte_counts)) / total_bytes)
            
            # Count executable instructions (simplified)
            exec_count = 0
            if protection & 4:  # Executable
                # This is a very simplified heuristic
                # Common x86/x64 instruction opcodes
                common_opcodes = [0x31, 0x33, 0x39, 0x3B, 0x40, 0x41, 0x48, 0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5D, 0x5E, 0x5F, 0x68, 0x83, 0x89, 0x8B, 0x90, 0xC3, 0xE8, 0xE9, 0xEB, 0xFF]
                for b in memory_data[:1000]:
                    if b in common_opcodes:
                        exec_count += 1
            
            # Features array (simplified)
            features = [
                entropy,  # Entropy
                avg_byte / 255.0,  # Normalized average byte value
                std_dev / 128.0,  # Normalized standard deviation
                exec_count / 1000.0,  # Normalized executable instruction count
                byte_freqs[0],  # NULL byte frequency
                sum(byte_freqs[32:127]) / 96.0,  # Printable ASCII frequency
                sum(byte_freqs[128:256]) / 128.0,  # High ASCII frequency
                protection & 1,  # Read permission
                (protection & 2) >> 1,  # Write permission
                (protection & 4) >> 2,  # Execute permission
            ]
            
            return features
            
        except Exception as e:
            self.logger.debug(f"Feature extraction error: {e}")
            return None
    
    def _calculate_entropy(self, data: bytes) -> float:
        """
        Calculate Shannon entropy of data.
        
        Args:
            data: Bytes to calculate entropy on
        
        Returns:
            Entropy value (0-8)
        """
        if not data:
            return 0
            
        entropy = 0
        for byte_value in range(256):
            p_x = data.count(byte_value) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log(p_x, 2)
        
        return entropy
        
    def dump_process_memory(self, pid: int) -> Optional[Dict[str, Any]]:
        """
        Dump process memory for forensic analysis.
        
        Args:
            pid: Process ID to dump
        
        Returns:
            Dictionary with dump information, or None on failure
        """
        try:
            process = psutil.Process(pid)
            
            # Create temporary directory for memory dumps
            dump_dir = tempfile.mkdtemp(prefix="omega_memdump_")
            
            result = {
                "pid": pid,
                "process_name": process.name(),
                "timestamp": time.time(),
                "dump_path": dump_dir,
                "memory_regions": [],
                "process_info": {
                    "exe": process.exe(),
                    "cmdline": process.cmdline(),
                    "username": process.username(),
                    "create_time": process.create_time()
                }
            }
            
            # Platform-specific dumping
            if self.is_windows:
                # On Windows, we can use a single dump file with MiniDumpWriteDump
                if HAVE_WIN32:
                    dump_file = os.path.join(dump_dir, f"process_{pid}.dmp")
                    
                    try:
                        # Create dump file
                        with open(dump_file, 'wb') as f:
                            # Get process handle
                            handle = win32process.OpenProcess(
                                win32con.PROCESS_QUERY_INFORMATION | win32con.PROCESS_VM_READ,
                                False,
                                pid
                            )
                            
                            # Create minidump
                            # This would normally use the MiniDumpWriteDump function
                            # from DbgHelp.dll, but for simplicity, we'll use a placeholder
                            f.write(b"MEMORY_DUMP_PLACEHOLDER")
                            
                            # Close handle
                            win32api.CloseHandle(handle)
                        
                        result["memory_regions"].append({
                            "path": dump_file,
                            "size": os.path.getsize(dump_file),
                            "type": "full_dump"
                        })
                    except Exception as e:
                        self.logger.error(f"Error creating Windows memory dump: {e}")
            else:
                # On Linux/macOS, dump individual memory regions
                try:
                    # Get memory maps
                    maps = process.memory_maps(grouped=False)
                    
                    # Create a dump file for each region
                    for i, region in enumerate(maps):
                        # Only dump readable regions
                        if 'r' not in region.perms:
                            continue
                            
                        # Parse address range
                        addr_range = region.addr.split('-')
                        start_addr = int(addr_range[0], 16)
                        end_addr = int(addr_range[1], 16)
                        size = end_addr - start_addr
                        
                        # Skip if too large
                        if size > 100 * 1024 * 1024:  # Skip > 100MB regions
                            continue
                            
                        # Generate filename
                        region_file = os.path.join(
                            dump_dir, 
                            f"region_{i}_{addr_range[0]}_{addr_range[1]}.bin"
                        )
                        
                        # On Linux, try to read /proc/pid/mem
                        if self.is_linux and os.path.exists(f"/proc/{pid}/mem"):
                            try:
                                # Open memory file
                                with open(f"/proc/{pid}/mem", 'rb') as mem_f, open(region_file, 'wb') as out_f:
                                    # Seek to region start
                                    mem_f.seek(start_addr)
                                    
                                    # Read and write region data
                                    region_data = mem_f.read(size)
                                    out_f.write(region_data)
                                    
                                    result["memory_regions"].append({
                                        "path": region_file,
                                        "address": region.addr,
                                        "permissions": region.perms,
                                        "offset": region.offset,
                                        "device": region.device,
                                        "inode": region.inode,
                                        "path_info": region.path,
                                        "size": len(region_data)
                                    })
                            except Exception as e:
                                self.logger.debug(f"Error dumping memory region {region.addr}: {e}")
                
                except Exception as e:
                    self.logger.error(f"Error dumping process memory: {e}")
            
            # Create a metadata file
            metadata_file = os.path.join(dump_dir, "metadata.json")
            with open(metadata_file, 'w') as f:
                import json
                json.dump(result, f, indent=2, default=str)
            
            return result
        
        except Exception as e:
            self.logger.error(f"Error dumping process {pid} memory: {e}")
            return None

# Standalone test function
if __name__ == "__main__":
    # Set up logging
    logging.basicConfig(level=logging.DEBUG)
    logger = logging.getLogger("MemoryScanTest")
    
    # Parse command line arguments
    import argparse
    parser = argparse.ArgumentParser(description="Memory Scanner Testing")
    parser.add_argument("--pid", type=int, help="Process ID to scan")
    parser.add_argument("--dump", action="store_true", help="Dump process memory")
    parser.add_argument("--yara", help="Path to YARA rules file")
    args = parser.parse_args()
    
    # Create scanner instance
    config = {
        "yara_rules_path": args.yara if args.yara else None,
        "scan_batch_size": 5,
        "max_memory_size": 10 * 1024 * 1024  # 10MB for testing
    }
    scanner = MemoryScanner(config, logger=logger)
    
    if args.pid:
        # Test process scanning
        logger.info(f"Scanning process {args.pid}")
        result = scanner.scan_process(args.pid)
        
        # Print results
        logger.info(f"Scan complete - Suspicious: {result['suspicious']}")
        if result['suspicious']:
            logger.info(f"Detection type: {result['detection_type']}")
            logger.info(f"Confidence: {result['confidence']}")
            logger.info(f"Recommended action: {result['recommended_action']}")
        
        # Dump memory if requested
        if args.dump:
            logger.info(f"Dumping process {args.pid} memory")
            dump_result = scanner.dump_process_memory(args.pid)
            if dump_result:
                logger.info(f"Memory dumped to: {dump_result['dump_path']}")
                logger.info(f"Dumped {len(dump_result['memory_regions'])} memory regions")
    else:
        # No PID specified, run health check
        logger.info("Running memory scanner health check")
        health = scanner.health_check()
        
        logger.info(f"Scanner health: {'Healthy' if health['healthy'] else 'Unhealthy'}")
        logger.info(f"YARA available: {health['yara_available']}")
        
        if not health['healthy']:
            logger.error(f"Health check error: {health.get('memory_access_error', 'Unknown error')}")