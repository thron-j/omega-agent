
#!/usr/bin/env python3
# recon_module.py - System Reconnaissance Module for Haven + Omega Framework
# Part of the Unified AI Caviar-Powered Cybersecurity Platform
#
# Collects comprehensive system and network telemetry for threat detection
# and baseline profiling. Provides configurable and efficient data collection
# that's cross-platform and minimizes resource impact.

import os
import sys
import time
import json
import socket
import logging
import platform
import subprocess
import ipaddress
import threading
import traceback
from typing import Dict, List, Any, Optional, Union, Tuple, Set
from datetime import datetime
from collections import defaultdict

try:
    # Core system information libraries
    import psutil
    
    # Optional libraries
    try:
        import netifaces
        HAVE_NETIFACES = True
    except ImportError:
        HAVE_NETIFACES = False
    
    try:
        import wmi
        HAVE_WMI = True
    except ImportError:
        HAVE_WMI = False
    
    try:
        import winreg
        HAVE_WINREG = True
    except ImportError:
        try:
            import _winreg as winreg
            HAVE_WINREG = True
        except ImportError:
            HAVE_WINREG = False
    
except ImportError as e:
    raise ImportError(f"Required packages not installed: {e}. Run 'pip install psutil'")

from utils.logger import SecureLogger
from utils.constants import RECON_VERSION

class ReconModule:
    """
    System Reconnaissance Module for collecting detailed telemetry data.
    
    Provides comprehensive system information collection with:
    - Configurable data collection (include/exclude components)
    - Cross-platform support (Windows, Linux, macOS)
    - Efficient resource usage with rate limiting
    - Caching to reduce system impact
    - Secure handling of sensitive information
    """
    
    # Default collection settings
    DEFAULT_CONFIG = {
        "collect_processes": True,
        "collect_users": True,
        "collect_network": True,
        "collect_arp": True,
        "collect_dns": True,
        "collect_system_info": True,
        "collect_installed_software": True,
        "collect_services": True,
        "collect_startup_items": True,
        "collect_scheduled_tasks": True,
        "collect_file_mounts": True,
        "collect_loaded_modules": True,
        "collect_event_logs": False,  # Disabled by default (high volume)
        "collect_registry": False,    # Disabled by default (high volume)
        
        # Collection limits
        "max_processes": 500,         # Maximum number of processes to collect
        "max_connections": 200,       # Maximum number of network connections
        "max_users": 50,              # Maximum number of users
        "max_logs": 100,              # Maximum number of event logs
        "max_software": 500,          # Maximum number of software entries
        
        # Caching settings
        "cache_ttl": 300,             # Cache lifetime in seconds
        "cache_system_info": 3600,    # System info changes less frequently
        
        # Performance settings
        "low_impact_mode": False,     # Reduces collection detail when True
        "timeout": 30,                # Timeout for commands in seconds
        "command_throttle": 0.5,      # Seconds between commands
    }
    
    def __init__(self, config: Dict[str, Any] = None, logger: Optional[SecureLogger] = None):
        """
        Initialize the reconnaissance module.
        
        Args:
            config: Configuration dictionary (overrides defaults)
            logger: Logger instance
        """
        # Initialize configuration
        self.config = self.DEFAULT_CONFIG.copy()
        if config:
            self.config.update(config)
        
        # Set up logger
        self.logger = logger or logging.getLogger(__name__)
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)
        
        # System information
        self.system = platform.system()
        self.machine = platform.machine()
        self.is_windows = self.system == "Windows"
        self.is_linux = self.system == "Linux"
        self.is_macos = self.system == "Darwin"
        
        # Initialize WMI for Windows
        self.wmi_client = None
        if self.is_windows and HAVE_WMI:
            try:
                self.wmi_client = wmi.WMI(timeout=10)
                self.logger.debug("WMI client initialized")
            except Exception as e:
                self.logger.warning(f"Failed to initialize WMI: {e}")
        
        # Initialize cache
        self.cache = {}
        self.cache_times = {}
        
        # Initialize performance tracking
        self.last_collection_time = 0
        self.last_collection_duration = 0
        
        # For tracking interface changes
        self._last_interfaces = None
        
        self.logger.debug(f"ReconModule initialized ({self.system}, {self.machine})")
    
    def collect_host_data(self, force_refresh: bool = False) -> Dict[str, Any]:
        """
        Collect comprehensive host telemetry data based on configuration.
        
        Args:
            force_refresh: If True, ignore cache and collect fresh data
        
        Returns:
            Dictionary containing collected telemetry data
        """
        start_time = time.time()
        self.logger.debug("Starting host data collection")
        
        # Initialize data structure
        telemetry = {
            "timestamp": time.time(),
            "hostname": socket.gethostname(),
            "platform": self.system,
            "architecture": self.machine,
            "collection_version": RECON_VERSION,
        }
        
        # Track collection times for performance monitoring
        component_times = {}
        
        # System Information
        if self.config.get("collect_system_info"):
            t0 = time.time()
            try:
                telemetry["system_info"] = self._get_system_info(force_refresh)
            except Exception as e:
                self.logger.error(f"Error collecting system info: {e}")
                telemetry["system_info"] = {"error": str(e)}
            component_times["system_info"] = time.time() - t0
        
        # Process Information
        if self.config.get("collect_processes"):
            t0 = time.time()
            try:
                telemetry["processes"] = self._get_processes()
            except Exception as e:
                self.logger.error(f"Error collecting processes: {e}")
                telemetry["processes"] = {"error": str(e)}
            component_times["processes"] = time.time() - t0
        
        # User Information
        if self.config.get("collect_users"):
            t0 = time.time()
            try:
                telemetry["users"] = self._get_users()
            except Exception as e:
                self.logger.error(f"Error collecting users: {e}")
                telemetry["users"] = {"error": str(e)}
            component_times["users"] = time.time() - t0
        
        # Network Information
        if self.config.get("collect_network"):
            t0 = time.time()
            try:
                telemetry["network"] = self._get_network_info()
            except Exception as e:
                self.logger.error(f"Error collecting network info: {e}")
                telemetry["network"] = {"error": str(e)}
            component_times["network"] = time.time() - t0
        
        # ARP Table
        if self.config.get("collect_arp"):
            t0 = time.time()
            try:
                telemetry["arp_table"] = self._get_arp_table()
            except Exception as e:
                self.logger.error(f"Error collecting ARP table: {e}")
                telemetry["arp_table"] = {"error": str(e)}
            component_times["arp_table"] = time.time() - t0
        
        # DNS Cache
        if self.config.get("collect_dns"):
            t0 = time.time()
            try:
                telemetry["dns_cache"] = self._get_dns_cache()
            except Exception as e:
                self.logger.error(f"Error collecting DNS cache: {e}")
                telemetry["dns_cache"] = {"error": str(e)}
            component_times["dns_cache"] = time.time() - t0
        
        # Installed Software
        if self.config.get("collect_installed_software"):
            t0 = time.time()
            try:
                telemetry["installed_software"] = self._get_installed_software()
            except Exception as e:
                self.logger.error(f"Error collecting installed software: {e}")
                telemetry["installed_software"] = {"error": str(e)}
            component_times["installed_software"] = time.time() - t0
        
        # Services
        if self.config.get("collect_services"):
            t0 = time.time()
            try:
                telemetry["services"] = self._get_services()
            except Exception as e:
                self.logger.error(f"Error collecting services: {e}")
                telemetry["services"] = {"error": str(e)}
            component_times["services"] = time.time() - t0
        
        # Startup Items
        if self.config.get("collect_startup_items"):
            t0 = time.time()
            try:
                telemetry["startup_items"] = self._get_startup_items()
            except Exception as e:
                self.logger.error(f"Error collecting startup items: {e}")
                telemetry["startup_items"] = {"error": str(e)}
            component_times["startup_items"] = time.time() - t0
        
        # Scheduled Tasks
        if self.config.get("collect_scheduled_tasks"):
            t0 = time.time()
            try:
                telemetry["scheduled_tasks"] = self._get_scheduled_tasks()
            except Exception as e:
                self.logger.error(f"Error collecting scheduled tasks: {e}")
                telemetry["scheduled_tasks"] = {"error": str(e)}
            component_times["scheduled_tasks"] = time.time() - t0
        
        # File Mounts
        if self.config.get("collect_file_mounts"):
            t0 = time.time()
            try:
                telemetry["file_mounts"] = self._get_file_mounts()
            except Exception as e:
                self.logger.error(f"Error collecting file mounts: {e}")
                telemetry["file_mounts"] = {"error": str(e)}
            component_times["file_mounts"] = time.time() - t0
        
        # Loaded Modules/Drivers
        if self.config.get("collect_loaded_modules"):
            t0 = time.time()
            try:
                telemetry["loaded_modules"] = self._get_loaded_modules()
            except Exception as e:
                self.logger.error(f"Error collecting loaded modules: {e}")
                telemetry["loaded_modules"] = {"error": str(e)}
            component_times["loaded_modules"] = time.time() - t0
        
        # Registry (Windows only)
        if self.is_windows and self.config.get("collect_registry") and HAVE_WINREG:
            t0 = time.time()
            try:
                telemetry["registry"] = self._get_registry_keys()
            except Exception as e:
                self.logger.error(f"Error collecting registry keys: {e}")
                telemetry["registry"] = {"error": str(e)}
            component_times["registry"] = time.time() - t0
        
        # Event Logs
        if self.config.get("collect_event_logs"):
            t0 = time.time()
            try:
                telemetry["event_logs"] = self._get_event_logs()
            except Exception as e:
                self.logger.error(f"Error collecting event logs: {e}")
                telemetry["event_logs"] = {"error": str(e)}
            component_times["event_logs"] = time.time() - t0
        
        # Add performance metrics
        end_time = time.time()
        duration = end_time - start_time
        
        telemetry["_meta"] = {
            "collection_time": duration,
            "component_times": component_times,
            "cached_components": []
        }
        
        # Update performance tracking
        self.last_collection_time = end_time
        self.last_collection_duration = duration
        
        self.logger.debug(f"Completed host data collection in {duration:.2f} seconds")
        
        return telemetry
    
    def get_local_ip(self) -> str:
        """
        Get the primary local IP address of the system.
        
        Returns:
            String containing the primary IP address
        """
        try:
            # This doesn't actually connect, just creates a socket
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))  # Google DNS IP - doesn't actually connect
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception as e:
            self.logger.warning(f"Error determining local IP: {e}")
            
            # Fallback method
            try:
                hostname = socket.gethostname()
                ip = socket.gethostbyname(hostname)
                return ip
            except Exception as e2:
                self.logger.error(f"Failed to determine local IP: {e2}")
                return "127.0.0.1"  # Final fallback
    
    def get_primary_interface(self) -> Optional[str]:
        """
        Get the name of the primary network interface.
        
        Returns:
            Interface name or None if not determinable
        """
        # Try to identify primary interface
        try:
            # Get primary IP first
            primary_ip = self.get_local_ip()
            
            # Match to interface
            for interface, addresses in psutil.net_if_addrs().items():
                for addr in addresses:
                    if addr.family == socket.AF_INET and addr.address == primary_ip:
                        return interface
            
            # Fallback to first active interface with IPv4
            for interface, addresses in psutil.net_if_addrs().items():
                for addr in addresses:
                    if addr.family == socket.AF_INET and addr.address != "127.0.0.1":
                        return interface
            
            return None
        except Exception as e:
            self.logger.error(f"Error determining primary interface: {e}")
            return None
    
    def detect_network_changes(self) -> Dict[str, Any]:
        """
        Detect changes in network configuration since last check.
        
        Returns:
            Dictionary containing detected changes
        """
        changes = {
            "detected": False,
            "new_interfaces": [],
            "removed_interfaces": [],
            "changed_interfaces": [],
            "new_connections": []
        }
        
        try:
            # Get current interfaces
            current_interfaces = self._get_interface_details()
            
            # Compare with last known state
            if self._last_interfaces:
                # Check for new or removed interfaces
                current_keys = set(current_interfaces.keys())
                previous_keys = set(self._last_interfaces.keys())
                
                # New interfaces
                new_interfaces = current_keys - previous_keys
                if new_interfaces:
                    changes["new_interfaces"] = list(new_interfaces)
                    changes["detected"] = True
                
                # Removed interfaces
                removed_interfaces = previous_keys - current_keys
                if removed_interfaces:
                    changes["removed_interfaces"] = list(removed_interfaces)
                    changes["detected"] = True
                
                # Check for changes in existing interfaces
                for name in current_keys.intersection(previous_keys):
                    current = current_interfaces[name]
                    previous = self._last_interfaces[name]
                    
                    # Check for IP or status changes
                    if (current.get("addresses") != previous.get("addresses") or
                            current.get("status") != previous.get("status")):
                        changes["changed_interfaces"].append({
                            "name": name,
                            "previous": previous,
                            "current": current
                        })
                        changes["detected"] = True
            
            # Look for new connections
            current_connections = self._get_active_connections()
            
            # Store current state for next comparison
            self._last_interfaces = current_interfaces
            
            # Add time of detection
            changes["timestamp"] = time.time()
            
        except Exception as e:
            self.logger.error(f"Error detecting network changes: {e}")
            changes["error"] = str(e)
        
        return changes
    
    def _check_cache(self, key: str, ttl: Optional[int] = None) -> Tuple[bool, Any]:
        """
        Check if data exists in cache and is still valid.
        
        Args:
            key: Cache key
            ttl: Time-to-live in seconds, or None to use default
        
        Returns:
            Tuple of (is_valid, cached_data)
        """
        default_ttl = self.config.get("cache_ttl", 300)
        cache_ttl = ttl if ttl is not None else default_ttl
        
        if key in self.cache and key in self.cache_times:
            cache_age = time.time() - self.cache_times[key]
            if cache_age < cache_ttl:
                return True, self.cache[key]
        
        return False, None
    
    def _update_cache(self, key: str, data: Any) -> None:
        """
        Update the cache with new data.
        
        Args:
            key: Cache key
            data: Data to cache
        """
        self.cache[key] = data
        self.cache_times[key] = time.time()
    
    def _get_registry_keys(self) -> Dict[str, Any]:
        """
        Get selected Windows registry keys (Windows only).
        
        Returns:
            Dictionary containing registry information
        """
        registry_info = {}
        
        if not self.is_windows or not HAVE_WINREG:
            return registry_info
        
        try:
            # Define important registry keys to collect
            keys_to_check = [
                # Services and drivers
                (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services", "services"),
                
                # Startup locations
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "run"),
                (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "run_user"),
                
                # Important security keys
                (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\SecurityProviders", "security_providers"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "system_policies"),
                
                # Network configuration
                (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "tcpip_params"),
                
                # Installed software
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "installed_software")
            ]
            
            # Process each key
            for hkey, key_path, key_name in keys_to_check:
                try:
                    values = {}
                    
                    with winreg.OpenKey(hkey, key_path) as key:
                        # Get values
                        try:
                            i = 0
                            while True:
                                name, value, type_id = winreg.EnumValue(key, i)
                                # Skip binary values (too large and not useful as plain text)
                                if type_id != winreg.REG_BINARY:
                                    values[name] = value
                                i += 1
                        except OSError:
                            # No more values
                            pass
                        
                        # Get subkeys
                        subkeys = []
                        try:
                            i = 0
                            while True:
                                subkey_name = winreg.EnumKey(key, i)
                                subkeys.append(subkey_name)
                                i += 1
                        except OSError:
                            # No more subkeys
                            pass
                        
                        # Add to registry info
                        registry_info[key_name] = {
                            "path": key_path,
                            "values": values,
                            "subkeys": subkeys
                        }
                        
                except Exception as e:
                    self.logger.debug(f"Error accessing registry key {key_path}: {e}")
        
        except Exception as e:
            self.logger.error(f"Error collecting registry keys: {e}")
        
        return registry_info
    
    def _get_event_logs(self) -> List[Dict[str, Any]]:
        """
        Get recent event logs.
        
        Returns:
            List of event log entries
        """
        logs = []
        max_logs = self.config.get("max_logs", 100)
        
        try:
            if self.is_windows:
                # Windows event logs
                if self.wmi_client:
                    try:
                        # Get system logs
                        wql = f"SELECT * FROM Win32_NTLogEvent WHERE LogFile = 'System' ORDER BY TimeGenerated DESC"
                        for i, event in enumerate(self.wmi_client.query(wql)):
                            if i >= max_logs:
                                break
                                
                            logs.append({
                                "log_file": "System",
                                "type": event.Type,
                                "time_generated": str(event.TimeGenerated),
                                "source": event.SourceName,
                                "category": event.CategoryString,
                                "event_code": event.EventCode,
                                "message": event.Message,
                                "record_number": event.RecordNumber
                            })
                        
                        # Get security logs (if allowed)
                        try:
                            wql = f"SELECT * FROM Win32_NTLogEvent WHERE LogFile = 'Security' ORDER BY TimeGenerated DESC"
                            for i, event in enumerate(self.wmi_client.query(wql)):
                                if len(logs) >= max_logs:
                                    break
                                    
                                logs.append({
                                    "log_file": "Security",
                                    "type": event.Type,
                                    "time_generated": str(event.TimeGenerated),
                                    "source": event.SourceName,
                                    "category": event.CategoryString,
                                    "event_code": event.EventCode,
                                    "message": event.Message,
                                    "record_number": event.RecordNumber
                                })
                        except Exception as e:
                            self.logger.debug(f"Error accessing security logs: {e}")
                        
                        # Get application logs
                        if len(logs) < max_logs:
                            wql = f"SELECT * FROM Win32_NTLogEvent WHERE LogFile = 'Application' ORDER BY TimeGenerated DESC"
                            for i, event in enumerate(self.wmi_client.query(wql)):
                                if len(logs) >= max_logs:
                                    break
                                    
                                logs.append({
                                    "log_file": "Application",
                                    "type": event.Type,
                                    "time_generated": str(event.TimeGenerated),
                                    "source": event.SourceName,
                                    "category": event.CategoryString,
                                    "event_code": event.EventCode,
                                    "message": event.Message,
                                    "record_number": event.RecordNumber
                                })
                    except Exception as e:
                        self.logger.warning(f"Error getting Windows event logs through WMI: {e}")
            
            elif self.is_linux:
                # Linux logs - journalctl or syslog
                try:
                    # Try journalctl first
                    output = subprocess.check_output(
                        ["journalctl", "--no-pager", "--lines", str(max_logs)],
                        stderr=subprocess.PIPE,
                        timeout=self.config.get("timeout", 30)
                    ).decode()
                    
                    for line in output.splitlines():
                        if line:
                            # Parse journalctl line
                            # Format is typically: May 18 16:27:13 hostname service[pid]: message
                            parts = line.split(" ", 3)
                            if len(parts) >= 4:
                                date_time = parts[0] + " " + parts[1] + " " + parts[2]
                                log_data = parts[3]
                                
                                # Try to extract service/process name
                                service = "unknown"
                                try:
                                    service_part = log_data.split(":", 1)[0].strip()
                                    if "[" in service_part and "]" in service_part:
                                        service = service_part.split("[")[0].strip()
                                    else:
                                        service = service_part
                                except Exception:
                                    pass
                                
                                logs.append({
                                    "timestamp": date_time,
                                    "service": service,
                                    "message": log_data,
                                    "source": "journalctl"
                                })
                except Exception as e:
                    self.logger.debug(f"Error getting journalctl logs: {e}")
                    
                    # Try /var/log/syslog or /var/log/messages if journalctl failed
                    if not logs:
                        log_files = ["/var/log/syslog", "/var/log/messages"]
                        for log_file in log_files:
                            if os.path.exists(log_file) and os.access(log_file, os.R_OK):
                                try:
                                    # Use tail to get recent logs
                                    output = subprocess.check_output(
                                        ["tail", "-n", str(max_logs), log_file],
                                        stderr=subprocess.PIPE,
                                        timeout=self.config.get("timeout", 30)
                                    ).decode()
                                    
                                    for line in output.splitlines():
                                        if line:
                                            logs.append({
                                                "message": line,
                                                "source": os.path.basename(log_file)
                                            })
                                    
                                    # If we got logs, no need to check other files
                                    if logs:
                                        break
                                except Exception as e2:
                                    self.logger.debug(f"Error reading log file {log_file}: {e2}")
            
            elif self.is_macos:
                # macOS logs
                try:
                    # Use log command to get recent logs
                    output = subprocess.check_output(
                        ["log", "show", "--last", "1h", "--style", "syslog"],
                        stderr=subprocess.PIPE,
                        timeout=self.config.get("timeout", 30)
                    ).decode()
                    
                    for i, line in enumerate(output.splitlines()):
                        if i >= max_logs:
                            break
                            
                        if line:
                            logs.append({
                                "message": line,
                                "source": "log show"
                            })
                except Exception as e:
                    self.logger.debug(f"Error getting macOS logs: {e}")
                    
                    # Fallback to system.log
                    if not logs and os.path.exists("/var/log/system.log"):
                        try:
                            output = subprocess.check_output(
                                ["tail", "-n", str(max_logs), "/var/log/system.log"],
                                stderr=subprocess.PIPE,
                                timeout=self.config.get("timeout", 30)
                            ).decode()
                            
                            for line in output.splitlines():
                                if line:
                                    logs.append({
                                        "message": line,
                                        "source": "system.log"
                                    })
                        except Exception as e2:
                            self.logger.debug(f"Error reading system.log: {e2}")
        
        except Exception as e:
            self.logger.error(f"Error collecting event logs: {e}")
        
        return logs
    
    def _is_valid_ip(self, ip: str) -> bool:
        """
        Check if a string is a valid IP address.
        
        Args:
            ip: IP address string
        
        Returns:
            True if valid, False otherwise
        """
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    def _safe_run_command(self, command: List[str], timeout: Optional[int] = None, 
                         shell: bool = False) -> Tuple[int, str, str]:
        """
        Safely run a command and get its output.
        
        Args:
            command: Command and arguments
            timeout: Command timeout in seconds or None for default
            shell: Whether to use shell execution
        
        Returns:
            Tuple of (return_code, stdout, stderr)
        """
        if timeout is None:
            timeout = self.config.get("timeout", 30)
        
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=shell,
                universal_newlines=True
            )
            
            stdout, stderr = process.communicate(timeout=timeout)
            return process.returncode, stdout, stderr
        except subprocess.TimeoutExpired:
            process.kill()
            return -1, "", "Command timed out"
        except Exception as e:
            return -1, "", str(e)

# For standalone testing
if __name__ == "__main__":
    # Configure logging
    logging.basicConfig(level=logging.DEBUG,
                        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    
    logger = logging.getLogger("ReconTest")
    logger.info("Initializing reconnaissance module for testing")
    
    # Create recon module with default settings
    recon_module = ReconModule(logger=logger)
    
    # Collect basic host information
    logger.info("Collecting host information...")
    host_info = recon_module.collect_host_data()
    
    # Print summary
    logger.info(f"Collected data for host: {host_info.get('hostname')}")
    logger.info(f"Platform: {host_info.get('platform')} {host_info.get('architecture')}")
    logger.info(f"Collection took {host_info.get('_meta', {}).get('collection_time', 0):.2f} seconds")
    
    # Print component timings
    component_times = host_info.get("_meta", {}).get("component_times", {})
    if component_times:
        logger.info("Component collection times:")
        for component, time_taken in sorted(component_times.items(), key=lambda x: x[1], reverse=True):
            logger.info(f"  {component}: {time_taken:.2f} seconds")
    
    # Print process count
    processes = host_info.get("processes", [])
    if isinstance(processes, list):
        logger.info(f"Collected {len(processes)} processes")
    
    # Print networking summary
    network_info = host_info.get("network", {})
    if network_info:
        interfaces = network_info.get("interfaces", {})
        connections = network_info.get("connections", [])
        logger.info(f"Collected info for {len(interfaces)} network interfaces and {len(connections)} connections")
        logger.info(f"Primary interface: {network_info.get('primary_interface')}")
    
    logger.info("Reconnaissance module test complete")
