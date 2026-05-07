#!/usr/bin/env python3
# health_monitor.py - Enhanced Health Monitoring for Haven + Omega Framework

import os
import sys
import time
import json
import logging
import threading
import traceback
import importlib
import psutil
import socketio
import urllib.request
import tempfile
import subprocess
import platform
from typing import Dict, List, Any, Optional, Set, Tuple, Callable, Union
from datetime import datetime, timedelta

class HealthMonitor:
    """
    Advanced health monitoring system with self-healing capabilities and 
    detailed diagnostics for the Haven + Omega security platform.
    
    Features:
    - Comprehensive component health checks and metrics collection
    - Self-healing capabilities including automatic module recovery
    - Critical component watchdogging with restart capabilities
    - Proactive system resource monitoring and adaptation
    - Detailed health reporting and alerting
    - Module integrity verification and error detection
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None, 
                 comms_client=None,
                 logger: Optional[logging.Logger] = None):
        """Initialize the health monitor."""
        self.config = config or {}
        self.comms_client = comms_client
        
        # Set up logger
        self.logger = logger or logging.getLogger(__name__)
        
        # Initialize health state
        self.health_state = {
            "overall_health": "unknown",
            "last_check_time": 0,
            "components": {},
            "resource_usage": {
                "cpu": 0,
                "memory": 0,
                "disk": 0
            },
            "errors_detected": 0,
            "modules_restarted": 0,
            "self_heals_attempted": 0,
            "self_heals_successful": 0
        }
        
        # Monitoring interval
        self.check_interval = self.config.get("health_check_interval", 60)  # 1 minute default
        
        # Critical services watchdog interval (more frequent)
        self.critical_check_interval = self.config.get("critical_check_interval", 15)  # 15 seconds
        
        # Module handlers
        self.modules = {}
        self.module_objects = {}
        
        # Critical modules that need special attention
        self.critical_modules = self.config.get("critical_modules", ["comms_client", "memory_scan"])
        
        # Thread control
        self.running = False
        self.monitor_thread = None
        self.critical_thread = None
        
        # Lock for thread safety
        self.lock = threading.RLock()
        
        # Module restart limits (to prevent endless restart loops)
        self.restart_limits = {
            "max_restarts_per_module": 5,  # Per module
            "max_restarts_total": 10,      # Overall maximum
            "restart_window": 3600,        # Time window in seconds (1 hour)
            "restart_history": {},         # Tracks restart timestamps
            "total_restarts": 0            # Total restart counter
        }
        
        # Alert thresholds
        self.alert_thresholds = {
            "cpu_percent": 80,          # CPU usage percentage threshold
            "memory_percent": 80,       # Memory usage percentage threshold
            "disk_percent": 90,         # Disk usage percentage threshold
            "restart_threshold": 3,     # Alert after this many restarts
            "error_threshold": 5        # Alert after this many errors
        }
        
        # Module health check definitions
        self.health_checks = {
            "comms_client": self._check_comms_health,
            "memory_scan": self._check_memory_scanner_health,
            "recon_module": self._check_recon_health,
            "peer_network": self._check_peer_network_health
        }
        
        # Self-healing techniques by module type
        self.healing_techniques = {
            "comms_client": self._heal_comms_client,
            "memory_scan": self._heal_memory_scanner,
            "recon_module": self._heal_recon_module,
            "peer_network": self._heal_peer_network
        }
        
        # Load historical health data if available
        self._load_health_history()
        
        self.logger.info("Enhanced health monitoring initialized")
    
    def _load_health_history(self) -> None:
        """Load historical health data from disk."""
        # Define history file path
        history_path = os.path.join(
            self.config.get("data_dir", "data"),
            "health_history.json"
        )
        
        try:
            if os.path.exists(history_path):
                with open(history_path, 'r') as f:
                    history_data = json.load(f)
                    
                    # Update restart history
                    if "restart_history" in history_data:
                        self.restart_limits["restart_history"] = history_data["restart_history"]
                        
                    # Clean up old restart records (older than restart window)
                    self._cleanup_restart_history()
                    
                    self.logger.debug("Loaded health history data")
        except Exception as e:
            self.logger.warning(f"Failed to load health history: {e}")
    
    def _save_health_history(self) -> None:
        """Save health history data to disk."""
        # Define history file path
        history_path = os.path.join(
            self.config.get("data_dir", "data"),
            "health_history.json"
        )
        
        try:
            # Ensure directory exists
            os.makedirs(os.path.dirname(history_path), exist_ok=True)
            
            # Prepare history data
            history_data = {
                "restart_history": self.restart_limits["restart_history"],
                "last_saved": time.time(),
                "total_restarts": self.restart_limits["total_restarts"]
            }
            
            # Save to file
            with open(history_path, 'w') as f:
                json.dump(history_data, f, indent=2)
                
            self.logger.debug("Saved health history data")
        except Exception as e:
            self.logger.warning(f"Failed to save health history: {e}")
    
    def _cleanup_restart_history(self) -> None:
        """Clean up old restart records."""
        current_time = time.time()
        restart_window = self.restart_limits["restart_window"]
        
        # Clean up restart history
        for module_name in list(self.restart_limits["restart_history"].keys()):
            # Filter out timestamps older than the restart window
            timestamps = self.restart_limits["restart_history"][module_name]
            recent_timestamps = [ts for ts in timestamps if current_time - ts < restart_window]
            
            if recent_timestamps:
                self.restart_limits["restart_history"][module_name] = recent_timestamps
            else:
                # No recent restarts, remove the module from history
                del self.restart_limits["restart_history"][module_name]
    
    def register_module(self, name: str, module_object: Any, 
                       check_func: Optional[Callable] = None) -> None:
        """
        Register a module for health monitoring.
        
        Args:
            name: Module name
            module_object: Module instance
            check_func: Function to call for health check
        """
        with self.lock:
            self.modules[name] = {
                "name": name,
                "check_func": check_func,
                "restart_count": 0,
                "last_restart": 0,
                "last_check": 0,
                "health": "unknown",
                "error_count": 0,
                "last_error": None,
                "uptime": time.time()
            }
            
            self.module_objects[name] = module_object
            self.logger.debug(f"Registered module for health monitoring: {name}")
    
    def start(self) -> None:
        """Start health monitoring."""
        if self.running:
            return
            
        self.running = True
        
        # Start main monitoring thread
        self.monitor_thread = threading.Thread(target=self._monitoring_loop, daemon=True)
        self.monitor_thread.start()
        
        # Start critical services watchdog thread
        self.critical_thread = threading.Thread(target=self._critical_watchdog_loop, daemon=True)
        self.critical_thread.start()
        
        self.logger.info("Health monitoring started")
    
    def stop(self) -> None:
        """Stop health monitoring."""
        self.running = False
        
        # Save health history before stopping
        self._save_health_history()
        
        if self.monitor_thread and self.monitor_thread.is_alive():
            self.monitor_thread.join(timeout=5)
            
        if self.critical_thread and self.critical_thread.is_alive():
            self.critical_thread.join(timeout=5)
            
        self.logger.info("Health monitoring stopped")
    
    def _monitoring_loop(self) -> None:
        """Main health monitoring loop."""
        last_health_save = time.time()
        
        while self.running:
            try:
                # Perform health check
                self._check_health()
                
                # Check if recovery action is needed
                self._perform_recovery()
                
                # Report health status
                self._report_health()
                
                # Save health history periodically (every hour)
                current_time = time.time()
                if current_time - last_health_save > 3600:
                    self._save_health_history()
                    last_health_save = current_time
                
                # Wait for next check
                time.sleep(self.check_interval)
            
            except Exception as e:
                self.logger.error(f"Error in health monitoring loop: {e}")
                self.logger.debug(traceback.format_exc())
                time.sleep(60)  # Wait a minute on error
    
    def _critical_watchdog_loop(self) -> None:
        """Critical services watchdog loop with faster checks."""
        while self.running:
            try:
                # Check only critical modules
                self._check_critical_modules()
                
                # Wait for next check
                time.sleep(self.critical_check_interval)
            
            except Exception as e:
                self.logger.error(f"Error in critical watchdog loop: {e}")
                time.sleep(15)  # Wait on error
    
    def _check_critical_modules(self) -> None:
        """Check health of critical modules only."""
        with self.lock:
            for module_name in self.critical_modules:
                if module_name not in self.modules:
                    continue
                    
                module_info = self.modules[module_name]
                module_obj = self.module_objects.get(module_name)
                
                if not module_obj:
                    module_info["health"] = "missing"
                    self._record_module_error(module_name, "Module object missing")
                    continue
                
                # Run appropriate health check
                if module_name in self.health_checks:
                    try:
                        result = self.health_checks[module_name](module_obj)
                        if isinstance(result, dict):
                            module_info["health"] = result.get("status", "unknown")
                            module_info["details"] = result
                        else:
                            module_info["health"] = "ok" if result else "error"
                            
                        # If unhealthy, attempt immediate recovery
                        if module_info["health"] not in ["ok", "unknown"]:
                            self.logger.warning(f"Critical module {module_name} is unhealthy, attempting recovery")
                            self._emergency_heal_module(module_name)
                    except Exception as e:
                        self.logger.error(f"Error checking critical module {module_name}: {e}")
                        self._record_module_error(module_name, str(e))
                        module_info["health"] = "error"
    
    def _emergency_heal_module(self, module_name: str) -> bool:
        """
        Attempt emergency healing of a critical module.
        
        Args:
            module_name: Name of the module to heal
            
        Returns:
            True if healing was successful, False otherwise
        """
        if module_name not in self.healing_techniques:
            return False
            
        # Check if we can attempt another restart
        if not self._can_restart_module(module_name):
            self.logger.warning(f"Cannot restart {module_name}: too many recent restarts")
            return False
            
        # Attempt healing
        try:
            healing_func = self.healing_techniques[module_name]
            result = healing_func(self.module_objects.get(module_name))
            
            if result:
                self._record_module_restart(module_name)
                self.health_state["self_heals_successful"] += 1
                return True
            else:
                return False
        except Exception as e:
            self.logger.error(f"Error in emergency healing of {module_name}: {e}")
            return False
    
    def _check_health(self) -> None:
        """Check health of all registered modules."""
        with self.lock:
            self.health_state["last_check_time"] = time.time()
            errors_detected = 0
            
            # Check system resources
            try:
                self._check_system_resources()
            except Exception as e:
                self.logger.warning(f"Error checking system resources: {e}")
            
            # Check each module
            for name, module_info in self.modules.items():
                try:
                    # Get module object
                    module_obj = self.module_objects.get(name)
                    if not module_obj:
                        module_info["health"] = "missing"
                        errors_detected += 1
                        continue
                    
                    # Call custom check function if provided
                    if module_info["check_func"]:
                        health_result = module_info["check_func"](module_obj)
                        if isinstance(health_result, dict):
                            module_info["health"] = health_result.get("status", "unknown")
                            module_info["details"] = health_result
                        else:
                            module_info["health"] = "ok" if health_result else "error"
                    
                    # Call module-specific health check if available
                    elif name in self.health_checks:
                        health_result = self.health_checks[name](module_obj)
                        if isinstance(health_result, dict):
                            module_info["health"] = health_result.get("status", "unknown")
                            module_info["details"] = health_result
                        else:
                            module_info["health"] = "ok" if health_result else "error"
                    
                    # Call health_check method if available on the object
                    elif hasattr(module_obj, 'health_check'):
                        health_result = module_obj.health_check()
                        if isinstance(health_result, dict):
                            module_info["health"] = health_result.get("status", "unknown")
                            module_info["details"] = health_result
                        else:
                            module_info["health"] = "ok" if health_result else "error"
                    
                    # If no specific check, try basic validation
                    else:
                        # Basic validation: object exists and has required attributes
                        if module_obj and not (hasattr(module_obj, '_terminated') and module_obj._terminated):
                            module_info["health"] = "ok"
                        else:
                            module_info["health"] = "error"
                    
                    # Track errors
                    if module_info["health"] not in ["ok", "unknown"]:
                        errors_detected += 1
                        self._record_module_error(name, f"Health check reported {module_info['health']}")
                    
                    # Update last check time
                    module_info["last_check"] = time.time()
                    
                    # Update components state
                    self.health_state["components"][name] = {
                        "health": module_info["health"],
                        "restart_count": module_info["restart_count"],
                        "last_check": module_info["last_check"],
                        "last_restart": module_info["last_restart"],
                        "error_count": module_info["error_count"],
                        "uptime": module_info["uptime"]
                    }
                    
                    if "details" in module_info:
                        self.health_state["components"][name]["details"] = module_info["details"]
                
                except Exception as e:
                    self.logger.error(f"Error checking module {name}: {e}")
                    self._record_module_error(name, str(e))
                    module_info["health"] = "error"
                    errors_detected += 1
            
            # Update overall health
            self.health_state["errors_detected"] = errors_detected
            if errors_detected == 0:
                self.health_state["overall_health"] = "healthy"
            elif errors_detected < 2:
                self.health_state["overall_health"] = "degraded"
            else:
                self.health_state["overall_health"] = "unhealthy"
                
            # Check for host system issues
            self._check_host_system_health()
    
    def _check_system_resources(self) -> None:
        """Check system resource usage and update health state."""
        try:
            # CPU usage
            cpu_percent = psutil.cpu_percent(interval=0.5)
            
            # Memory usage
            memory = psutil.virtual_memory()
            memory_percent = memory.percent
            
            # Disk usage for the current directory
            disk = psutil.disk_usage(os.path.abspath('.'))
            disk_percent = disk.percent
            
            # Update health state
            self.health_state["resource_usage"] = {
                "cpu": cpu_percent,
                "memory": memory_percent,
                "memory_available": memory.available,
                "memory_used": memory.used,
                "disk": disk_percent,
                "disk_free": disk.free,
                "timestamp": time.time()
            }
            
            # Check alert thresholds
            resource_alerts = []
            
            if cpu_percent > self.alert_thresholds["cpu_percent"]:
                resource_alerts.append(f"High CPU usage: {cpu_percent}%")
                
            if memory_percent > self.alert_thresholds["memory_percent"]:
                resource_alerts.append(f"High memory usage: {memory_percent}%")
                
            if disk_percent > self.alert_thresholds["disk_percent"]:
                resource_alerts.append(f"High disk usage: {disk_percent}%")
                
            # Record alerts if any
            if resource_alerts:
                self.health_state["resource_alerts"] = resource_alerts
                
                # If critical levels, generate health alert
                if cpu_percent > 90 or memory_percent > 95 or disk_percent > 95:
                    self._send_health_alert("Critical resource usage", {
                        "alerts": resource_alerts,
                        "resource_usage": self.health_state["resource_usage"]
                    })
        except Exception as e:
            self.logger.warning(f"Error checking system resources: {e}")
    
    def _check_host_system_health(self) -> None:
        """Check host system health for anomalies."""
        try:
            system_alerts = []
            
            # Abnormal system clock check
            try:
                # Connect to time server
                import ntplib
                client = ntplib.NTPClient()
                response = client.request('pool.ntp.org', timeout=5)
                system_time = time.time()
                ntp_time = response.tx_time
                
                # Check if clock skew is more than 10 minutes
                if abs(system_time - ntp_time) > 600:
                    system_alerts.append(f"System clock skew detected: {abs(system_time - ntp_time):.0f} seconds")
            except Exception:
                # NTP check failed, not critical
                pass
            
            # Check for unusual system load
            load = psutil.getloadavg()
            cpu_count = psutil.cpu_count()
            
            if cpu_count and load[0] > cpu_count * 2:  # Load average over 2x CPU count
                system_alerts.append(f"Extremely high system load: {load[0]:.1f}")
            
            # Check for running processes count
            process_count = len(psutil.pids())
            if process_count > 500:  # Arbitrary threshold
                system_alerts.append(f"Unusually high process count: {process_count}")
            
            # Check for disk I/O issues
            try:
                disk_io = psutil.disk_io_counters()
                read_time = disk_io.read_time
                write_time = disk_io.write_time
                
                # If disk operations are very slow (high read/write times)
                if read_time > 1000 or write_time > 1000:  # ms
                    system_alerts.append("Disk I/O performance issues detected")
            except Exception:
                pass
            
            # Check if there's swap thrashing
            try:
                swap = psutil.swap_memory()
                # High swap usage + high memory usage = possible thrashing
                if swap.percent > 80 and psutil.virtual_memory().percent > 90:
                    system_alerts.append("Possible memory swapping issues")
            except Exception:
                pass
            
            # Record alerts if any
            if system_alerts:
                self.health_state["system_alerts"] = system_alerts
                
                # If critical issues, generate health alert
                self._send_health_alert("Host system health issues", {
                    "alerts": system_alerts
                })
        except Exception as e:
            self.logger.warning(f"Error checking host system health: {e}")
    
    def _send_health_alert(self, alert_type: str, details: Dict[str, Any]) -> None:
        """
        Send a health alert to Haven.
        
        Args:
            alert_type: Type of alert
            details: Alert details
        """
        if not self.comms_client:
            return
            
        try:
            alert_data = {
                "type": "health_alert",
                "alert_type": alert_type,
                "timestamp": time.time(),
                "details": details,
                "health_state": {
                    "overall_health": self.health_state["overall_health"],
                    "errors_detected": self.health_state["errors_detected"],
                    "resource_usage": self.health_state["resource_usage"]
                }
            }
            
            # Send as telemetry
            self.comms_client.send_telemetry(alert_data)
            
            self.logger.warning(f"Sent health alert: {alert_type}")
        except Exception as e:
            self.logger.error(f"Error sending health alert: {e}")
    
    def _record_module_error(self, module_name: str, error_message: str) -> None:
        """
        Record an error for a module.
        
        Args:
            module_name: Module name
            error_message: Error message
        """
        if module_name not in self.modules:
            return
            
        module_info = self.modules[module_name]
        module_info["error_count"] += 1
        module_info["last_error"] = {
            "message": error_message,
            "time": time.time()
        }
        
        # Log the error
        self.logger.warning(f"Module {module_name} error: {error_message}")
        
        # Check if error threshold exceeded
        if module_info["error_count"] >= self.alert_thresholds["error_threshold"]:
            # Send alert
            self._send_health_alert("Module error threshold exceeded", {
                "module": module_name,
                "error_count": module_info["error_count"],
                "last_error": error_message
            })
    
    def _record_module_restart(self, module_name: str) -> None:
        """
        Record a restart for a module and update history.
        
        Args:
            module_name: Module name
        """
        if module_name not in self.modules:
            return
            
        # Update module restart info
        module_info = self.modules[module_name]
        module_info["restart_count"] += 1
        module_info["last_restart"] = time.time()
        module_info["uptime"] = time.time()  # Reset uptime
        
        # Update restart history
        restart_history = self.restart_limits["restart_history"]
        if module_name not in restart_history:
            restart_history[module_name] = []
            
        restart_history[module_name].append(time.time())
        self.restart_limits["total_restarts"] += 1
        
        # Update health state
        self.health_state["modules_restarted"] += 1
        
        # Check if restart threshold exceeded
        if module_info["restart_count"] >= self.alert_thresholds["restart_threshold"]:
            # Send alert
            self._send_health_alert("Module restart threshold exceeded", {
                "module": module_name,
                "restart_count": module_info["restart_count"]
            })
    
    def _can_restart_module(self, module_name: str) -> bool:
        """
        Check if a module can be restarted based on restart limits.
        
        Args:
            module_name: Module name
            
        Returns:
            True if the module can be restarted, False otherwise
        """
        # Check if we've reached the total restart limit
        if self.restart_limits["total_restarts"] >= self.restart_limits["max_restarts_total"]:
            return False
            
        # Check module-specific restart limit
        restart_history = self.restart_limits["restart_history"]
        if module_name in restart_history:
            # Filter to recent restarts within the window
            current_time = time.time()
            window = self.restart_limits["restart_window"]
            recent_restarts = [ts for ts in restart_history[module_name] 
                              if current_time - ts < window]
            
            if len(recent_restarts) >= self.restart_limits["max_restarts_per_module"]:
                return False
        
        return True
    
    def _perform_recovery(self) -> None:
        """Attempt to recover from detected issues."""
        with self.lock:
            modules_recovered = 0
            
            for name, module_info in self.modules.items():
                if module_info["health"] in ["error", "unhealthy", "missing"]:
                    # Check if we should attempt recovery
                    if self._should_attempt_recovery(name):
                        if self._recover_module(name):
                            modules_recovered += 1
            
            self.health_state["modules_recovered"] = modules_recovered
    
    def _should_attempt_recovery(self, module_name: str) -> bool:
        """
        Determine if recovery should be attempted for a module.
        
        Args:
            module_name: Module name
            
        Returns:
            True if recovery should be attempted, False otherwise
        """
        module_info = self.modules[module_name]
        
        # Don't restart if already restarted recently (within 5 minutes)
        if time.time() - module_info.get("last_restart", 0) < 300:
            return False
        
        # Check restart limits
        if not self._can_restart_module(module_name):
            self.logger.warning(f"Cannot restart {module_name}: exceeded restart limits")
            return False
        
        return True
    
    def _recover_module(self, module_name: str) -> bool:
        """
        Attempt to recover a module.
        
        Args:
            module_name: Module name
            
        Returns:
            True if recovery was successful, False otherwise
        """
        self.logger.info(f"Attempting to recover module: {module_name}")
        self.health_state["self_heals_attempted"] += 1
        
        # Find appropriate healing technique
        if module_name in self.healing_techniques:
            try:
                healing_func = self.healing_techniques[module_name]
                module_obj = self.module_objects.get(module_name)
                
                # Apply healing technique
                result = healing_func(module_obj)
                
                if result:
                    self._record_module_restart(module_name)
                    self.health_state["self_heals_successful"] += 1
                    self.logger.info(f"Successfully recovered module: {module_name}")
                    return True
                else:
                    self.logger.warning(f"Failed to recover module: {module_name}")
                    return False
            except Exception as e:
                self.logger.error(f"Error while recovering module {module_name}: {e}")
                return False
        else:
            # Try generic module restart
            return self._restart_module(module_name)
    
    def _restart_module(self, module_name: str) -> bool:
        """
        Attempt to restart a module.
        
        Args:
            module_name: Module name
            
        Returns:
            True if restart was successful, False otherwise
        """
        try:
            module_info = self.modules[module_name]
            module_obj = self.module_objects.get(module_name)
            
            if not module_obj:
                self.logger.warning(f"Cannot restart module {module_name}: Module object not found")
                return False
            
            # If it's a class instance with stop/start methods
            if hasattr(module_obj, 'stop') and hasattr(module_obj, 'start'):
                # Stop the module
                try:
                    module_obj.stop()
                except Exception as e:
                    self.logger.warning(f"Error stopping module {module_name}: {e}")
                
                # Wait a moment
                time.sleep(1)
                
                # Start the module
                try:
                    module_obj.start()
                    self.logger.info(f"Successfully restarted module: {module_name}")
                    
                    # Update restart info
                    self._record_module_restart(module_name)
                    
                    return True
                except Exception as e:
                    self.logger.error(f"Error starting module {module_name}: {e}")
                    return False
            
            # If it's a module that can be reloaded
            elif hasattr(module_obj, '__file__'):
                try:
                    # Get the module name
                    module_name = module_obj.__name__
                    
                    # Reload the module
                    reloaded_module = importlib.reload(module_obj)
                    
                    # Update module object
                    self.module_objects[module_name] = reloaded_module
                    
                    self.logger.info(f"Successfully reloaded module: {module_name}")
                    
                    # Update restart info
                    self._record_module_restart(module_name)
                    
                    return True
                except Exception as e:
                    self.logger.error(f"Error reloading module {module_name}: {e}")
                    return False
            
            else:
                self.logger.warning(f"Don't know how to restart module: {module_name}")
                return False
        
        except Exception as e:
            self.logger.error(f"Error in restart_module for {module_name}: {e}")
            return False
    
    def _report_health(self) -> None:
        """Report health status to Haven."""
        if not self.comms_client:
            return
            
        try:
            # Create health report
            health_report = {
                "agent_health": self.health_state["overall_health"],
                "timestamp": time.time(),
                "components": self.health_state["components"],
                "resource_usage": self.health_state["resource_usage"],
                "errors_detected": self.health_state["errors_detected"],
                "modules_restarted": self.health_state["modules_restarted"],
                "self_heals_attempted": self.health_state["self_heals_attempted"],
                "self_heals_successful": self.health_state["self_heals_successful"]
            }
            
            # Add any alerts
            if "resource_alerts" in self.health_state:
                health_report["resource_alerts"] = self.health_state["resource_alerts"]
                
            if "system_alerts" in self.health_state:
                health_report["system_alerts"] = self.health_state["system_alerts"]
            
            # Send as telemetry
            self.comms_client.send_health_report(health_report)
            
            self.logger.debug("Sent health report to Haven")
        
        except Exception as e:
            self.logger.error(f"Error reporting health status: {e}")
    
    def get_health_status(self) -> Dict[str, Any]:
        """
        Get current health status.
        
        Returns:
            Health status dictionary
        """
        return self.health_state
    
    #
    # Module-specific health checks
    #
    
    def _check_comms_health(self, comms_client) -> Dict[str, Any]:
        """
        Check health of communications client.
        
        Args:
            comms_client: CommsClient instance
            
        Returns:
            Health status dictionary
        """
        result = {
            "status": "ok",
            "checks": {}
        }
        
        try:
            # Check if client has valid token
            token_valid = hasattr(comms_client, "session_token") and comms_client.session_token is not None
            result["checks"]["token_valid"] = token_valid
            
            # Check if retry thread is running
            retry_thread_alive = (hasattr(comms_client, "retry_thread") and 
                                 comms_client.retry_thread is not None and 
                                 comms_client.retry_thread.is_alive())
            result["checks"]["retry_thread_alive"] = retry_thread_alive
            
            # Check retry queue
            if hasattr(comms_client, "retry_queue"):
                queue_stats = getattr(comms_client.retry_queue, "get_stats", lambda: {})()
                result["checks"]["queue_stats"] = queue_stats
                
                # Check for too many items in queue
                queue_size = queue_stats.get("memory_queue_size", 0) + queue_stats.get("total_disk_count", 0)
                if queue_size > 1000:
                    result["checks"]["queue_high"] = True
            
            # Check metrics if available
            if hasattr(comms_client, "metrics"):
                metrics = comms_client.metrics
                result["checks"]["metrics"] = metrics
                
                # Check for communication issues
                last_success = metrics.get("last_success_time", 0)
                status = metrics.get("status", "unknown")
                
                if status not in ["connected", "registered"]:
                    result["checks"]["connection_issue"] = True
                    
                # Check if no successful communication in last 10 minutes
                if time.time() - last_success > 600:
                    result["checks"]["communication_timeout"] = True
            
            # Determine overall status
            if not token_valid or not retry_thread_alive:
                result["status"] = "error"
            elif result["checks"].get("connection_issue") and result["checks"].get("communication_timeout"):
                result["status"] = "error"
            elif result["checks"].get("queue_high") or result["checks"].get("connection_issue"):
                result["status"] = "degraded"
        
        except Exception as e:
            result["status"] = "error"
            result["error"] = str(e)
        
        return result
    
    def _check_memory_scanner_health(self, memory_scanner) -> Dict[str, Any]:
        """
        Check health of memory scanner.
        
        Args:
            memory_scanner: MemoryScanner instance
            
        Returns:
            Health status dictionary
        """
        result = {
            "status": "ok",
            "checks": {}
        }
        
        try:
            # Check if scanner has built-in health check
            if hasattr(memory_scanner, 'health_check'):
                scanner_health = memory_scanner.health_check()
                result["checks"]["scanner_health"] = scanner_health
                
                # Use scanner's own assessment if available
                if isinstance(scanner_health, dict) and "healthy" in scanner_health:
                    result["checks"]["scanner_healthy"] = scanner_health["healthy"]
                    if not scanner_health["healthy"]:
                        result["status"] = "error"
            
            # Check performance stats
            if hasattr(memory_scanner, 'performance_stats'):
                perf_stats = memory_scanner.performance_stats
                result["checks"]["performance"] = perf_stats
                
                # Check for high error rate
                scans = perf_stats.get("scans_performed", 0)
                errors = perf_stats.get("errors", 0)
                
                if scans > 0 and errors / scans > 0.3:  # More than 30% error rate
                    result["checks"]["high_error_rate"] = True
                    result["status"] = "degraded"
            
            # Check for detection engines
            if hasattr(memory_scanner, 'detection_engines'):
                engines = memory_scanner.detection_engines
                result["checks"]["engines_available"] = bool(engines)
                
                # If ML is enabled but not available
                if hasattr(memory_scanner, 'ml_detection_enabled') and memory_scanner.ml_detection_enabled:
                    if not engines.get("ml_model"):
                        result["checks"]["ml_missing"] = True
                        result["status"] = "degraded"
            
            # Check if other required attributes exist
            required_attrs = ["system", "is_windows", "is_linux", "is_macos", "scan_process"]
            missing_attrs = [attr for attr in required_attrs if not hasattr(memory_scanner, attr)]
            
            if missing_attrs:
                result["checks"]["missing_attributes"] = missing_attrs
                result["status"] = "degraded"
        
        except Exception as e:
            result["status"] = "error"
            result["error"] = str(e)
        
        return result
    
    def _check_recon_health(self, recon_module) -> Dict[str, Any]:
        """
        Check health of reconnaissance module.
        
        Args:
            recon_module: ReconModule instance
            
        Returns:
            Health status dictionary
        """
        result = {
            "status": "ok",
            "checks": {}
        }
        
        try:
            # Check basic requirements
            required_attrs = ["collect_host_data", "get_local_ip", "system"]
            missing_attrs = [attr for attr in required_attrs if not hasattr(recon_module, attr)]
            
            if missing_attrs:
                result["checks"]["missing_attributes"] = missing_attrs
                result["status"] = "degraded"
            
            # Check if WMI is available on Windows
            if hasattr(recon_module, 'is_windows') and recon_module.is_windows:
                if hasattr(recon_module, 'wmi_client'):
                    result["checks"]["wmi_available"] = recon_module.wmi_client is not None
                    if not recon_module.wmi_client:
                        result["status"] = "degraded"
            
            # Test collect_host_data functionality with a timeout
            if hasattr(recon_module, 'collect_host_data'):
                try:
                    # Use a thread with timeout to prevent hanging
                    data_thread = threading.Thread(target=lambda: setattr(result["checks"], "host_data_test", recon_module.collect_host_data()))
                    data_thread.daemon = True
                    data_thread.start()
                    data_thread.join(timeout=10)  # 10 second timeout
                    
                    # Check if data was collected
                    if "host_data_test" not in result["checks"]:
                        result["checks"]["host_data_timeout"] = True
                        result["status"] = "degraded"
                    else:
                        host_data = result["checks"]["host_data_test"]
                        result["checks"]["host_data_test"] = bool(host_data)  # Just store success/failure
                        
                        # Check if data has expected fields
                        required_fields = ["timestamp", "hostname", "platform"]
                        missing_fields = [field for field in required_fields if field not in host_data]
                        
                        if missing_fields:
                            result["checks"]["missing_data_fields"] = missing_fields
                            result["status"] = "degraded"
                except Exception as e:
                    result["checks"]["host_data_error"] = str(e)
                    result["status"] = "error"
        
        except Exception as e:
            result["status"] = "error"
            result["error"] = str(e)
        
        return result
    
    def _check_peer_network_health(self, peer_network) -> Dict[str, Any]:
        """
        Check health of peer network.
        
        Args:
            peer_network: PeerNetwork instance
            
        Returns:
            Health status dictionary
        """
        result = {
            "status": "ok",
            "checks": {}
        }
        
        try:
            # Check if running
            if hasattr(peer_network, 'running'):
                result["checks"]["running"] = peer_network.running
                if not peer_network.running:
                    result["status"] = "error"
            
            # Check for communicator
            if hasattr(peer_network, 'communicator'):
                result["checks"]["communicator_available"] = peer_network.communicator is not None
                
                # Check communicator state
                if peer_network.communicator:
                    comm = peer_network.communicator
                    result["checks"]["communicator_running"] = hasattr(comm, 'running') and comm.running
                    
                    # Check if listener thread is alive
                    if hasattr(comm, 'thread'):
                        result["checks"]["listener_thread_alive"] = comm.thread is not None and comm.thread.is_alive()
                
                if not result["checks"].get("communicator_available") or not result["checks"].get("communicator_running", True):
                    result["status"] = "error"
            
            # Check known peers count
            if hasattr(peer_network, 'known_peers'):
                result["checks"]["peer_count"] = len(peer_network.known_peers)
            
            # Check health stats if available
            if hasattr(peer_network, 'health_stats'):
                health_stats = peer_network.health_stats
                result["checks"]["health_stats"] = health_stats
                
                # Check for excessive errors
                errors = health_stats.get("errors", 0)
                if errors > 10:  # Arbitrary threshold
                    result["checks"]["high_error_count"] = True
                    result["status"] = "degraded"
            
            # Check crypto setup
            if hasattr(peer_network, 'crypto'):
                result["checks"]["crypto_available"] = peer_network.crypto is not None
        
        except Exception as e:
            result["status"] = "error"
            result["error"] = str(e)
        
        return result
    
    #
    # Module-specific healing techniques
    #
    
    def _heal_comms_client(self, comms_client) -> bool:
        """
        Attempt to heal communications client issues.
        
        Args:
            comms_client: CommsClient instance
            
        Returns:
            True if healing was successful, False otherwise
        """
        if not comms_client:
            return False
            
        try:
            # Check what needs fixing
            health = self._check_comms_health(comms_client)
            
            # If retry thread is not running, restart it
            if not health["checks"].get("retry_thread_alive", True):
                self.logger.info("Restarting communications retry thread")
                if hasattr(comms_client, '_start_retry_thread'):
                    comms_client._start_retry_thread()
            
            # If batch thread exists and is not running, restart it
            if hasattr(comms_client, 'batch_thread') and hasattr(comms_client, '_start_batch_thread'):
                if not comms_client.batch_thread or not comms_client.batch_thread.is_alive():
                    self.logger.info("Restarting communications batch thread")
                    comms_client._start_batch_thread()
            
            # If token is invalid, force re-authentication
            if not health["checks"].get("token_valid", True):
                self.logger.info("Forcing communications client re-authentication")
                comms_client.session_token = None
                comms_client.token_expiry = None
                
                # Try to register
                if hasattr(comms_client, 'register'):
                    comms_client.register({
                        "agent_id": comms_client.agent_id,
                        "request_token": True
                    })
            
            # Process any dead letters if backed up
            if hasattr(comms_client, 'process_dead_letters'):
                self.logger.info("Processing communication dead letters")
                comms_client.process_dead_letters()
            
            # Clean zombie entries from retry queue if available
            if (hasattr(comms_client, 'retry_queue') and 
                hasattr(comms_client.retry_queue, 'purge_expired')):
                self.logger.info("Purging expired items from retry queue")
                comms_client.retry_queue.purge_expired()
            
            # Check final health
            new_health = self._check_comms_health(comms_client)
            return new_health["status"] == "ok"
        
        except Exception as e:
            self.logger.error(f"Error healing communications client: {e}")
            return False
    
    def _heal_memory_scanner(self, memory_scanner) -> bool:
        """
        Attempt to heal memory scanner issues.
        
        Args:
            memory_scanner: MemoryScanner instance
            
        Returns:
            True if healing was successful, False otherwise
        """
        if not memory_scanner:
            return False
            
        try:
            # Reset scanner state
            self.logger.info("Resetting memory scanner state")
            
            # Reset cache
            if hasattr(memory_scanner, 'scan_cache'):
                memory_scanner.scan_cache = {}
            
            # Re-initialize YARA if available
            if hasattr(memory_scanner, 'yara_rules') and hasattr(memory_scanner, 'config'):
                yara_rules_path = memory_scanner.config.get("yara_rules_path")
                if yara_rules_path and os.path.exists(yara_rules_path):
                    try:
                        import yara
                        memory_scanner.yara_rules = yara.compile(yara_rules_path)
                        self.logger.info(f"Reloaded YARA rules from {yara_rules_path}")
                    except Exception as e:
                        self.logger.warning(f"Failed to reload YARA rules: {e}")
            
            # Re-initialize ML model if enabled
            if (hasattr(memory_scanner, 'ml_detection_enabled') and 
                memory_scanner.ml_detection_enabled and 
                hasattr(memory_scanner, '_initialize_ml_model')):
                self.logger.info("Reinitializing ML detection model")
                memory_scanner._initialize_ml_model()
            
            # Reset performance stats
            if hasattr(memory_scanner, 'performance_stats'):
                memory_scanner.performance_stats = {
                    "scans_performed": 0,
                    "processes_scanned": 0,
                    "detections": 0,
                    "errors": 0,
                    "total_scan_time": 0,
                    "avg_scan_time": 0,
                    "last_scan_time": 0
                }
            
            # Verify health
            health = self._check_memory_scanner_health(memory_scanner)
            return health["status"] == "ok"
        
        except Exception as e:
            self.logger.error(f"Error healing memory scanner: {e}")
            return False
    
    def _heal_recon_module(self, recon_module) -> bool:
        """
        Attempt to heal reconnaissance module issues.
        
        Args:
            recon_module: ReconModule instance
            
        Returns:
            True if healing was successful, False otherwise
        """
        if not recon_module:
            return False
            
        try:
            # Reset cache
            if hasattr(recon_module, 'cache'):
                self.logger.info("Resetting recon module cache")
                recon_module.cache = {}
                recon_module.cache_times = {}
            
            # Reinitialize WMI for Windows
            if (hasattr(recon_module, 'is_windows') and 
                recon_module.is_windows and 
                hasattr(recon_module, 'wmi_client')):
                try:
                    self.logger.info("Reinitializing WMI client")
                    import wmi
                    recon_module.wmi_client = wmi.WMI(timeout=10)
                except Exception as e:
                    self.logger.warning(f"Failed to reinitialize WMI client: {e}")
            
            # Check functionality
            health = self._check_recon_health(recon_module)
            return health["status"] == "ok"
        
        except Exception as e:
            self.logger.error(f"Error healing recon module: {e}")
            return False
    
    def _heal_peer_network(self, peer_network) -> bool:
        """
        Attempt to heal peer network issues.
        
        Args:
            peer_network: PeerNetwork instance
            
        Returns:
            True if healing was successful, False otherwise
        """
        if not peer_network:
            return False
            
        try:
            # Stop and restart peer network
            self.logger.info("Restarting peer network")
            
            # First stop
            if hasattr(peer_network, 'stop') and hasattr(peer_network, 'running') and peer_network.running:
                peer_network.stop()
            
            # Wait a moment
            time.sleep(1)
            
            # Then start
            if hasattr(peer_network, 'start'):
                peer_network.start()
            
            # Check communicator
            if (hasattr(peer_network, 'communicator') and 
                peer_network.communicator and 
                hasattr(peer_network.communicator, 'stop_listener')):
                
                # Restart listener
                self.logger.info("Restarting peer communicator")
                peer_network.communicator.stop_listener()
                time.sleep(1)
                
                if hasattr(peer_network.communicator, 'start_listener'):
                    peer_network.communicator.start_listener()
            
            # Check final health
            health = self._check_peer_network_health(peer_network)
            return health["status"] == "ok"
        
        except Exception as e:
            self.logger.error(f"Error healing peer network: {e}")
            return False