#!/usr/bin/env python3
# system_tools.py - System Utilities and Monitoring for Haven + Omega Framework
# Part of the Unified AI Caviar-Powered Cybersecurity Platform
#
# Provides platform-independent system interaction capabilities including:
# - Process monitoring and management
# - Memory and resource management
# - File system monitoring
# - Registry monitoring (Windows)
# - Privilege and permission management
# - System metrics collection
# - Resource throttling and optimization

import os
import sys
import time
import signal
import logging
import tempfile
import platform
import threading
import subprocess
import traceback
from typing import Dict, List, Any, Optional, Union, Tuple, Set, Callable
from datetime import datetime, timedelta
from contextlib import contextmanager

try:
    # Core dependencies
    import psutil
    
    # Platform-specific modules
    if platform.system() == "Windows":
        import ctypes
        import winreg
        from ctypes import wintypes

        # Windows-specific access to process and system info
        try:
            import win32api
            import win32con
            import win32process
            import win32security
            import win32file
            import win32event
            HAVE_WIN32 = True
        except ImportError:
            HAVE_WIN32 = False
            
        # Windows Management Instrumentation
        try:
            import wmi
            HAVE_WMI = True
        except ImportError:
            HAVE_WMI = False
    
    elif platform.system() == "Linux":
        # Linux-specific capabilities
        try:
            import resource
            HAVE_RESOURCE = True
        except ImportError:
            HAVE_RESOURCE = False
            
        try:
            import pwd
            import grp
            HAVE_PWD_GRP = True
        except ImportError:
            HAVE_PWD_GRP = False
            
    elif platform.system() == "Darwin":  # macOS
        try:
            import resource
            HAVE_RESOURCE = True
        except ImportError:
            HAVE_RESOURCE = False
        
        # Try to get macOS-specific frameworks via subprocess
        HAVE_SYSCTL = subprocess.call(["which", "sysctl"], stdout=subprocess.PIPE) == 0

except ImportError as e:
    raise ImportError(f"Required package not installed: {e}. Run 'pip install psutil'")

class SystemTools:
    """
    Comprehensive system utilities and monitoring tools for the Haven + Omega framework.
    
    Provides platform-independent interfaces for system interaction including:
    - Process control and monitoring
    - Resource management and throttling
    - System metrics collection
    - File system monitoring
    - Registry monitoring (Windows)
    - Privilege management
    """
    
    def __init__(self, logger: Optional[logging.Logger] = None):
        """
        Initialize system tools.
        
        Args:
            logger: Logger instance for logging
        """
        # Set up logger
        self.logger = logger or logging.getLogger(__name__)
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)
        
        # Identify platform and architecture
        self.system = platform.system()
        self.release = platform.release()
        self.version = platform.version()
        self.machine = platform.machine()
        self.processor = platform.processor()
        
        # Quick access flags for platform identification
        self.is_windows = self.system == "Windows"
        self.is_linux = self.system == "Linux"
        self.is_macos = self.system == "Darwin"
        self.is_64bit = sys.maxsize > 2**32
        
        # Track boot time for uptime calculations
        self.boot_time = psutil.boot_time()
        
        # Initialize performance counters
        self.prev_cpu_times = psutil.cpu_times()
        self.prev_cpu_measure_time = time.time()
        
        # For process tracking
        self.monitored_processes = {}
        
        # Initialize Windows-specific tools
        if self.is_windows:
            self._init_windows()
        
        # Initialize Linux-specific tools
        elif self.is_linux:
            self._init_linux()
        
        # Initialize macOS-specific tools
        elif self.is_macos:
            self._init_macos()
        
        self.logger.debug(f"SystemTools initialized for {self.system} {self.release} ({self.machine})")
    
    def _init_windows(self) -> None:
        """Initialize Windows-specific functionality."""
        self.windows_version_info = sys.getwindowsversion() if self.is_windows else None
        
        # Initialize WMI client if available
        self.wmi_client = None
        if HAVE_WMI:
            try:
                self.wmi_client = wmi.WMI(timeout=10)
                self.logger.debug("WMI client initialized")
            except Exception as e:
                self.logger.warning(f"Failed to initialize WMI: {e}")
        
        # Check for User Account Control (UAC) status
        self.uac_enabled = False
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, 
                              r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System") as key:
                self.uac_enabled = winreg.QueryValueEx(key, "EnableLUA")[0] != 0
        except Exception:
            pass
        
        # Prepare process priority mappings
        self.win_priority_map = {
            "idle": psutil.IDLE_PRIORITY_CLASS,
            "below_normal": psutil.BELOW_NORMAL_PRIORITY_CLASS,
            "normal": psutil.NORMAL_PRIORITY_CLASS,
            "above_normal": psutil.ABOVE_NORMAL_PRIORITY_CLASS,
            "high": psutil.HIGH_PRIORITY_CLASS,
            "realtime": psutil.REALTIME_PRIORITY_CLASS
        }
    
    def _init_linux(self) -> None:
        """Initialize Linux-specific functionality."""
        # Get distribution info if available
        self.linux_distribution = {}
        try:
            # Try using distro package
            import distro
            self.linux_distribution = {
                "id": distro.id(),
                "version": distro.version(),
                "name": distro.name(),
                "codename": distro.codename()
            }
        except ImportError:
            # Fallback to reading /etc/os-release
            try:
                if os.path.exists("/etc/os-release"):
                    with open("/etc/os-release", "r") as f:
                        for line in f:
                            if "=" in line:
                                key, value = line.split("=", 1)
                                self.linux_distribution[key.strip()] = value.strip().strip('"')
            except Exception as e:
                self.logger.debug(f"Error getting Linux distribution info: {e}")
        
        # Prepare process priority mappings
        self.linux_priority_map = {
            "idle": 19,
            "very_low": 15,
            "low": 10,
            "below_normal": 5,
            "normal": 0,
            "above_normal": -5,
            "high": -10,
            "very_high": -15,
            "realtime": -20
        }
    
    def _init_macos(self) -> None:
        """Initialize macOS-specific functionality."""
        # Get macOS version details
        self.macos_version = {}
        try:
            version_str = subprocess.check_output(["sw_vers", "-productVersion"]).decode().strip()
            build_str = subprocess.check_output(["sw_vers", "-buildVersion"]).decode().strip()
            
            self.macos_version = {
                "version": version_str,
                "build": build_str
            }
        except Exception as e:
            self.logger.debug(f"Error getting macOS version info: {e}")
        
        # Prepare process priority mappings (same as Linux)
        self.macos_priority_map = {
            "idle": 19,
            "very_low": 15,
            "low": 10,
            "below_normal": 5,
            "normal": 0,
            "above_normal": -5,
            "high": -10,
            "very_high": -15,
            "realtime": -20
        }
    
    #
    # System Information Methods
    #
    
    def get_system_info(self) -> Dict[str, Any]:
        """
        Get comprehensive system information.
        
        Returns:
            Dictionary containing system information
        """
        info = {
            "platform": {
                "system": self.system,
                "release": self.release,
                "version": self.version,
                "machine": self.machine,
                "processor": self.processor
            },
            "python": {
                "version": platform.python_version(),
                "implementation": platform.python_implementation(),
                "compiler": platform.python_compiler(),
                "build": platform.python_build()
            },
            "time": {
                "boot_time": self.boot_time,
                "uptime": self.get_system_uptime(),
                "current_time": time.time()
            }
        }
        
        # Add CPU information
        try:
            cpu_info = {
                "physical_cores": psutil.cpu_count(logical=False),
                "logical_cores": psutil.cpu_count(logical=True),
                "current_frequency": psutil.cpu_freq(),
                "percent_usage": psutil.cpu_percent(interval=0.1, percpu=True)
            }
            
            # Get CPU name on different platforms
            if self.is_windows:
                if HAVE_WMI and self.wmi_client:
                    for processor in self.wmi_client.Win32_Processor():
                        cpu_info["name"] = processor.Name
                        break
            elif self.is_linux:
                try:
                    with open("/proc/cpuinfo", "r") as f:
                        for line in f:
                            if "model name" in line:
                                cpu_info["name"] = line.split(":")[1].strip()
                                break
                except Exception:
                    pass
            elif self.is_macos:
                try:
                    output = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"]).decode().strip()
                    cpu_info["name"] = output
                except Exception:
                    pass
            
            info["cpu"] = cpu_info
        except Exception as e:
            self.logger.warning(f"Error getting CPU info: {e}")
        
        # Add memory information
        try:
            memory = psutil.virtual_memory()
            info["memory"] = {
                "total": memory.total,
                "available": memory.available,
                "used": memory.used,
                "free": memory.free,
                "percent_used": memory.percent
            }
            
            swap = psutil.swap_memory()
            info["swap"] = {
                "total": swap.total,
                "used": swap.used,
                "free": swap.free,
                "percent_used": swap.percent
            }
        except Exception as e:
            self.logger.warning(f"Error getting memory info: {e}")
        
        # Add disk information
        try:
            disks = []
            for partition in psutil.disk_partitions():
                try:
                    usage = psutil.disk_usage(partition.mountpoint)
                    disk_info = {
                        "device": partition.device,
                        "mountpoint": partition.mountpoint,
                        "fstype": partition.fstype,
                        "opts": partition.opts,
                        "total": usage.total,
                        "used": usage.used,
                        "free": usage.free,
                        "percent_used": usage.percent
                    }
                    disks.append(disk_info)
                except PermissionError:
                    # Skip if we can't access
                    continue
            
            info["disks"] = disks
        except Exception as e:
            self.logger.warning(f"Error getting disk info: {e}")
        
        # Add network information
        try:
            network_io = psutil.net_io_counters(pernic=True)
            network_info = {}
            
            for nic, io_counters in network_io.items():
                network_info[nic] = io_counters._asdict()
            
            info["network_io"] = network_info
        except Exception as e:
            self.logger.warning(f"Error getting network I/O info: {e}")
        
        # Add platform-specific information
        if self.is_windows:
            info["windows"] = {
                "win_version": {
                    "major": self.windows_version_info.major,
                    "minor": self.windows_version_info.minor,
                    "build": self.windows_version_info.build,
                    "platform": self.windows_version_info.platform,
                    "service_pack": self.windows_version_info.service_pack
                },
                "uac_enabled": self.uac_enabled
            }
        elif self.is_linux:
            info["linux"] = self.linux_distribution
        elif self.is_macos:
            info["macos"] = self.macos_version
        
        return info
    
    def get_system_metrics(self) -> Dict[str, Any]:
        """
        Get current system performance metrics.
        
        Returns:
            Dictionary containing system metrics
        """
        metrics = {
            "timestamp": time.time(),
            "cpu": {
                "percent": self.get_cpu_load(),
                "per_cpu_percent": psutil.cpu_percent(interval=0.1, percpu=True),
                "context_switches": psutil.cpu_stats().ctx_switches,
                "interrupts": psutil.cpu_stats().interrupts,
                "soft_interrupts": psutil.cpu_stats().soft_interrupts
            },
            "memory": {
                "percent": self.get_memory_usage(),
                "used": psutil.virtual_memory().used,
                "available": psutil.virtual_memory().available
            },
            "disk": {},
            "network": {}
        }
        
        # Add disk I/O metrics
        try:
            disk_io = psutil.disk_io_counters(perdisk=True)
            for disk, io_counters in disk_io.items():
                metrics["disk"][disk] = io_counters._asdict()
                
            # Add overall disk usage metrics
            metrics["disk"]["usage"] = {}
            for partition in psutil.disk_partitions():
                try:
                    usage = psutil.disk_usage(partition.mountpoint)
                    metrics["disk"]["usage"][partition.mountpoint] = {
                        "total": usage.total,
                        "used": usage.used,
                        "free": usage.free,
                        "percent": usage.percent
                    }
                except PermissionError:
                    continue
        except Exception as e:
            self.logger.debug(f"Error getting disk metrics: {e}")
        
        # Add network I/O metrics
        try:
            net_io = psutil.net_io_counters(pernic=True)
            for nic, io_counters in net_io.items():
                metrics["network"][nic] = io_counters._asdict()
        except Exception as e:
            self.logger.debug(f"Error getting network metrics: {e}")
        
        # Add additional CPU time metrics
        try:
            current_time = time.time()
            current_cpu_times = psutil.cpu_times()
            time_diff = current_time - self.prev_cpu_measure_time
            
            if time_diff >= 0.1:  # Ensure meaningful time difference
                cpu_times_diff = {}
                for field in current_cpu_times._fields:
                    prev_value = getattr(self.prev_cpu_times, field)
                    current_value = getattr(current_cpu_times, field)
                    cpu_times_diff[field] = current_value - prev_value
                
                metrics["cpu"]["time_percent"] = {
                    k: v / time_diff * 100 for k, v in cpu_times_diff.items()
                }
                
                # Update previous values
                self.prev_cpu_times = current_cpu_times
                self.prev_cpu_measure_time = current_time
        except Exception as e:
            self.logger.debug(f"Error calculating CPU time metrics: {e}")
        
        return metrics
    
    #
    # System Resource Methods
    #
    
    def get_cpu_load(self) -> float:
        """
        Get current CPU load percentage across all cores.
        
        Returns:
            CPU usage as a percentage (0-100)
        """
        return psutil.cpu_percent(interval=1)
    
    def get_cpu_load_per_core(self) -> List[float]:
        """
        Get current CPU load percentage for each core.
        
        Returns:
            List of CPU percentages, one per core
        """
        return psutil.cpu_percent(interval=1, percpu=True)
    
    def get_cpu_times(self) -> Dict[str, float]:
        """
        Get detailed CPU time statistics.
        
        Returns:
            Dictionary with CPU times (user, system, idle, etc.)
        """
        cpu_times = psutil.cpu_times()
        return {field: getattr(cpu_times, field) for field in cpu_times._fields}
    
    def get_memory_usage(self) -> float:
        """
        Get current memory usage percentage.
        
        Returns:
            Memory usage as a percentage (0-100)
        """
        return psutil.virtual_memory().percent
    
    def get_detailed_memory_info(self) -> Dict[str, int]:
        """
        Get detailed memory usage information.
        
        Returns:
            Dictionary with memory details (total, available, used, free, etc.)
        """
        mem = psutil.virtual_memory()
        return {field: getattr(mem, field) for field in mem._fields}
    
    def get_system_uptime(self) -> float:
        """
        Get system uptime in seconds.
        
        Returns:
            System uptime in seconds
        """
        return time.time() - self.boot_time
    
    def format_uptime(self, seconds: Optional[float] = None) -> str:
        """
        Format uptime into a human-readable string.
        
        Args:
            seconds: Uptime in seconds, or None to use current uptime
        
        Returns:
            Formatted uptime string (e.g., "3 days, 12 hours, 5 minutes")
        """
        if seconds is None:
            seconds = self.get_system_uptime()
        
        # Convert to timedelta for easy formatting
        delta = timedelta(seconds=seconds)
        
        days = delta.days
        hours, remainder = divmod(delta.seconds, 3600)
        minutes, seconds = divmod(remainder, 60)
        
        parts = []
        if days:
            parts.append(f"{days} day{'s' if days != 1 else ''}")
        if hours:
            parts.append(f"{hours} hour{'s' if hours != 1 else ''}")
        if minutes:
            parts.append(f"{minutes} minute{'s' if minutes != 1 else ''}")
        if seconds or not parts:
            parts.append(f"{seconds} second{'s' if seconds != 1 else ''}")
        
        return ", ".join(parts)
    
    def is_legacy_host(self) -> bool:
        """
        Check if the system is a legacy/low-resource host.
        
        Returns:
            True if the system is considered legacy, False otherwise
        """
        # Consider a system legacy if it has less than 2GB RAM or 2 or fewer CPU cores
        mem = psutil.virtual_memory().total
        cpu_count = psutil.cpu_count(logical=False) or psutil.cpu_count(logical=True)
        
        # Check if either condition is met
        is_legacy = (mem < 2 * 1024**3) or (cpu_count <= 2)
        
        # Also consider older OS versions as legacy
        if self.is_windows:
            # Windows 7 or older
            is_legacy = is_legacy or (
                self.windows_version_info.major < 10 or 
                (self.windows_version_info.major == 10 and self.windows_version_info.build < 10000)
            )
        elif self.is_linux:
            # Check kernel version
            try:
                kernel_version = [int(x) for x in self.release.split(".")[:2]]
                if kernel_version[0] < 3 or (kernel_version[0] == 3 and kernel_version[1] < 10):
                    is_legacy = True
            except (ValueError, IndexError):
                pass
        elif self.is_macos:
            # macOS version older than 10.13 (High Sierra)
            try:
                version_parts = self.macos_version.get("version", "").split(".")
                if version_parts and (
                    int(version_parts[0]) < 10 or 
                    (int(version_parts[0]) == 10 and int(version_parts[1]) < 13)
                ):
                    is_legacy = True
            except (ValueError, IndexError):
                pass
        
        return is_legacy
    
    def get_resource_limits(self) -> Dict[str, Dict[str, int]]:
        """
        Get system resource limits.
        
        Returns:
            Dictionary of resource limits (soft and hard limits)
        """
        limits = {}
        
        if self.is_linux or self.is_macos:
            if HAVE_RESOURCE:
                # Get standard resource limits
                resource_types = [
                    "RLIMIT_CPU", "RLIMIT_FSIZE", "RLIMIT_DATA", "RLIMIT_STACK",
                    "RLIMIT_CORE", "RLIMIT_NOFILE", "RLIMIT_AS", "RLIMIT_RSS",
                    "RLIMIT_NPROC", "RLIMIT_MEMLOCK"
                ]
                
                for res_type in resource_types:
                    if hasattr(resource, res_type):
                        try:
                            res_id = getattr(resource, res_type)
                            soft, hard = resource.getrlimit(res_id)
                            limits[res_type] = {"soft": soft, "hard": hard}
                        except (AttributeError, ValueError, resource.error):
                            pass
        
        elif self.is_windows:
            # Windows doesn't have the same concept of resource limits
            # but we can get some system-wide limits
            try:
                if HAVE_WMI and self.wmi_client:
                    # Get maximum process count
                    os_info = self.wmi_client.Win32_OperatingSystem()[0]
                    limits["max_processes"] = {"soft": os_info.MaxNumberOfProcesses, "hard": os_info.MaxNumberOfProcesses}
                    
                    # Get memory limits
                    mem_info = psutil.virtual_memory()
                    limits["memory"] = {"total": mem_info.total, "available": mem_info.available}
                    
                    # Get handle limits
                    sys_info = self.wmi_client.Win32_ComputerSystem()[0]
                    limits["handles"] = {"max_per_process": 16777216}  # Default max for modern Windows
            except Exception as e:
                self.logger.debug(f"Error getting Windows resource limits: {e}")
        
        return limits
    
    #
    # Privilege Management Methods
    #
    
    def is_admin(self) -> bool:
        """
        Check if the current process has administrator/root privileges.
        
        Returns:
            True if process has admin privileges, False otherwise
        """
        if self.is_windows:
            try:
                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:
                # If ctypes method fails, try other approaches
                import ctypes.wintypes
                try:
                    # Get current process token
                    process = ctypes.windll.kernel32.GetCurrentProcess()
                    token = ctypes.wintypes.HANDLE()
                    res = ctypes.windll.advapi32.OpenProcessToken(
                        process, 
                        0x0008,  # TOKEN_QUERY
                        ctypes.byref(token)
                    )
                    if not res:
                        return False
                    
                    # Check for administrator SID
                    elevation = ctypes.wintypes.DWORD()
                    res = ctypes.windll.advapi32.GetTokenInformation(
                        token,
                        20,  # TokenElevation
                        ctypes.byref(elevation),
                        ctypes.sizeof(elevation),
                        ctypes.byref(ctypes.wintypes.DWORD())
                    )
                    
                    ctypes.windll.kernel32.CloseHandle(token)
                    
                    return bool(res and elevation.value)
                except Exception:
                    return False
        else:
            # For Unix-like systems, check effective user ID
            return os.geteuid() == 0
    
    def get_current_user(self) -> Dict[str, Any]:
        """
        Get information about the current user.
        
        Returns:
            Dictionary with user information
        """
        user_info = {
            "username": os.getlogin() if hasattr(os, 'getlogin') else os.environ.get('USER', 'unknown'),
            "uid": os.getuid() if hasattr(os, 'getuid') else None,
            "gid": os.getgid() if hasattr(os, 'getgid') else None,
            "home": os.path.expanduser("~"),
            "admin": self.is_admin()
        }
        
        if self.is_linux or self.is_macos:
            if HAVE_PWD_GRP:
                try:
                    pw_record = pwd.getpwuid(os.getuid())
                    user_info.update({
                        "username": pw_record.pw_name,
                        "shell": pw_record.pw_shell,
                        "gecos": pw_record.pw_gecos
                    })
                    
                    # Get group membership
                    groups = []
                    for group in grp.getgrall():
                        if user_info["username"] in group.gr_mem:
                            groups.append(group.gr_name)
                    
                    user_info["groups"] = groups
                except Exception as e:
                    self.logger.debug(f"Error getting detailed user info: {e}")
        
        elif self.is_windows:
            try:
                if HAVE_WIN32:
                    # Get user SID
                    user_info["sid"] = win32security.GetTokenInformation(
                        win32security.OpenProcessToken(
                            win32process.GetCurrentProcess(),
                            win32security.TOKEN_QUERY
                        ),
                        win32security.TokenUser
                    )[0]
                    
                    # Get domain
                    domain, _, _ = win32security.LookupAccountSid(None, user_info["sid"])
                    user_info["domain"] = domain
                    
                    # Get user groups
                    groups = []
                    token = win32security.OpenProcessToken(
                        win32process.GetCurrentProcess(),
                        win32security.TOKEN_QUERY
                    )
                    for sid in win32security.GetTokenInformation(token, win32security.TokenGroups):
                        try:
                            name, domain, _ = win32security.LookupAccountSid(None, sid[0])
                            groups.append(f"{domain}\\{name}")
                        except Exception:
                            pass
                    
                    user_info["groups"] = groups
            except Exception as e:
                self.logger.debug(f"Error getting Windows user details: {e}")
        
        return user_info
    
    def check_privileges(self) -> Dict[str, bool]:
        """
        Check what specific privileges the current process has.
        
        Returns:
            Dictionary of privilege names and whether they are available
        """
        privileges = {"admin": self.is_admin()}
        
        if self.is_windows and HAVE_WIN32:
            try:
                # Get process token
                hToken = win32security.OpenProcessToken(
                    win32process.GetCurrentProcess(),
                    win32security.TOKEN_QUERY
                )
                
                # Check for specific privileges
                privs_to_check = [
                    "SeBackupPrivilege",      # Backup files and directories
                    "SeDebugPrivilege",       # Debug programs
                    "SeSecurityPrivilege",    # Manage auditing and security log
                    "SeTakeOwnershipPrivilege",  # Take ownership of files
                    "SeLoadDriverPrivilege",  # Load and unload device drivers
                    "SeSystemtimePrivilege",  # Change system time
                    "SeShutdownPrivilege",    # Shut down the system
                    "SeRemoteShutdownPrivilege",  # Force shutdown from a remote system
                    "SeSystemEnvironmentPrivilege",  # Modify firmware environment values
                    "SeSystemProfilePrivilege",  # Profile system performance
                    "SeAssignPrimaryTokenPrivilege"  # Replace a process-level token
                ]
                
                for priv in privs_to_check:
                    try:
                        luid = win32security.LookupPrivilegeValue(None, priv)
                        privileges[priv] = win32security.PrivilegeCheck(
                            hToken,
                            [(luid, win32security.SE_PRIVILEGE_ENABLED)]
                        )[0]
                    except Exception:
                        privileges[priv] = False
            except Exception as e:
                self.logger.debug(f"Error checking Windows privileges: {e}")
        
        elif self.is_linux:
            # On Linux, check for certain capabilities
            try:
                # Check if we can read sensitive files
                privileges["read_shadow"] = os.access("/etc/shadow", os.R_OK)
                privileges["read_sudoers"] = os.access("/etc/sudoers", os.R_OK)
                
                # Check if we can write to system directories
                privileges["write_bin"] = os.access("/bin", os.W_OK)
                privileges["write_sbin"] = os.access("/sbin", os.W_OK)
                
                # Check if we can interact with kernel modules
                privileges["load_modules"] = os.access("/sys/module", os.W_OK)
            except Exception as e:
                self.logger.debug(f"Error checking Linux privileges: {e}")
        
        return privileges
    
    def elevate_privileges(self) -> bool:
        """
        Attempt to elevate privileges if possible.
        
        Returns:
            True if elevation succeeded, False otherwise
        """
        # Already elevated?
        if self.is_admin():
            return True
        
        success = False
        
        if self.is_windows:
            try:
                # Use ShellExecute to trigger UAC prompt
                if HAVE_WIN32:
                    executable = sys.executable
                    params = " ".join(sys.argv)
                    
                    # Request elevation
                    ret = win32api.ShellExecute(
                        0,
                        "runas",
                        executable,
                        params,
                        None,
                        1  # SW_NORMAL
                    )
                    
                    # If ShellExecute returns > 32, it succeeded
                    if ret > 32:
                        success = True
                        # Current process should exit after new elevated process starts
                        sys.exit(0)
                else:
                    # Fall back to ctypes
                    ctypes.windll.shell32.ShellExecuteW(
                        None,
                        "runas",
                        sys.executable,
                        " ".join(sys.argv),
                        None,
                        1  # SW_NORMAL
                    )
                    sys.exit(0)
            except Exception as e:
                self.logger.warning(f"Failed to elevate privileges: {e}")
        
        elif self.is_linux or self.is_macos:
            try:
                # Try using sudo to elevate
                if os.path.exists("/usr/bin/sudo"):
                    cmd = ["sudo", "-k"]  # Reset credentials first
                    subprocess.call(cmd)
                    
                    # Now try to elevate
                    cmd = ["sudo"]
                    cmd.extend([sys.executable])
                    cmd.extend(sys.argv)
                    
                    # Execute and exit
                    os.execvp("sudo", cmd)
                    # If execvp succeeds, we won't reach here
            except Exception as e:
                self.logger.warning(f"Failed to elevate privileges: {e}")
        
        return success
    
    #
    # Process Management Methods
    #
    
    def get_process_list(self) -> List[Dict[str, Any]]:
        """
        Get information about all running processes.
        
        Returns:
            List of process information dictionaries
        """
        processes = []
        for proc in psutil.process_iter(['pid', 'name', 'username', 'cmdline', 'status', 'create_time']):
            try:
                pinfo = proc.as_dict()
                
                # Add additional info
                with proc.oneshot():
                    try:
                        pinfo['cpu_percent'] = proc.cpu_percent(interval=0.1)
                        pinfo['memory_percent'] = proc.memory_percent()
                        pinfo['memory_info'] = proc.memory_info()._asdict()
                        pinfo['num_threads'] = proc.num_threads()
                        pinfo['io_counters'] = proc.io_counters()._asdict() if hasattr(proc, 'io_counters') else None
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
                
                processes.append(pinfo)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        
        return processes
    
    def get_process_by_pid(self, pid: int) -> Optional[Dict[str, Any]]:
        """
        Get detailed information about a specific process.
        
        Args:
            pid: Process ID
        
        Returns:
            Process information dictionary or None if not found
        """
        try:
            proc = psutil.Process(pid)
            pinfo = proc.as_dict()
            
            # Add more detailed information
            with proc.oneshot():
                try:
                    # CPU and memory usage
                    pinfo['cpu_percent'] = proc.cpu_percent(interval=0.1)
                    pinfo['memory_percent'] = proc.memory_percent()
                    pinfo['memory_info'] = proc.memory_info()._asdict()
                    
                    # Thread and file information
                    pinfo['num_threads'] = proc.num_threads()
                    pinfo['threads'] = [t._asdict() for t in proc.threads()]
                    
                    # Open files
                    try:
                        pinfo['open_files'] = [f._asdict() for f in proc.open_files()]
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pinfo['open_files'] = None
                    
                    # Connections
                    try:
                        pinfo['connections'] = [c._asdict() for c in proc.connections()]
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pinfo['connections'] = None
                    
                    # IO counters
                    try:
                        pinfo['io_counters'] = proc.io_counters()._asdict()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pinfo['io_counters'] = None
                    
                    # Environment (might be sensitive, skip in some cases)
                    if self.is_admin() and pid == os.getpid():
                        try:
                            pinfo['environ'] = proc.environ()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pinfo['environ'] = None
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            
            return pinfo
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return None
    
    def find_processes_by_name(self, name: str) -> List[Dict[str, Any]]:
        """
        Find processes matching a name pattern.
        
        Args:
            name: Process name or pattern to match
        
        Returns:
            List of matching process information dictionaries
        """
        matching_processes = []
        
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                # Check if name matches 
                if name.lower() in proc.info['name'].lower():
                    matching_processes.append(self.get_process_by_pid(proc.pid))
                elif proc.info['cmdline']:
                    # Also check command line
                    cmdline = " ".join([str(arg) for arg in proc.info['cmdline']])
                    if name.lower() in cmdline.lower():
                        matching_processes.append(self.get_process_by_pid(proc.pid))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        return [p for p in matching_processes if p is not None]
    
    def kill_process(self, pid: int, force: bool = False) -> bool:
        """
        Kill a process by PID.
        
        Args:
            pid: Process ID to kill
            force: Use SIGKILL/TerminateProcess instead of normal termination
        
        Returns:
            True if successful, False otherwise
        """
        try:
            process = psutil.Process(pid)
            
            if force:
                # Force kill the process
                if self.is_windows:
                    process.kill()
                else:
                    os.kill(pid, signal.SIGKILL)
            else:
                # Normal termination
                process.terminate()
                
                # Wait for process to terminate
                try:
                    process.wait(timeout=5)
                except psutil.TimeoutExpired:
                    # Process didn't terminate, force kill
                    process.kill()
            
            return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, ProcessLookupError) as e:
            self.logger.warning(f"Failed to kill process {pid}: {e}")
            return False
    
    def set_process_priority(self, pid: int, priority: str) -> bool:
        """
        Set the priority level of a process.
        
        Args:
            pid: Process ID
            priority: Priority level (idle, below_normal, normal, above_normal, high, realtime)
        
        Returns:
            True if successful, False otherwise
        """
        try:
            proc = psutil.Process(pid)
            
            if self.is_windows:
                # Windows has predefined priority classes
                if priority in self.win_priority_map:
                    proc.nice(self.win_priority_map[priority])
                else:
                    self.logger.warning(f"Invalid priority: {priority}")
                    return False
            elif self.is_linux or self.is_macos:
                # Unix uses nice values from -20 (highest) to 19 (lowest)
                priority_map = self.linux_priority_map if self.is_linux else self.macos_priority_map
                
                if priority in priority_map:
                    proc.nice(priority_map[priority])
                else:
                    self.logger.warning(f"Invalid priority: {priority}")
                    return False
            
            return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError) as e:
            self.logger.warning(f"Failed to set priority for process {pid}: {e}")
            return False
    
    def create_process(self, command: List[str], 
                      working_dir: Optional[str] = None, 
                      env: Optional[Dict[str, str]] = None,
                      stdin=None, stdout=None, stderr=None,
                      shell: bool = False) -> Optional[int]:
        """
        Create a new process.
        
        Args:
            command: Command and arguments
            working_dir: Working directory for the process
            env: Environment variables
            stdin, stdout, stderr: Standard I/O handles
            shell: Whether to use shell execution
        
        Returns:
            Process ID if successful, None otherwise
        """
        try:
            process = subprocess.Popen(
                command,
                cwd=working_dir,
                env=env,
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
                shell=shell
            )
            
            return process.pid
        except (OSError, ValueError) as e:
            self.logger.warning(f"Failed to create process: {e}")
            return None
    
    def monitor_process(self, pid: int, interval: float = 1.0, callback: Optional[Callable] = None) -> Dict[str, Any]:
        """
        Start monitoring a process.
        
        Args:
            pid: Process ID to monitor
            interval: Monitoring interval in seconds
            callback: Function to call with process info on each update
        
        Returns:
            Dictionary with monitoring status
        """
        # Check if process exists
        try:
            process = psutil.Process(pid)
            process_name = process.name()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return {"success": False, "error": f"Process {pid} not found or access denied"}
        
        # Check if already monitoring
        if pid in self.monitored_processes:
            self.logger.info(f"Already monitoring process {pid}")
            return {"success": True, "message": f"Already monitoring process {pid} ({process_name})"}
        
        # Define monitoring function
        def monitor_func():
            process_data = []
            
            try:
                proc = psutil.Process(pid)
                start_time = time.time()
                
                while pid in self.monitored_processes and psutil.pid_exists(pid):
                    try:
                        # Get process info
                        with proc.oneshot():
                            cpu_percent = proc.cpu_percent(interval=0)
                            memory_percent = proc.memory_percent()
                            memory_info = proc.memory_info()
                            io_counters = proc.io_counters() if hasattr(proc, 'io_counters') else None
                            num_threads = proc.num_threads()
                            status = proc.status()
                        
                        # Create data point
                        data_point = {
                            "timestamp": time.time(),
                            "cpu_percent": cpu_percent,
                            "memory_percent": memory_percent,
                            "memory_rss": memory_info.rss,
                            "memory_vms": memory_info.vms,
                            "num_threads": num_threads,
                            "status": status
                        }
                        
                        if io_counters:
                            data_point["io_read_bytes"] = io_counters.read_bytes
                            data_point["io_write_bytes"] = io_counters.write_bytes
                        
                        # Store data point
                        process_data.append(data_point)
                        
                        # Trim data if too large (keep last 1000 points)
                        if len(process_data) > 1000:
                            process_data = process_data[-1000:]
                        
                        # Call callback if provided
                        if callback:
                            try:
                                callback(data_point)
                            except Exception as e:
                                self.logger.warning(f"Error in process monitor callback: {e}")
                        
                        # Sleep until next interval
                        time.sleep(interval)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        break
                
                # Process finished or monitoring stopped
                end_time = time.time()
                
                # Update monitored processes info
                self.monitored_processes[pid].update({
                    "running": False,
                    "end_time": end_time,
                    "duration": end_time - start_time,
                    "data_points": len(process_data),
                    "data": process_data
                })
            
            except Exception as e:
                self.logger.error(f"Error in process monitor thread: {e}")
                # Remove from monitored processes
                if pid in self.monitored_processes:
                    self.monitored_processes[pid]["error"] = str(e)
                    self.monitored_processes[pid]["running"] = False
        
        # Start monitoring thread
        monitor_thread = threading.Thread(target=monitor_func, daemon=True)
        monitor_thread.start()
        
        # Store monitoring info
        self.monitored_processes[pid] = {
            "pid": pid,
            "name": process_name,
            "start_time": time.time(),
            "thread": monitor_thread,
            "interval": interval,
            "running": True
        }
        
        return {
            "success": True,
            "message": f"Started monitoring process {pid} ({process_name})"
        }
    
    def stop_monitoring_process(self, pid: int) -> Dict[str, Any]:
        """
        Stop monitoring a process.
        
        Args:
            pid: Process ID to stop monitoring
        
        Returns:
            Dictionary with status and any monitoring statistics
        """
        if pid not in self.monitored_processes:
            return {"success": False, "error": f"Process {pid} is not being monitored"}
        
        # Get monitoring data
        monitoring_data = self.monitored_processes.pop(pid)
        
        # Wait for thread to finish
        if monitoring_data["thread"].is_alive():
            monitoring_data["thread"].join(timeout=2)
        
        # Calculate statistics if we have data
        stats = {"pid": pid, "name": monitoring_data["name"]}
        
        if "data" in monitoring_data and monitoring_data["data"]:
            data = monitoring_data["data"]
            
            # Calculate statistics
            stats.update({
                "duration": monitoring_data.get("duration", 0),
                "data_points": len(data),
                "avg_cpu": sum(d["cpu_percent"] for d in data) / len(data) if data else 0,
                "max_cpu": max(d["cpu_percent"] for d in data) if data else 0,
                "avg_memory": sum(d["memory_percent"] for d in data) / len(data) if data else 0,
                "max_memory": max(d["memory_percent"] for d in data) if data else 0,
                "start_time": monitoring_data["start_time"],
                "end_time": monitoring_data.get("end_time", time.time())
            })
        
        return {
            "success": True,
            "message": f"Stopped monitoring process {pid}",
            "stats": stats
        }
    
    def get_monitoring_data(self, pid: int) -> Dict[str, Any]:
        """
        Get current monitoring data for a process.
        
        Args:
            pid: Process ID
        
        Returns:
            Dictionary with monitoring data and statistics
        """
        if pid not in self.monitored_processes:
            return {"success": False, "error": f"Process {pid} is not being monitored"}
        
        monitoring_data = self.monitored_processes[pid].copy()
        
        # Calculate statistics if we have data
        stats = {"pid": pid, "name": monitoring_data["name"]}
        
        if "data" in monitoring_data and monitoring_data["data"]:
            data = monitoring_data["data"]
            
            # Calculate statistics
            stats.update({
                "duration": time.time() - monitoring_data["start_time"],
                "data_points": len(data),
                "avg_cpu": sum(d["cpu_percent"] for d in data) / len(data) if data else 0,
                "max_cpu": max(d["cpu_percent"] for d in data) if data else 0,
                "avg_memory": sum(d["memory_percent"] for d in data) / len(data) if data else 0,
                "max_memory": max(d["memory_percent"] for d in data) if data else 0,
                "last_update": data[-1]["timestamp"] if data else None
            })
        
        # Don't include the thread object in response
        if "thread" in monitoring_data:
            del monitoring_data["thread"]
        
        return {
            "success": True,
            "monitoring": monitoring_data,
            "stats": stats
        }
    
    #
    # File System Methods
    #
    
    def is_path_accessible(self, path: str, mode: str = 'r') -> bool:
        """
        Check if a path is accessible with given permissions.
        
        Args:
            path: Path to check
            mode: Access mode ('r' for read, 'w' for write, 'x' for execute, or a combination)
        
        Returns:
            True if path is accessible, False otherwise
        """
        if not os.path.exists(path):
            return False
        
        access_mode = 0
        if 'r' in mode:
            access_mode |= os.R_OK
        if 'w' in mode:
            access_mode |= os.W_OK
        if 'x' in mode:
            access_mode |= os.X_OK
        
        return os.access(path, access_mode)
    
    def get_file_info(self, path: str) -> Dict[str, Any]:
        """
        Get detailed information about a file or directory.
        
        Args:
            path: Path to file or directory
        
        Returns:
            Dictionary with file information
        """
        if not os.path.exists(path):
            return {"exists": False, "path": path}
        
        try:
            stat_info = os.stat(path)
            file_info = {
                "exists": True,
                "path": path,
                "is_file": os.path.isfile(path),
                "is_dir": os.path.isdir(path),
                "is_link": os.path.islink(path),
                "size": stat_info.st_size,
                "created": stat_info.st_ctime,
                "modified": stat_info.st_mtime,
                "accessed": stat_info.st_atime,
                "mode": stat_info.st_mode,
                "uid": stat_info.st_uid,
                "gid": stat_info.st_gid
            }
            
            # Get owner and group names
            if self.is_linux or self.is_macos:
                if HAVE_PWD_GRP:
                    try:
                        file_info["owner"] = pwd.getpwuid(stat_info.st_uid).pw_name
                    except KeyError:
                        file_info["owner"] = str(stat_info.st_uid)
                    
                    try:
                        file_info["group"] = grp.getgrgid(stat_info.st_gid).gr_name
                    except KeyError:
                        file_info["group"] = str(stat_info.st_gid)
            
            # Get additional file attributes (Windows)
            if self.is_windows and os.path.isfile(path):
                if HAVE_WIN32:
                    try:
                        # Get file attributes
                        attrs = win32file.GetFileAttributes(path)
                        file_info["attributes"] = {
                            "archive": bool(attrs & win32file.FILE_ATTRIBUTE_ARCHIVE),
                            "compressed": bool(attrs & win32file.FILE_ATTRIBUTE_COMPRESSED),
                            "directory": bool(attrs & win32file.FILE_ATTRIBUTE_DIRECTORY),
                            "encrypted": bool(attrs & win32file.FILE_ATTRIBUTE_ENCRYPTED),
                            "hidden": bool(attrs & win32file.FILE_ATTRIBUTE_HIDDEN),
                            "readonly": bool(attrs & win32file.FILE_ATTRIBUTE_READONLY),
                            "system": bool(attrs & win32file.FILE_ATTRIBUTE_SYSTEM),
                            "temporary": bool(attrs & win32file.FILE_ATTRIBUTE_TEMPORARY)
                        }
                    except Exception as e:
                        self.logger.debug(f"Error getting Windows file attributes: {e}")
            
            # Get hash if it's a file and not too large
            if os.path.isfile(path) and stat_info.st_size < 100 * 1024 * 1024:  # Less than 100MB
                try:
                    file_info["md5"] = self.compute_file_hash(path, "md5")
                    file_info["sha1"] = self.compute_file_hash(path, "sha1")
                except Exception as e:
                    self.logger.debug(f"Error computing file hash: {e}")
            
            return file_info
        
        except Exception as e:
            return {
                "exists": True,
                "path": path,
                "error": str(e)
            }
    
    def compute_file_hash(self, path: str, algorithm: str = "sha256") -> str:
        """
        Compute the hash of a file.
        
        Args:
            path: Path to file
            algorithm: Hash algorithm to use (md5, sha1, sha256, etc.)
        
        Returns:
            Hex digest of the hash
        """
        if not os.path.isfile(path):
            raise ValueError(f"Path is not a file: {path}")
        
        # Select hash algorithm
        hash_func = getattr(hashlib, algorithm.lower(), None)
        if not hash_func:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")
        
        # Compute hash
        h = hash_func()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                h.update(chunk)
        
        return h.hexdigest()
    
    def is_file_locked(self, path: str) -> bool:
        """
        Check if a file is locked or in use.
        
        Args:
            path: Path to file
        
        Returns:
            True if file is locked, False otherwise
        """
        if not os.path.exists(path):
            return False
        
        try:
            if self.is_windows:
                # Try to open the file with exclusive access
                try:
                    if HAVE_WIN32:
                        handle = win32file.CreateFile(
                            path,
                            win32file.GENERIC_READ,
                            0,  # No sharing
                            None,
                            win32file.OPEN_EXISTING,
                            win32file.FILE_ATTRIBUTE_NORMAL,
                            None
                        )
                        win32file.CloseHandle(handle)
                        return False
                    else:
                        # Fallback to Python's file handling
                        with open(path, "a") as f:
                            # If we can open it for writing, it's not locked
                            return False
                except Exception:
                    return True
            else:
                # On Unix, try to get an exclusive lock
                with open(path, "rb") as f:
                    try:
                        # Try to get an exclusive lock
                        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        # If we get here, the file is not locked
                        fcntl.flock(f, fcntl.LOCK_UN)
                        return False
                    except (IOError, OSError):
                        return True
        except Exception:
            # If any error occurs, assume the file is locked or inaccessible
            return True
    
    def create_secure_temp_file(self, data: Optional[bytes] = None) -> Tuple[str, Any]:
        """
        Create a secure temporary file.
        
        Args:
            data: Optional data to write to the file
        
        Returns:
            Tuple of (file path, file object)
        """
        # Create a secure temporary file
        fd, path = tempfile.mkstemp(text=False)
        try:
            # Get file object for the file descriptor
            file_obj = os.fdopen(fd, "wb+")
            
            # Write data if provided
            if data:
                file_obj.write(data)
                file_obj.flush()
                file_obj.seek(0)
            
            return path, file_obj
        except Exception:
            # Clean up on error
            os.close(fd)
            os.unlink(path)
            raise
    
    @contextmanager
    def secure_temp_file(self, data: Optional[bytes] = None) -> str:
        """
        Context manager for secure temporary files.
        
        Args:
            data: Optional data to write to the file
        
        Yields:
            Path to temporary file
        """
        path, file_obj = self.create_secure_temp_file(data)
        try:
            yield path
        finally:
            file_obj.close()
            try:
                os.unlink(path)
            except Exception:
                pass
    
    #
    # Resource Management Methods
    #
    
    def set_process_memory_limit(self, pid: int, max_rss_bytes: int) -> bool:
        """
        Set memory usage limit for a process.
        
        Args:
            pid: Process ID
            max_rss_bytes: Maximum RSS memory usage in bytes
        
        Returns:
            True if successful, False otherwise
        """
        try:
            if self.is_linux and HAVE_RESOURCE:
                # For the current process only
                if pid == os.getpid():
                    resource.setrlimit(resource.RLIMIT_AS, (max_rss_bytes, max_rss_bytes))
                    return True
                else:
                    self.logger.warning("Setting memory limits for other processes requires root/admin privileges")
                    return False
            elif self.is_windows:
                # Windows doesn't support setting memory limits easily
                self.logger.warning("Setting process memory limits not supported on Windows")
                return False
            else:
                self.logger.warning("Setting process memory limits not implemented for this platform")
                return False
        except Exception as e:
            self.logger.warning(f"Failed to set memory limit: {e}")
            return False
    
    def set_process_cpu_affinity(self, pid: int, cpu_list: List[int]) -> bool:
        """
        Set CPU affinity for a process.
        
        Args:
            pid: Process ID
            cpu_list: List of CPU indices to allow the process to run on
        
        Returns:
            True if successful, False otherwise
        """
        try:
            process = psutil.Process(pid)
            process.cpu_affinity(cpu_list)
            return True
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            self.logger.warning(f"Failed to set CPU affinity for process {pid}: {e}")
            return False
        except AttributeError:
            self.logger.warning("CPU affinity not supported on this platform")
            return False
    
    def process_memory_growth(self, pid: int, interval: float = 1.0, samples: int = 10) -> Dict[str, Any]:
        """
        Monitor memory growth of a process over time.
        
        Args:
            pid: Process ID
            interval: Sampling interval in seconds
            samples: Number of samples to take
        
        Returns:
            Dictionary with memory growth statistics
        """
        try:
            process = psutil.Process(pid)
            memory_samples = []
            
            # Take memory samples
            for _ in range(samples):
                try:
                    memory_info = process.memory_info()
                    memory_samples.append({
                        "timestamp": time.time(),
                        "rss": memory_info.rss,
                        "vms": memory_info.vms
                    })
                    time.sleep(interval)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    break
            
            if len(memory_samples) < 2:
                return {"error": "Insufficient samples collected"}
            
            # Calculate growth metrics
            first_sample = memory_samples[0]
            last_sample = memory_samples[-1]
            time_diff = last_sample["timestamp"] - first_sample["timestamp"]
            
            # RSS growth
            rss_diff = last_sample["rss"] - first_sample["rss"]
            rss_growth_rate = rss_diff / time_diff if time_diff > 0 else 0
            
            # VMS growth
            vms_diff = last_sample["vms"] - first_sample["vms"]
            vms_growth_rate = vms_diff / time_diff if time_diff > 0 else 0
            
            # Calculate trends using linear regression
            if len(memory_samples) >= 3:
                x = [s["timestamp"] - first_sample["timestamp"] for s in memory_samples]
                y_rss = [s["rss"] for s in memory_samples]
                y_vms = [s["vms"] for s in memory_samples]
                
                # Simple linear regression for RSS
                n = len(x)
                sum_x = sum(x)
                sum_y_rss = sum(y_rss)
                sum_xy_rss = sum(x[i] * y_rss[i] for i in range(n))
                sum_xx = sum(xi * xi for xi in x)
                
                # Calculate slope (bytes per second)
                if sum_xx - sum_x * sum_x / n != 0:
                    rss_slope = (sum_xy_rss - sum_x * sum_y_rss / n) / (sum_xx - sum_x * sum_x / n)
                else:
                    rss_slope = 0
                
                # Simple linear regression for VMS
                sum_y_vms = sum(y_vms)
                sum_xy_vms = sum(x[i] * y_vms[i] for i in range(n))
                
                # Calculate slope (bytes per second)
                if sum_xx - sum_x * sum_x / n != 0:
                    vms_slope = (sum_xy_vms - sum_x * sum_y_vms / n) / (sum_xx - sum_x * sum_x / n)
                else:
                    vms_slope = 0
            else:
                rss_slope = rss_growth_rate
                vms_slope = vms_growth_rate
            
            return {
                "pid": pid,
                "process_name": process.name(),
                "samples": len(memory_samples),
                "duration": time_diff,
                "initial_rss": first_sample["rss"],
                "final_rss": last_sample["rss"],
                "rss_diff": rss_diff,
                "rss_growth_rate": rss_growth_rate,
                "rss_growth_slope": rss_slope,
                "initial_vms": first_sample["vms"],
                "final_vms": last_sample["vms"],
                "vms_diff": vms_diff,
                "vms_growth_rate": vms_growth_rate,
                "vms_growth_slope": vms_slope,
                "sample_data": memory_samples
            }
            
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            return {"error": str(e)}
    
    def watchdog_timer(self, timeout: int, callback: Callable, *args, **kwargs) -> threading.Timer:
        """
        Create a watchdog timer that executes a callback after a timeout.
        
        Args:
            timeout: Timeout in seconds
            callback: Function to call on timeout
            *args, **kwargs: Arguments to pass to the callback
        
        Returns:
            Watchdog timer object (call cancel() to disable)
        """
        timer = threading.Timer(timeout, callback, args=args, kwargs=kwargs)
        timer.daemon = True
        timer.start()
        return timer

# Legacy interface for backward compatibility
def is_admin() -> bool:
    """
    Check if the process has administrator/root privileges.
    
    Returns:
        True if process has admin privileges, False otherwise
    """
    return SystemTools().is_admin()

def get_cpu_load() -> float:
    """
    Get current CPU load percentage.
    
    Returns:
        CPU usage as a percentage (0-100)
    """
    return SystemTools().get_cpu_load()

def get_memory_usage() -> float:
    """
    Get current memory usage percentage.
    
    Returns:
        Memory usage as a percentage (0-100)
    """
    return SystemTools().get_memory_usage()

def get_system_uptime() -> float:
    """
    Get system uptime in seconds.
    
    Returns:
        System uptime in seconds
    """
    return SystemTools().get_system_uptime()

def is_legacy_host() -> bool:
    """
    Check if the system is a legacy/low-resource host.
    
    Returns:
        True if the system is considered legacy, False otherwise
    """
    return SystemTools().is_legacy_host()

# Example usage
if __name__ == "__main__":
    # Configure logging
    logging.basicConfig(level=logging.DEBUG, 
                       format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    
    # Create system tools instance
    system_tools = SystemTools()
    
    # Print basic system information
    print(f"System: {system_tools.system}")
    print(f"Release: {system_tools.release}")
    print(f"Machine: {system_tools.machine}")
    print(f"Processor: {system_tools.processor}")
    print(f"Admin privileges: {system_tools.is_admin()}")
    print(f"System uptime: {system_tools.format_uptime()}")
    print(f"Legacy host: {system_tools.is_legacy_host()}")
    print(f"CPU load: {system_tools.get_cpu_load():.1f}%")
    print(f"Memory usage: {system_tools.get_memory_usage():.1f}%")
    
    # Print current user information
    user_info = system_tools.get_current_user()
    print(f"\nCurrent user: {user_info['username']}")
    if 'uid' in user_info and user_info['uid'] is not None:
        print(f"UID: {user_info['uid']}")
    
    # Print privileges
    privileges = system_tools.check_privileges()
    print("\nPrivileges:")
    for priv, available in privileges.items():
        print(f"  {priv}: {'Yes' if available else 'No'}")
    
    # Print process statistics
    processes = system_tools.get_process_list()
    print(f"\nRunning processes: {len(processes)}")
    
    # Print top 5 processes by CPU usage
    top_processes = sorted(processes, key=lambda p: p.get('cpu_percent', 0), reverse=True)[:5]
    print("\nTop processes by CPU usage:")
    for proc in top_processes:
        print(f"  {proc['pid']}: {proc['name']} - CPU: {proc.get('cpu_percent', 0):.1f}%, "
              f"Memory: {proc.get('memory_percent', 0):.1f}%")
    
    # Print system metrics
    metrics = system_tools.get_system_metrics()
    print("\nSystem metrics:")
    print(f"  CPU usage: {metrics['cpu']['percent']:.1f}%")
    print(f"  Memory usage: {metrics['memory']['percent']:.1f}%")
    print(f"  Available memory: {metrics['memory']['available'] / (1024*1024):.1f} MB")
    
    # Print storage information
    info = system_tools.get_system_info()
    print("\nStorage:")
    for disk in info.get('disks', []):
        print(f"  {disk['mountpoint']} ({disk['device']}): "
              f"{disk['used'] / (1024*1024*1024):.1f} GB used / "
              f"{disk['total'] / (1024*1024*1024):.1f} GB total "
              f"({disk['percent_used']:.1f}%)")
    
    print("\nSystem test complete")
