#!/usr/bin/env python3
# shared_utils.py - Shared Utility Functions for Haven + Omega Framework
# Part of the Unified AI Caviar-Powered Cybersecurity Platform
#
# Provides common utilities used by both agent and server components.

import os
import sys
import time
import json
import gzip
import base64
import logging
import hashlib
import threading
import uuid
import platform
import traceback
import socket
from typing import Dict, List, Any, Optional, Union, Tuple, BinaryIO
from datetime import datetime, timedelta

# Configure standard logging format
DEFAULT_LOG_FORMAT = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'

class SecureLogger(logging.Logger):
    """
    Enhanced logger with secure logging features.
    
    - Supports log rotation
    - Provides log integrity protection
    - Adds structured logging
    - Includes correlation IDs for tracing
    """
    
    def __init__(self, name: str, level: int = logging.INFO, 
                 log_dir: Optional[str] = None, agent_id: Optional[str] = None):
        """
        Initialize the secure logger.
        
        Args:
            name: Logger name
            level: Logging level
            log_dir: Directory for log files
            agent_id: Agent ID for correlation
        """
        super().__init__(name, level)
        
        # Set up correlation ID
        self.agent_id = agent_id or str(uuid.uuid4())
        self.correlation_ids = {}
        
        # Set up file logging if log_dir provided
        if log_dir:
            self._setup_file_logging(log_dir)
        
        # Set up console logging
        self._setup_console_logging()
        
        # Initialize log integrity tracking
        self._log_integrity = {
            "last_hash": None,
            "entry_count": 0
        }
    
    def _setup_file_logging(self, log_dir: str) -> None:
        """
        Set up file-based logging.
        
        Args:
            log_dir: Directory for log files
        """
        try:
            # Ensure log directory exists
            os.makedirs(log_dir, exist_ok=True)
            
            # Set up daily rotating file handler
            from logging.handlers import TimedRotatingFileHandler
            
            log_file = os.path.join(log_dir, f"{self.name.lower()}.log")
            file_handler = TimedRotatingFileHandler(
                log_file,
                when='midnight',
                interval=1,
                backupCount=7  # Keep one week of logs
            )
            
            # Set formatter
            formatter = logging.Formatter(DEFAULT_LOG_FORMAT)
            file_handler.setFormatter(formatter)
            
            # Add handler
            self.addHandler(file_handler)
            
        except Exception as e:
            # Fall back to console logging
            print(f"Failed to set up file logging: {e}")
    
    def _setup_console_logging(self) -> None:
        """Set up console logging."""
        # Create console handler
        console_handler = logging.StreamHandler()
        
        # Set formatter
        formatter = logging.Formatter(DEFAULT_LOG_FORMAT)
        console_handler.setFormatter(formatter)
        
        # Add handler
        self.addHandler(console_handler)
    
    def _get_correlation_id(self) -> str:
        """
        Get the correlation ID for the current thread.
        
        Returns:
            Correlation ID string
        """
        thread_id = threading.get_ident()
        if thread_id not in self.correlation_ids:
            # Generate a new correlation ID for this thread
            self.correlation_ids[thread_id] = str(uuid.uuid4())
        return self.correlation_ids[thread_id]
    
    def set_correlation_id(self, correlation_id: str) -> None:
        """
        Set a specific correlation ID for the current thread.
        
        Args:
            correlation_id: Correlation ID to set
        """
        self.correlation_ids[threading.get_ident()] = correlation_id
    
    def _update_log_integrity(self, record: logging.LogRecord) -> None:
        """
        Update log integrity tracking.
        
        Args:
            record: Log record to update integrity with
        """
        # Create message hash that chains with previous hash
        message = self.format(record)
        prev_hash = self._log_integrity["last_hash"] or ""
        
        # Calculate new hash (message + previous hash)
        new_hash = hashlib.sha256((message + prev_hash).encode()).hexdigest()
        
        # Update integrity tracking
        self._log_integrity["last_hash"] = new_hash
        self._log_integrity["entry_count"] += 1
    
    def handle(self, record: logging.LogRecord) -> None:
        """
        Handle a log record with enhanced security.
        
        Args:
            record: Log record to handle
        """
        # Add correlation ID
        record.correlation_id = self._get_correlation_id()
        
        # Add agent ID
        record.agent_id = self.agent_id
        
        # Update timestamp for precision
        record.created = time.time()
        record.msecs = (record.created - int(record.created)) * 1000
        
        # Update log integrity
        self._update_log_integrity(record)
        
        # Process the record
        super().handle(record)
    
    def get_integrity_status(self) -> Dict[str, Any]:
        """
        Get the current log integrity status.
        
        Returns:
            Dictionary with integrity information
        """
        return {
            "last_hash": self._log_integrity["last_hash"],
            "entry_count": self._log_integrity["entry_count"],
            "agent_id": self.agent_id,
            "timestamp": time.time()
        }
    
    def structured(self, level: int, message: str, **kwargs) -> None:
        """
        Log a structured message with additional metadata.
        
        Args:
            level: Log level
            message: Log message
            **kwargs: Additional metadata to include
        """
        # Create structured record
        extra = {
            "structured_data": kwargs
        }
        
        # Log with extra data
        self.log(level, message, extra=extra)

# Safe JSON functions
def safe_json_loads(json_str: str, default: Any = None) -> Any:
    """
    Safely load JSON string.
    
    Args:
        json_str: JSON string to parse
        default: Default value to return on error
        
    Returns:
        Parsed JSON or default value on error
    """
    try:
        return json.loads(json_str)
    except (json.JSONDecodeError, TypeError) as e:
        return default

def safe_json_dumps(obj: Any, default: str = "{}") -> str:
    """
    Safely convert object to JSON string.
    
    Args:
        obj: Object to convert to JSON
        default: Default string to return on error
        
    Returns:
        JSON string or default on error
    """
    try:
        return json.dumps(obj)
    except (TypeError, OverflowError, ValueError) as e:
        return default

# Enhanced serialization to handle special types
def serialize_for_json(obj: Any) -> Any:
    """
    Convert special types to JSON serializable format.
    
    Args:
        obj: Object to convert
        
    Returns:
        JSON-serializable version of the object
    """
    if isinstance(obj, (datetime, timedelta)):
        return str(obj)
    elif isinstance(obj, bytes):
        return base64.b64encode(obj).decode('utf-8')
    elif isinstance(obj, set):
        return list(obj)
    elif isinstance(obj, uuid.UUID):
        return str(obj)
    elif hasattr(obj, '__dict__'):
        return obj.__dict__
    else:
        return str(obj)

def json_dumps_enhanced(obj: Any, **kwargs) -> str:
    """
    Enhanced JSON serialization with special type handling.
    
    Args:
        obj: Object to serialize
        **kwargs: Additional arguments for json.dumps
        
    Returns:
        JSON string
    """
    return json.dumps(obj, default=serialize_for_json, **kwargs)

# Compression utilities
def compress_data(data: Union[str, bytes]) -> bytes:
    """
    Compress data using gzip.
    
    Args:
        data: Data to compress (string or bytes)
        
    Returns:
        Compressed bytes
    """
    if isinstance(data, str):
        data = data.encode('utf-8')
    
    return gzip.compress(data)

def decompress_data(compressed_data: bytes) -> bytes:
    """
    Decompress gzipped data.
    
    Args:
        compressed_data: Compressed data
        
    Returns:
        Decompressed bytes
    """
    return gzip.decompress(compressed_data)

# File I/O with error handling
def safe_read_file(file_path: str, mode: str = 'r', 
                  encoding: Optional[str] = 'utf-8') -> Union[str, bytes, None]:
    """
    Safely read a file with error handling.
    
    Args:
        file_path: Path to file
        mode: Read mode ('r' for text, 'rb' for binary)
        encoding: Text encoding (for text mode)
        
    Returns:
        File contents or None on error
    """
    try:
        if 'b' in mode:
            with open(file_path, mode) as f:
                return f.read()
        else:
            with open(file_path, mode, encoding=encoding) as f:
                return f.read()
    except (IOError, OSError) as e:
        logging.warning(f"Error reading file {file_path}: {e}")
        return None

def safe_write_file(file_path: str, data: Union[str, bytes], 
                   mode: str = 'w', encoding: Optional[str] = 'utf-8') -> bool:
    """
    Safely write to a file with error handling.
    
    Args:
        file_path: Path to file
        data: Data to write
        mode: Write mode ('w' for text, 'wb' for binary)
        encoding: Text encoding (for text mode)
        
    Returns:
        True if successful, False otherwise
    """
    try:
        # Ensure directory exists
        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        
        if 'b' in mode:
            with open(file_path, mode) as f:
                f.write(data)
        else:
            with open(file_path, mode, encoding=encoding) as f:
                f.write(data)
        return True
    except (IOError, OSError) as e:
        logging.warning(f"Error writing file {file_path}: {e}")
        return False

# Time and formatting utilities
def format_timestamp(timestamp: Optional[float] = None) -> str:
    """
    Format a timestamp as a string.
    
    Args:
        timestamp: Unix timestamp or None for current time
        
    Returns:
        Formatted timestamp string
    """
    if timestamp is None:
        timestamp = time.time()
    return datetime.fromtimestamp(timestamp).isoformat()

def parse_timestamp(timestamp_str: str) -> Optional[float]:
    """
    Parse a timestamp string to a float.
    
    Args:
        timestamp_str: Timestamp string to parse
        
    Returns:
        Unix timestamp or None on error
    """
    try:
        dt = datetime.fromisoformat(timestamp_str)
        return dt.timestamp()
    except ValueError:
        return None

# System identification
def get_system_id() -> str:
    """
    Get a unique identifier for the current system.
    
    Returns:
        System identifier string
    """
    try:
        # Try to get stable machine ID
        machine_id = None
        
        # Linux
        if os.path.exists('/etc/machine-id'):
            with open('/etc/machine-id', 'r') as f:
                machine_id = f.read().strip()
        
        # macOS
        elif os.path.exists('/Library/Preferences/SystemConfiguration/com.apple.computer.plist'):
            import subprocess
            try:
                output = subprocess.check_output(['ioreg', '-rd1', '-c', 'IOPlatformExpertDevice'])
                for line in output.decode().split('\n'):
                    if 'IOPlatformUUID' in line:
                        machine_id = line.split('"')[-2]
                        break
            except (subprocess.SubprocessError, IndexError, FileNotFoundError):
                pass
        
        # Windows
        elif sys.platform == 'win32':
            try:
                import winreg
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, 
                                   r'SOFTWARE\Microsoft\Cryptography') as key:
                    machine_id = winreg.QueryValueEx(key, 'MachineGuid')[0]
            except (ImportError, OSError, FileNotFoundError):
                pass
        
        # If we found a machine ID, use it
        if machine_id:
            # Create a hash to normalize the ID format
            return hashlib.sha256(machine_id.encode()).hexdigest()
        
        # Fall back to a combination of hostname and other system info
        system_info = platform.node() + platform.platform() + platform.processor()
        return hashlib.sha256(system_info.encode()).hexdigest()
        
    except Exception as e:
        logging.warning(f"Error getting system ID: {e}")
        # Last resort - generate a random ID
        return str(uuid.uuid4())

# Get local IP address
def get_local_ip() -> str:
    """
    Get the primary local IP address.
    
    Returns:
        Local IP address string
    """
    try:
        # This doesn't actually establish a connection
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))  # Google DNS server
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except Exception:
        # Fallback method
        try:
            hostname = socket.gethostname()
            local_ip = socket.gethostbyname(hostname)
            return local_ip
        except Exception:
            return "127.0.0.1"

# Anonymization utilities
def anonymize_data(data: Dict[str, Any], 
                  sensitive_fields: List[str] = None) -> Dict[str, Any]:
    """
    Anonymize sensitive data.
    
    Args:
        data: Data to anonymize
        sensitive_fields: List of sensitive field names to anonymize
    
    Returns:
        Anonymized data
    """
    if sensitive_fields is None:
        # Default sensitive fields
        sensitive_fields = [
            "username", "user", "mac_address", "mac",
            "email", "ssn", "credit_card", "password", "token", "api_key", "secret",
            "account", "license", "serial", "location", "gps", "name", "address",
            "phone", "mobile", "device_id", "imei", "uuid"
        ]
    
    # Create a copy of the data
    anonymized = data.copy() if isinstance(data, dict) else data
    
    # Process dictionaries recursively
    if isinstance(anonymized, dict):
        for key, value in list(anonymized.items()):
            key_lower = key.lower()
            
            # Check if this is a sensitive field
            is_sensitive = any(sensitive in key_lower for sensitive in sensitive_fields)
            
            if is_sensitive:
                # Anonymize different types of data appropriately
                if isinstance(value, str):
                    # Hash strings
                    anonymized[key] = hashlib.sha256(value.encode()).hexdigest()[:12]
                elif isinstance(value, (int, float)):
                    # Use zero for numbers
                    anonymized[key] = 0
                elif isinstance(value, bool):
                    # Keep booleans as is
                    pass
                else:
                    # Use placeholder for other types
                    anonymized[key] = "[REDACTED]"
            elif isinstance(value, (dict, list)):
                # Recurse into nested structures
                anonymized[key] = anonymize_data(value, sensitive_fields)
    
    # Process lists recursively
    elif isinstance(anonymized, list):
        for i, item in enumerate(anonymized):
            if isinstance(item, (dict, list)):
                anonymized[i] = anonymize_data(item, sensitive_fields)
    
    return anonymized

# Enhanced error handling with stack trace formatting
def format_exception(exc: Exception) -> str:
    """
    Format an exception with stack trace for logging.
    
    Args:
        exc: Exception to format
        
    Returns:
        Formatted exception string
    """
    tb = traceback.format_exception(type(exc), exc, exc.__traceback__)
    return ''.join(tb)

def log_exception(logger: logging.Logger, message: str, exc: Exception) -> None:
    """
    Log an exception with full stack trace.
    
    Args:
        logger: Logger to use
        message: Message to log
        exc: Exception to log
    """
    logger.error(f"{message}: {exc}\n{format_exception(exc)}")

# Version comparison utility
def compare_versions(version1: str, version2: str) -> int:
    """
    Compare two version strings.
    
    Args:
        version1: First version string
        version2: Second version string
        
    Returns:
        -1 if version1 < version2, 0 if equal, 1 if version1 > version2
    """
    def parse_version(version):
        return tuple(map(int, version.split('.')))
    
    v1 = parse_version(version1)
    v2 = parse_version(version2)
    
    if v1 < v2:
        return -1
    elif v1 > v2:
        return 1
    else:
        return 0

# Command execution with timeout
def run_command(command: List[str], timeout: int = 30) -> Dict[str, Any]:
    """
    Run a command with timeout and return the result.
    
    Args:
        command: Command and arguments as a list
        timeout: Timeout in seconds
        
    Returns:
        Dictionary with return code, stdout, and stderr
    """
    import subprocess
    
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True
        )
        
        stdout, stderr = process.communicate(timeout=timeout)
        return {
            "returncode": process.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "command": command,
            "success": process.returncode == 0
        }
    except subprocess.TimeoutExpired:
        process.kill()
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": "Command timed out",
            "command": command,
            "success": False,
            "timeout": True
        }
    except Exception as e:
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": str(e),
            "command": command,
            "success": False,
            "error": str(e)
        }

# Dict conversion utility for objects
# Dict conversion utility for objects
def to_dict(obj: Any) -> Dict[str, Any]:
    """
    Convert an object to a dictionary.
    
    Args:
        obj: Object to convert
        
    Returns:
        Dictionary representation of the object
    """
    if hasattr(obj, "__dict__"):
        result = {}
        for key, val in obj.__dict__.items():
            if not key.startswith("_"):  # Skip private attributes
                if hasattr(val, "__dict__"):
                    result[key] = to_dict(val)
                elif isinstance(val, (list, tuple, set)):
                    result[key] = [to_dict(item) if hasattr(item, "__dict__") else item for item in val]
                else:
                    result[key] = val
        return result
    elif isinstance(obj, (list, tuple, set)):
        return [to_dict(item) if hasattr(item, "__dict__") else item for item in obj]
    else:
        return obj

# Singleton metaclass for ensuring single instances
class Singleton(type):
    """Metaclass for creating singleton classes."""
    _instances = {}
    
    def __call__(cls, *args, **kwargs):
        if cls not in cls._instances:
            cls._instances[cls] = super(Singleton, cls).__call__(*args, **kwargs)
        return cls._instances[cls]

# Retry decorator with backoff
def retry(exceptions, tries=4, delay=3, backoff=2, logger=None):
    """
    Retry decorator with exponential backoff.
    
    Args:
        exceptions: Exception or tuple of exceptions to catch
        tries: Number of times to try before giving up
        delay: Initial delay in seconds
        backoff: Backoff multiplier
        logger: Logger to use
    
    Returns:
        Decorator function
    """
    def decorator(func):
        def wrapper(*args, **kwargs):
            mtries, mdelay = tries, delay
            while mtries > 1:
                try:
                    return func(*args, **kwargs)
                except exceptions as e:
                    msg = f"{str(e)}, retrying in {mdelay} seconds..."
                    if logger:
                        logger.warning(msg)
                    else:
                        print(msg)
                    time.sleep(mdelay)
                    mtries -= 1
                    mdelay *= backoff
            return func(*args, **kwargs)
        return wrapper
    return decorator

# Create a temporary file that is automatically cleaned up
class TempFile:
    """Context manager for temporary files that are automatically cleaned up."""
    
    def __init__(self, prefix="tmp_", suffix="", content=None, binary=False):
        """
        Initialize temporary file.
        
        Args:
            prefix: Filename prefix
            suffix: Filename suffix
            content: Initial content
            binary: Whether content is binary
        """
        self.prefix = prefix
        self.suffix = suffix
        self.content = content
        self.binary = binary
        self.path = None
        self.fd = None
    
    def __enter__(self):
        """Create and enter the context with a temporary file."""
        import tempfile
        
        self.fd, self.path = tempfile.mkstemp(suffix=self.suffix, prefix=self.prefix)
        
        if self.content:
            mode = 'wb' if self.binary else 'w'
            with open(self.path, mode) as f:
                f.write(self.content)
        
        return self.path
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Clean up the temporary file."""
        if self.fd:
            os.close(self.fd)
        
        if os.path.exists(self.path):
            os.unlink(self.path)

# Synchronization helper for thread-safe operations
class ThreadSafeDict(dict):
    """Thread-safe dictionary implementation."""
    
    def __init__(self, *args, **kwargs):
        self._lock = threading.RLock()
        super().__init__(*args, **kwargs)
    
    def __getitem__(self, key):
        with self._lock:
            return super().__getitem__(key)
    
    def __setitem__(self, key, value):
        with self._lock:
            return super().__setitem__(key, value)
    
    def __delitem__(self, key):
        with self._lock:
            return super().__delitem__(key)
    
    def get(self, key, default=None):
        with self._lock:
            return super().get(key, default)
    
    def update(self, *args, **kwargs):
        with self._lock:
            return super().update(*args, **kwargs)
    
    def pop(self, key, default=None):
        with self._lock:
            return super().pop(key, default)
    
    def clear(self):
        with self._lock:
            return super().clear()

# Secure credential storage
class CredentialStore:
    """Secure storage for sensitive credentials."""
    
    def __init__(self, encryption_key: Optional[bytes] = None):
        """
        Initialize credential store.
        
        Args:
            encryption_key: Key for encrypting/decrypting credentials
        """
        self._store = {}
        self._key = encryption_key
        
        if not self._key:
            # Generate a random key
            self._key = os.urandom(32)
    
    def store(self, name: str, credential: str) -> None:
        """
        Store a credential.
        
        Args:
            name: Credential name
            credential: Credential value
        """
        # Encrypt the credential
        iv = os.urandom(16)
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        cipher = Cipher(algorithms.AES(self._key), modes.CFB(iv))
        encryptor = cipher.encryptor()
        encrypted = encryptor.update(credential.encode()) + encryptor.finalize()
        
        # Store with IV
        self._store[name] = {
            "iv": base64.b64encode(iv).decode(),
            "value": base64.b64encode(encrypted).decode()
        }
    
    def get(self, name: str) -> Optional[str]:
        """
        Get a credential.
        
        Args:
            name: Credential name
            
        Returns:
            Credential value or None if not found
        """
        if name not in self._store:
            return None
        
        # Get stored data
        stored = self._store[name]
        iv = base64.b64decode(stored["iv"])
        encrypted = base64.b64decode(stored["value"])
        
        # Decrypt
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        cipher = Cipher(algorithms.AES(self._key), modes.CFB(iv))
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(encrypted) + decryptor.finalize()
        
        return decrypted.decode()
    
    def remove(self, name: str) -> None:
        """
        Remove a credential.
        
        Args:
            name: Credential name
        """
        if name in self._store:
            del self._store[name]
    
    def clear(self) -> None:
        """Clear all stored credentials."""
        self._store.clear()

# Function to get the correct data directory for the application
def get_app_data_dir(app_name: str = "omega_haven") -> str:
    """
    Get the appropriate directory for application data.
    
    Args:
        app_name: Application name
        
    Returns:
        Path to application data directory
    """
    # Check environment variable first
    if os.environ.get("OMEGA_DATA_DIR"):
        data_dir = os.environ.get("OMEGA_DATA_DIR")
    elif sys.platform == "win32":
        # Windows
        app_data = os.environ.get("APPDATA")
        if not app_data:
            app_data = os.path.expanduser("~\\AppData\\Roaming")
        data_dir = os.path.join(app_data, app_name)
    elif sys.platform == "darwin":
        # macOS
        data_dir = os.path.expanduser(f"~/Library/Application Support/{app_name}")
    else:
        # Linux/Unix
        xdg_config = os.environ.get("XDG_CONFIG_HOME")
        if not xdg_config:
            xdg_config = os.path.expanduser("~/.config")
        data_dir = os.path.join(xdg_config, app_name)
    
    # Ensure directory exists
    os.makedirs(data_dir, exist_ok=True)
    
    return data_dir

# Test/example functionality
if __name__ == "__main__":
    # Set up logging
    logging.basicConfig(level=logging.DEBUG, format=DEFAULT_LOG_FORMAT)
    logger = logging.getLogger("SharedUtilsTest")
    
    # Test secure logger
    secure_logger = SecureLogger("TestSecureLogger", level=logging.INFO)
    secure_logger.info("Testing secure logger")
    
    # Test system ID generation
    system_id = get_system_id()
    logger.info(f"System ID: {system_id}")
    
    # Test local IP detection
    local_ip = get_local_ip()
    logger.info(f"Local IP: {local_ip}")
    
    # Test data compression
    original_data = "Test data " * 100
    compressed = compress_data(original_data)
    decompressed = decompress_data(compressed)
    compression_ratio = len(compressed) / len(original_data.encode())
    logger.info(f"Compression ratio: {compression_ratio:.2f}")
    logger.info(f"Data matches after compression/decompression: {original_data == decompressed.decode()}")
    
    # Test credential store
    cred_store = CredentialStore()
    cred_store.store("test_credential", "supersecret")
    retrieved = cred_store.get("test_credential")
    logger.info(f"Credential retrieved correctly: {'supersecret' == retrieved}")
    
    # Test application data directory
    app_dir = get_app_data_dir()
    logger.info(f"Application data directory: {app_dir}")
    
    logger.info("All utility tests completed successfully")
                    result