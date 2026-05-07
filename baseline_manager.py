#!/usr/bin/env python3
# baseline_manager.py - Enhanced Baseline Management for Haven + Omega Framework

import os
import re
import json
import time
import hashlib
import logging
import threading
import sqlite3
import ipaddress
from typing import Dict, List, Any, Optional, Set, Tuple, Union

class BaselineManager:
    """
    Advanced baseline management for trusted binaries, processes, and network connections.
    
    Features:
    - Automated learning of trusted patterns
    - Tenant-aware baselines with centralized and local rules
    - Reputation scoring and confidence levels
    - Efficient database-backed storage with incremental updates
    - Offline-compatible with conflict resolution
    - Change tracking and audit history
    """
    
    def __init__(self, baseline_path: str, 
                 config: Optional[Dict[str, Any]] = None,
                 logger: Optional[logging.Logger] = None):
        """Initialize the baseline manager."""
        self.baseline_path = baseline_path
        self.config = config or {}
        
        # Set up logger
        self.logger = logger or logging.getLogger(__name__)
        
        # Initialize database directory
        self.db_dir = os.path.dirname(baseline_path)
        os.makedirs(self.db_dir, exist_ok=True)
        
        # Use SQLite file for the baseline database
        self.db_path = os.path.join(self.db_dir, "baseline.db")
        
        # Initialize cache
        self.cache = {
            "processes": {},
            "binaries": {},
            "network": {},
            "paths": {},
            "registry": {}
        }
        
        # Thread lock for thread safety
        self.lock = threading.RLock()
        
        # Initialize database and load baseline
        self._initialize_database()
        self._load_baseline()
        
        # Meta information
        self.meta = {
            "last_updated": 0,
            "version": 1,
            "tenant_id": self.config.get("tenant_id"),
            "environment": self.config.get("environment", "production"),
            "learning_mode": self.config.get("learning_mode", False)
        }
        
        # Initialize learning config
        self.learning_config = {
            "enabled": self.config.get("learning_mode", False),
            "min_observations": self.config.get("min_observations", 3),
            "observation_window": self.config.get("observation_window", 7 * 86400),  # 7 days default
            "auto_promote_threshold": self.config.get("auto_promote_threshold", 0.7),
            "max_learning_items": self.config.get("max_learning_items", 1000)
        }
        
        # Initialize observation storage for learning
        self.observations = {
            "processes": {},
            "binaries": {},
            "network": {},
            "paths": {}
        }
        
        # Change tracking 
        self.changes = []
        self.max_changes = self.config.get("max_changes", 1000)
        
        # Define reputation thresholds
        self.reputation_thresholds = {
            "trusted": 0.8,
            "probably_trusted": 0.6,
            "unknown": 0.4,
            "probably_untrusted": 0.2,
            "untrusted": 0.0
        }
        
        self.logger.info(f"Baseline Manager initialized ({len(self.get_baseline_stats())} items)")
    
    def _initialize_database(self) -> None:
        """Initialize the SQLite database for baseline storage."""
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Create tables if they don't exist
                
                # Processes table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS processes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    path_pattern TEXT,
                    cmd_pattern TEXT,
                    hash TEXT,
                    reputation REAL DEFAULT 0.5,
                    source TEXT,
                    first_seen INTEGER,
                    last_seen INTEGER,
                    tags TEXT,
                    metadata TEXT,
                    UNIQUE(name, path_pattern, cmd_pattern)
                )
                ''')
                
                # Binaries table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS binaries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hash TEXT NOT NULL,
                    path TEXT,
                    description TEXT,
                    reputation REAL DEFAULT 0.5,
                    source TEXT,
                    first_seen INTEGER,
                    last_seen INTEGER,
                    tags TEXT,
                    metadata TEXT,
                    UNIQUE(hash)
                )
                ''')
                
                # Network connections table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS network (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_pattern TEXT NOT NULL,
                    port_ranges TEXT,
                    protocol TEXT,
                    allowed_processes TEXT,
                    reputation REAL DEFAULT 0.5,
                    source TEXT,
                    first_seen INTEGER,
                    last_seen INTEGER,
                    description TEXT,
                    tags TEXT,
                    metadata TEXT,
                    UNIQUE(ip_pattern, port_ranges, protocol)
                )
                ''')
                
                # Paths table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS paths (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    path_pattern TEXT NOT NULL,
                    trusted BOOLEAN DEFAULT 1,
                    reputation REAL DEFAULT 0.5,
                    source TEXT,
                    first_seen INTEGER,
                    last_seen INTEGER,
                    description TEXT,
                    tags TEXT,
                    metadata TEXT,
                    UNIQUE(path_pattern)
                )
                ''')
                
                # Registry keys table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS registry (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    key_path TEXT NOT NULL,
                    value_name TEXT,
                    trusted BOOLEAN DEFAULT 1,
                    reputation REAL DEFAULT 0.5,
                    source TEXT,
                    first_seen INTEGER,
                    last_seen INTEGER,
                    description TEXT,
                    tags TEXT,
                    metadata TEXT,
                    UNIQUE(key_path, value_name)
                )
                ''')
                
                # Learning observations table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    type TEXT NOT NULL,
                    key TEXT NOT NULL,
                    data TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    source TEXT,
                    context TEXT,
                    promoted BOOLEAN DEFAULT 0,
                    UNIQUE(type, key, timestamp)
                )
                ''')
                
                # Change history table
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS changes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp INTEGER NOT NULL,
                    type TEXT NOT NULL,
                    item_type TEXT NOT NULL,
                    item_key TEXT NOT NULL,
                    user TEXT,
                    source TEXT,
                    old_data TEXT,
                    new_data TEXT
                )
                ''')
                
                # Create indexes for frequent queries
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_processes_name ON processes(name)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_binaries_hash ON binaries(hash)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_network_ip ON network(ip_pattern)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_paths_pattern ON paths(path_pattern)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_registry_key ON registry(key_path)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_observations_type_key ON observations(type, key)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_changes_timestamp ON changes(timestamp)')
                
                conn.commit()
                conn.close()
                
                self.logger.debug("Baseline database initialized")
        except Exception as e:
            self.logger.error(f"Error initializing baseline database: {e}")
    
    def _load_baseline(self) -> None:
        """Load baseline data from database into cache."""
        try:
            with self.lock:
                # Load data from SQLite into memory cache
                conn = sqlite3.connect(self.db_path)
                conn.row_factory = sqlite3.Row  # Use dictionary-like rows
                cursor = conn.cursor()
                
                # Load processes
                cursor.execute('SELECT * FROM processes')
                rows = cursor.fetchall()
                for row in rows:
                    process_info = dict(row)
                    name = process_info["name"]
                    
                    # Parse JSON fields
                    if process_info.get("metadata"):
                        try:
                            process_info["metadata"] = json.loads(process_info["metadata"])
                        except:
                            process_info["metadata"] = {}
                    
                    if process_info.get("tags"):
                        try:
                            process_info["tags"] = json.loads(process_info["tags"])
                        except:
                            process_info["tags"] = []
                    
                    # Add to cache
                    self.cache["processes"][name] = process_info
                
                # Load binaries
                cursor.execute('SELECT * FROM binaries')
                rows = cursor.fetchall()
                for row in rows:
                    binary_info = dict(row)
                    hash_value = binary_info["hash"]
                    
                    # Parse JSON fields
                    if binary_info.get("metadata"):
                        try:
                            binary_info["metadata"] = json.loads(binary_info["metadata"])
                        except:
                            binary_info["metadata"] = {}
                    
                    if binary_info.get("tags"):
                        try:
                            binary_info["tags"] = json.loads(binary_info["tags"])
                        except:
                            binary_info["tags"] = []
                    
                    # Add to cache
                    self.cache["binaries"][hash_value] = binary_info
                
                # Load network connections
                cursor.execute('SELECT * FROM network')
                rows = cursor.fetchall()
                for row in rows:
                    network_info = dict(row)
                    ip_pattern = network_info["ip_pattern"]
                    
                    # Parse JSON fields
                    if network_info.get("port_ranges"):
                        try:
                            network_info["port_ranges"] = json.loads(network_info["port_ranges"])
                        except:
                            network_info["port_ranges"] = []
                    
                    if network_info.get("allowed_processes"):
                        try:
                            network_info["allowed_processes"] = json.loads(network_info["allowed_processes"])
                        except:
                            network_info["allowed_processes"] = []
                    
                    if network_info.get("metadata"):
                        try:
                            network_info["metadata"] = json.loads(network_info["metadata"])
                        except:
                            network_info["metadata"] = {}
                    
                    if network_info.get("tags"):
                        try:
                            network_info["tags"] = json.loads(network_info["tags"])
                        except:
                            network_info["tags"] = []
                    
                    # Add to cache
                    self.cache["network"][ip_pattern] = network_info
                
                # Load paths
                cursor.execute('SELECT * FROM paths')
                rows = cursor.fetchall()
                for row in rows:
                    path_info = dict(row)
                    path_pattern = path_info["path_pattern"]
                    
                    # Parse JSON fields
                    if path_info.get("metadata"):
                        try:
                            path_info["metadata"] = json.loads(path_info["metadata"])
                        except:
                            path_info["metadata"] = {}
                    
                    if path_info.get("tags"):
                        try:
                            path_info["tags"] = json.loads(path_info["tags"])
                        except:
                            path_info["tags"] = []
                    
                    # Convert boolean
                    path_info["trusted"] = bool(path_info["trusted"])
                    
                    # Add to cache
                    self.cache["paths"][path_pattern] = path_info
                
                # Load registry keys
                cursor.execute('SELECT * FROM registry')
                rows = cursor.fetchall()
                for row in rows:
                    registry_info = dict(row)
                    key_path = registry_info["key_path"]
                    value_name = registry_info["value_name"] or ""
                    
                    registry_key = f"{key_path}|{value_name}"
                    
                    # Parse JSON fields
                    if registry_info.get("metadata"):
                        try:
                            registry_info["metadata"] = json.loads(registry_info["metadata"])
                        except:
                            registry_info["metadata"] = {}
                    
                    if registry_info.get("tags"):
                        try:
                            registry_info["tags"] = json.loads(registry_info["tags"])
                        except:
                            registry_info["tags"] = []
                    
                    # Convert boolean
                    registry_info["trusted"] = bool(registry_info["trusted"])
                    
                    # Add to cache
                    self.cache["registry"][registry_key] = registry_info
                
                # Load observations for learning
                if self.learning_config["enabled"]:
                    self._load_observations()
                
                # Close connection
                conn.close()
                
                self.logger.debug("Loaded baseline data into cache")
        except Exception as e:
            self.logger.error(f"Error loading baseline data: {e}")
    
    def _load_observations(self) -> None:
        """Load observations for learning mode."""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            # Get observations from the past observation window
            cutoff_time = time.time() - self.learning_config["observation_window"]
            cursor.execute('''
            SELECT * FROM observations 
            WHERE timestamp > ? AND promoted = 0
            ORDER BY timestamp DESC
            ''', (cutoff_time,))
            
            rows = cursor.fetchall()
            conn.close()
            
            # Process observations
            for row in rows:
                obs_type = row["type"]
                key = row["key"]
                data = json.loads(row["data"])
                timestamp = row["timestamp"]
                
                # Initialize type if needed
                if obs_type not in self.observations:
                    self.observations[obs_type] = {}
                
                # Initialize key if needed
                if key not in self.observations[obs_type]:
                    self.observations[obs_type][key] = []
                
                # Add observation
                self.observations[obs_type][key].append({
                    "timestamp": timestamp,
                    "data": data,
                    "source": row["source"],
                    "context": json.loads(row["context"]) if row["context"] else {}
                })
            
            self.logger.debug(f"Loaded {len(rows)} observations for learning")
        except Exception as e:
            self.logger.error(f"Error loading observations: {e}")
    
    def is_trusted_process(self, process_info: Dict[str, Any]) -> Tuple[bool, float]:
        """
        Check if a process is trusted according to baseline.
        
        Args:
            process_info: Process information dictionary
            
        Returns:
            Tuple of (is_trusted, confidence)
        """
        with self.lock:
            processes = self.cache["processes"]
            
            # Extract key process details
            name = process_info.get("name", "")
            cmd = " ".join(process_info.get("cmdline", []))
            exe_path = process_info.get("exe", "")
            
            # Direct process name match
            if name in processes:
                process_rules = processes[name]
                
                # Process exists in baseline
                path_pattern = process_rules.get("path_pattern")
                cmd_pattern = process_rules.get("cmd_pattern")
                
                # If no patterns, the process is generally allowed
                if not path_pattern and not cmd_pattern:
                    return True, process_rules.get("reputation", 0.5)
                
                # Check path pattern
                if path_pattern and exe_path:
                    if self._match_pattern(exe_path, path_pattern):
                        return True, process_rules.get("reputation", 0.5)
                
                # Check command line pattern
                if cmd_pattern and cmd:
                    if self._match_pattern(cmd, cmd_pattern):
                        return True, process_rules.get("reputation", 0.5)
                
                # Process exists but doesn't match patterns
                return False, 0.3
            
            # Check for wildcard processes (e.g. "svchost*")
            for proc_name, process_rules in processes.items():
                if '*' in proc_name and self._match_pattern(name, proc_name):
                    path_pattern = process_rules.get("path_pattern")
                    cmd_pattern = process_rules.get("cmd_pattern")
                    
                    # If no patterns, the process is generally allowed
                    if not path_pattern and not cmd_pattern:
                        return True, process_rules.get("reputation", 0.5)
                    
                    # Check path pattern
                    if path_pattern and exe_path:
                        if self._match_pattern(exe_path, path_pattern):
                            return True, process_rules.get("reputation", 0.5)
                    
                    # Check command line pattern
                    if cmd_pattern and cmd:
                        if self._match_pattern(cmd, cmd_pattern):
                            return True, process_rules.get("reputation", 0.5)
            
            # Also check against trusted binaries by file hash
            if exe_path and os.path.exists(exe_path):
                file_hash = self._compute_file_hash(exe_path)
                if file_hash in self.cache["binaries"]:
                    binary_info = self.cache["binaries"][file_hash]
                    return True, binary_info.get("reputation", 0.5)
            
            # Check if process is in a trusted path
            if exe_path:
                for path_pattern, path_info in self.cache["paths"].items():
                    if path_info.get("trusted", True) and self._match_pattern(exe_path, path_pattern):
                        return True, path_info.get("reputation", 0.5)
            
            # If learning mode is enabled, record this process for potential baseline addition
            if self.learning_config["enabled"]:
                self._record_process_observation(process_info)
            
            # Not in baseline
            return False, 0.0
    
    def is_trusted_binary(self, file_path: str, file_hash: Optional[str] = None) -> Tuple[bool, float]:
        """
        Check if a binary/file is trusted according to baseline.
        
        Args:
            file_path: Path to the file
            file_hash: Pre-computed file hash (optional)
            
        Returns:
            Tuple of (is_trusted, confidence)
        """
        with self.lock:
            binaries = self.cache["binaries"]
            paths = self.cache["paths"]
            
            # Check by path first (faster)
            for path_pattern, path_info in paths.items():
                if self._match_pattern(file_path, path_pattern) and path_info.get("trusted", True):
                    return True, path_info.get("reputation", 0.5)
            
            # Check by hash (more reliable but slower)
            if not file_hash and os.path.exists(file_path):
                file_hash = self._compute_file_hash(file_path)
                
            if file_hash and file_hash in binaries:
                binary_info = binaries[file_hash]
                return True, binary_info.get("reputation", 0.5)
            
            # If learning mode is enabled and file exists, record for potential baseline addition
            if self.learning_config["enabled"] and os.path.exists(file_path):
                self._record_binary_observation(file_path, file_hash)
            
            return False, 0.0
    
    def is_trusted_network(self, connection_info: Dict[str, Any]) -> Tuple[bool, float]:
        """
        Check if a network connection is trusted according to baseline.
        
        Args:
            connection_info: Network connection information
            
        Returns:
            Tuple of (is_trusted, confidence)
        """
        with self.lock:
            network = self.cache["network"]
            
            # Extract connection details
            remote_addr = connection_info.get("raddr", {})
            remote_ip = remote_addr.get("ip", "")
            remote_port = remote_addr.get("port", 0)
            process_pid = connection_info.get("pid", 0)
            process_name = None
            
            # Get process name if pid is available
            if process_pid:
                try:
                    import psutil
                    process = psutil.Process(process_pid)
                    process_name = process.name()
                except:
                    pass
            
            # Check directly by IP:port
            ip_port = f"{remote_ip}:{remote_port}"
            if ip_port in network:
                network_info = network[ip_port]
                
                # Check process restrictions if any
                allowed_processes = network_info.get("allowed_processes", [])
                if allowed_processes and process_name and process_name not in allowed_processes:
                    return False, 0.3
                
                return True, network_info.get("reputation", 0.5)
            
            # Check by IP only
            if remote_ip in network:
                network_info = network[remote_ip]
                
                # Check port restrictions
                port_ranges = network_info.get("port_ranges", [])
                if port_ranges:
                    port_allowed = False
                    for port_range in port_ranges:
                        # Check if port is in any of the allowed ranges
                        if isinstance(port_range, list) and len(port_range) == 2:
                            if port_range[0] <= remote_port <= port_range[1]:
                                port_allowed = True
                                break
                        elif port_range == remote_port:
                            port_allowed = True
                            break
                    
                    if not port_allowed:
                        return False, 0.3
                
                # Check process restrictions if any
                allowed_processes = network_info.get("allowed_processes", [])
                if allowed_processes and process_name and process_name not in allowed_processes:
                    return False, 0.3
                
                return True, network_info.get("reputation", 0.5)
            
            # Check by IP pattern
            for ip_pattern, network_info in network.items():
                if '*' in ip_pattern or '/' in ip_pattern:  # CIDR notation or wildcard
                    if self._match_ip_pattern(remote_ip, ip_pattern):
                        # Check port restrictions
                        port_ranges = network_info.get("port_ranges", [])
                        if port_ranges:
                            port_allowed = False
                            for port_range in port_ranges:
                                # Check if port is in any of the allowed ranges
                                if isinstance(port_range, list) and len(port_range) == 2:
                                    if port_range[0] <= remote_port <= port_range[1]:
                                        port_allowed = True
                                        break
                                elif port_range == remote_port:
                                    port_allowed = True
                                    break
                            
                            if not port_allowed:
                                return False, 0.3
                        
                        # Check process restrictions if any
                        allowed_processes = network_info.get("allowed_processes", [])
                        if allowed_processes and process_name and process_name not in allowed_processes:
                            return False, 0.3
                        
                        return True, network_info.get("reputation", 0.5)
            
            # If learning mode is enabled, record this connection for potential baseline addition
            if self.learning_config["enabled"]:
                self._record_network_observation(connection_info)
            
            return False, 0.0
    
    def is_trusted_registry_key(self, key_path: str, value_name: Optional[str] = None) -> Tuple[bool, float]:
        """
        Check if a registry key/value is trusted.
        
        Args:
            key_path: Registry key path
            value_name: Registry value name (optional)
            
        Returns:
            Tuple of (is_trusted, confidence)
        """
        with self.lock:
            registry = self.cache["registry"]
            
            # Normalize value name
            value_name = value_name or ""
            
            # Check direct match
            registry_key = f"{key_path}|{value_name}"
            if registry_key in registry:
                registry_info = registry[registry_key]
                return registry_info.get("trusted", True), registry_info.get("reputation", 0.5)
            
            # Check key without value
            key_only = f"{key_path}|"
            if key_only in registry:
                registry_info = registry[key_only]
                return registry_info.get("trusted", True), registry_info.get("reputation", 0.5)
            
            # Check pattern matches
            for reg_key, registry_info in registry.items():
                key_part, value_part = reg_key.split('|', 1)
                
                # Skip if value name is specified but doesn't match
                if value_name and value_part and value_part != value_name:
                    continue
                
                # Check key path pattern
                if self._match_pattern(key_path, key_part):
                    return registry_info.get("trusted", True), registry_info.get("reputation", 0.5)
            
            return False, 0.0
    
    def add_to_baseline(self, item_type: str, item_data: Dict[str, Any], 
                       source: str = "manual") -> bool:
        """
        Add an item to the baseline.
        
        Args:
            item_type: Type of item ('process', 'binary', 'network', 'path', 'registry')
            item_data: Item information
            source: Source of the addition (e.g., 'manual', 'learning', 'server')
            
        Returns:
            True if added successfully, False otherwise
        """
        try:
            with self.lock:
                # Call appropriate handler based on item type
                if item_type == "process":
                    return self._add_process(item_data, source)
                elif item_type == "binary":
                    return self._add_binary(item_data, source)
                elif item_type == "network":
                    return self._add_network(item_data, source)
                elif item_type == "path":
                    return self._add_path(item_data, source)
                elif item_type == "registry":
                    return self._add_registry(item_data, source)
                else:
                    self.logger.warning(f"Unknown baseline item type: {item_type}")
                    return False
        except Exception as e:
            self.logger.error(f"Error adding to baseline: {e}")
            return False
    
    def _add_process(self, process_data: Dict[str, Any], source: str) -> bool:
        """Add a process to the baseline."""
        name = process_data.get("name")
        if not name:
            return False
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Prepare data
            path_pattern = process_data.get("path_pattern", "")
            cmd_pattern = process_data.get("cmd_pattern", "")
            hash_value = process_data.get("hash", "")
            reputation = process_data.get("reputation", 0.5)
            tags = json.dumps(process_data.get("tags", []))
            metadata = json.dumps(process_data.get("metadata", {}))
            current_time = int(time.time())
            
            # Check if process already exists
            cursor.execute('''
            SELECT id FROM processes 
            WHERE name = ? AND (path_pattern = ? OR path_pattern IS NULL)
            AND (cmd_pattern = ? OR cmd_pattern IS NULL)
            ''', (name, path_pattern, cmd_pattern))
            
            row = cursor.fetchone()
            
            if row:
                # Update existing process
                process_id = row[0]
                cursor.execute('''
                UPDATE processes SET
                hash = ?,
                reputation = ?,
                last_seen = ?,
                source = ?,
                tags = ?,
                metadata = ?
                WHERE id = ?
                ''', (hash_value, reputation, current_time, source, tags, metadata, process_id))
                
                # Record change
                self._record_change(
                    change_type="update",
                    item_type="process", 
                    item_key=name,
                    source=source,
                    old_data=self.cache["processes"].get(name, {}),
                    new_data=process_data
                )
            else:
                # Insert new process
                cursor.execute('''
                INSERT INTO processes (
                    name, path_pattern, cmd_pattern, hash, reputation,
                    source, first_seen, last_seen, tags, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (name, path_pattern, cmd_pattern, hash_value, reputation,
                      source, current_time, current_time, tags, metadata))
                
                # Record change
                self._record_change(
                    change_type="add",
                    item_type="process", 
                    item_key=name,
                    source=source,
                    old_data=None,
                    new_data=process_data
                )
            
            conn.commit()
            
            # Update cache
            process_data["first_seen"] = current_time
            process_data["last_seen"] = current_time
            self.cache["processes"][name] = process_data
            
            return True
            
        except Exception as e:
            conn.rollback()
            self.logger.error(f"Error adding process to baseline: {e}")
            return False
        finally:
            conn.close()
    
    def _add_binary(self, binary_data: Dict[str, Any], source: str) -> bool:
        """Add a binary to the baseline."""
        hash_value = binary_data.get("hash")
        if not hash_value:
            return False
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Prepare data
            path = binary_data.get("path", "")
            description = binary_data.get("description", "")
            reputation = binary_data.get("reputation", 0.5)
            tags = json.dumps(binary_data.get("tags", []))
            metadata = json.dumps(binary_data.get("metadata", {}))
            current_time = int(time.time())
            
            # Check if binary already exists
            cursor.execute('SELECT id FROM binaries WHERE hash = ?', (hash_value,))
            row = cursor.fetchone()
            
            if row:
                # Update existing binary
                binary_id = row[0]
                cursor.execute('''
                UPDATE binaries SET
                path = ?,
                description = ?,
                reputation = ?,
                last_seen = ?,
                source = ?,
                tags = ?,
                metadata = ?
                WHERE id = ?
                ''', (path, description, reputation, current_time, source, tags, metadata, binary_id))
                
                # Record change
                self._record_change(
                    change_type="update",
                    item_type="binary", 
                    item_key=hash_value,
                    source=source,
                    old_data=self.cache["binaries"].get(hash_value, {}),
                    new_data=binary_data
                )
            else:
                # Insert new binary
                cursor.execute('''
                INSERT INTO binaries (
                    hash, path, description, reputation,
                    source, first_seen, last_seen, tags, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (hash_value, path, description, reputation,
                      source, current_time, current_time, tags, metadata))
                
                # Record change
                self._record_change(
                    change_type="add",
                    item_type="binary", 
                    item_key=hash_value,
                    source=source,
                    old_data=None,
                    new_data=binary_data
                )
            
            conn.commit()
            
            # Update cache
            binary_data["first_seen"] = current_time
            binary_data["last_seen"] = current_time
            self.cache["binaries"][hash_value] = binary_data
            
            return True
            
        except Exception as e:
            conn.rollback()
            self.logger.error(f"Error adding binary to baseline: {e}")
            return False
        finally:
            conn.close()
    
    def _add_network(self, network_data: Dict[str, Any], source: str) -> bool:
        """Add a network connection to the baseline."""
        ip_pattern = network_data.get("ip_pattern")
        if not ip_pattern:
            return False
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Prepare data
            port_ranges = json.dumps(network_data.get("port_ranges", []))
            protocol = network_data.get("protocol", "")
            allowed_processes = json.dumps(network_data.get("allowed_processes", []))
            reputation = network_data.get("reputation", 0.5)
            description = network_data.get("description", "")
            tags = json.dumps(network_data.get("tags", []))
            metadata = json.dumps(network_data.get("metadata", {}))
            current_time = int(time.time())
            
            # Check if network connection already exists
            cursor.execute('''
            SELECT id FROM network 
            WHERE ip_pattern = ? AND (port_ranges = ? OR port_ranges IS NULL)
            AND (protocol = ? OR protocol IS NULL)
            ''', (ip_pattern, port_ranges, protocol))
            
            row = cursor.fetchone()
            
            if row:
                # Update existing network connection
                network_id = row[0]
                cursor.execute('''
                UPDATE network SET
                allowed_processes = ?,
                reputation = ?,
                last_seen = ?,
                source = ?,
                description = ?,
                tags = ?,
                metadata = ?
                WHERE id = ?
                ''', (allowed_processes, reputation, current_time, source, 
                      description, tags, metadata, network_id))
                
                # Record change
                self._record_change(
                    change_type="update",
                    item_type="network", 
                    item_key=ip_pattern,
                    source=source,
                    old_data=self.cache["network"].get(ip_pattern, {}),
                    new_data=network_data
                )
            else:
                # Insert new network connection
                cursor.execute('''
                INSERT INTO network (
                    ip_pattern, port_ranges, protocol, allowed_processes, reputation,
                    source, first_seen, last_seen, description, tags, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (ip_pattern, port_ranges, protocol, allowed_processes, reputation,
                      source, current_time, current_time, description, tags, metadata))
                
                # Record change
                self._record_change(
                    change_type="add",
                    item_type="network", 
                    item_key=ip_pattern,
                    source=source,
                    old_data=None,
                    new_data=network_data
                )
            
            conn.commit()
            
            # Update cache
            network_data["first_seen"] = current_time
            network_data["last_seen"] = current_time
            # Ensure proper JSON fields
            if "port_ranges" in network_data and isinstance(network_data["port_ranges"], str):
                network_data["port_ranges"] = json.loads(network_data["port_ranges"])
            if "allowed_processes" in network_data and isinstance(network_data["allowed_processes"], str):
                network_data["allowed_processes"] = json.loads(network_data["allowed_processes"])
                
            self.cache["network"][ip_pattern] = network_data
            
            return True
            
        except Exception as e:
            conn.rollback()
            self.logger.error(f"Error adding network connection to baseline: {e}")
            return False
        finally:
            conn.close()
    
    def _add_path(self, path_data: Dict[str, Any], source: str) -> bool:
        """Add a path to the baseline."""
        path_pattern = path_data.get("path_pattern")
        if not path_pattern:
            return False
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Prepare data
            trusted = path_data.get("trusted", True)
            reputation = path_data.get("reputation", 0.5)
            description = path_data.get("description", "")
            tags = json.dumps(path_data.get("tags", []))
            metadata = json.dumps(path_data.get("metadata", {}))
            current_time = int(time.time())
            
            # Check if path already exists
            cursor.execute('SELECT id FROM paths WHERE path_pattern = ?', (path_pattern,))
            row = cursor.fetchone()
            
            if row:
                # Update existing path
                path_id = row[0]
                cursor.execute('''
                UPDATE paths SET
                trusted = ?,
                reputation = ?,
                last_seen = ?,
                source = ?,
                description = ?,
                tags = ?,
                metadata = ?
                WHERE id = ?
                ''', (trusted, reputation, current_time, source, 
                      description, tags, metadata, path_id))
                
                # Record change
                self._record_change(
                    change_type="update",
                    item_type="path", 
                    item_key=path_pattern,
                    source=source,
                    old_data=self.cache["paths"].get(path_pattern, {}),
                    new_data=path_data
                )
            else:
                # Insert new path
                cursor.execute('''
                INSERT INTO paths (
                    path_pattern, trusted, reputation,
                    source, first_seen, last_seen, description, tags, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (path_pattern, trusted, reputation,
                      source, current_time, current_time, description, tags, metadata))
                
                # Record change
                self._record_change(
                    change_type="add",
                    item_type="path", 
                    item_key=path_pattern,
                    source=source,
                    old_data=None,
                    new_data=path_data
                )
            
            conn.commit()
            
            # Update cache
            path_data["first_seen"] = current_time
            path_data["last_seen"] = current_time
            self.cache["paths"][path_pattern] = path_data
            
            return True
            
        except Exception as e:
            conn.rollback()
            self.logger.error(f"Error adding path to baseline: {e}")
            return False
        finally:
            conn.close()
    
    def _add_registry(self, registry_data: Dict[str, Any], source: str) -> bool:
        """Add a registry key to the baseline."""
        key_path = registry_data.get("key_path")
        if not key_path:
            return False
        
        value_name = registry_data.get("value_name", "")
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Prepare data
            trusted = registry_data.get("trusted", True)
            reputation = registry_data.get("reputation", 0.5)
            description = registry_data.get("description", "")
            tags = json.dumps(registry_data.get("tags", []))
            metadata = json.dumps(registry_data.get("metadata", {}))
            current_time = int(time.time())
            
            # Check if registry key already exists
            cursor.execute('''
            SELECT id FROM registry 
            WHERE key_path = ? AND (value_name = ? OR value_name IS NULL)
            ''', (key_path, value_name))
            
            row = cursor.fetchone()
            
            if row:
                # Update existing registry key
                registry_id = row[0]
                cursor.execute('''
                UPDATE registry SET
                trusted = ?,
                reputation = ?,
                last_seen = ?,
                source = ?,
                description = ?,
                tags = ?,
                metadata = ?
                WHERE id = ?
                ''', (trusted, reputation, current_time, source, 
                      description, tags, metadata, registry_id))
                
                # Record change
                registry_key = f"{key_path}|{value_name}"
                self._record_change(
                    change_type="update",
                    item_type="registry", 
                    item_key=registry_key,
                    source=source,
                    old_data=self.cache["registry"].get(registry_key, {}),
                    new_data=registry_data
                )
            else:
                # Insert new registry key
                cursor.execute('''
                INSERT INTO registry (
                    key_path, value_name, trusted, reputation,
                    source, first_seen, last_seen, description, tags, metadata
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (key_path, value_name, trusted, reputation,
                      source, current_time, current_time, description, tags, metadata))
                
                # Record change
                registry_key = f"{key_path}|{value_name}"
                self._record_change(
                    change_type="add",
                    item_type="registry", 
                    item_key=registry_key,
                    source=source,
                    old_data=None,
                    new_data=registry_data
                )
            
            conn.commit()
            
            # Update cache
            registry_key = f"{key_path}|{value_name}"
            registry_data["first_seen"] = current_time
            registry_data["last_seen"] = current_time
            self.cache["registry"][registry_key] = registry_data
            
            return True
            
        except Exception as e:
            conn.rollback()
            self.logger.error(f"Error adding registry key to baseline: {e}")
            return False
        finally:
            conn.close()
    
    def remove_from_baseline(self, item_type: str, item_key: str, 
                            source: str = "manual") -> bool:
        """
        Remove an item from the baseline.
        
        Args:
            item_type: Type of item ('process', 'binary', 'network', 'path', 'registry')
            item_key: Key to identify the item (name, hash, etc.)
            source: Source of the removal (e.g., 'manual', 'server')
            
        Returns:
            True if removed successfully, False otherwise
        """
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                try:
                    # Handle different item types
                    if item_type == "process":
                        # Record change
                        old_data = self.cache["processes"].get(item_key, {})
                        
                        # Remove from database
                        cursor.execute('DELETE FROM processes WHERE name = ?', (item_key,))
                        
                        # Remove from cache
                        if item_key in self.cache["processes"]:
                            del self.cache["processes"][item_key]
                    
                    elif item_type == "binary":
                        # Record change
                        old_data = self.cache["binaries"].get(item_key, {})
                        
                        # Remove from database
                        cursor.execute('DELETE FROM binaries WHERE hash = ?', (item_key,))
                        
                        # Remove from cache
                        if item_key in self.cache["binaries"]:
                            del self.cache["binaries"][item_key]
                    
                    elif item_type == "network":
                        # Record change
                        old_data = self.cache["network"].get(item_key, {})
                        
                        # Remove from database
                        cursor.execute('DELETE FROM network WHERE ip_pattern = ?', (item_key,))
                        
                        # Remove from cache
                        if item_key in self.cache["network"]:
                            del self.cache["network"][item_key]
                    
                    elif item_type == "path":
                        # Record change
                        old_data = self.cache["paths"].get(item_key, {})
                        
                        # Remove from database
                        cursor.execute('DELETE FROM paths WHERE path_pattern = ?', (item_key,))
                        
                        # Remove from cache
                        if item_key in self.cache["paths"]:
                            del self.cache["paths"][item_key]
                    
                    elif item_type == "registry":
                        # Split key into path and value
                        if '|' in item_key:
                            key_path, value_name = item_key.split('|', 1)
                        else:
                            key_path, value_name = item_key, ""
                        
                        # Record change
                        old_data = self.cache["registry"].get(item_key, {})
                        
                        # Remove from database
                        cursor.execute('''
                        DELETE FROM registry 
                        WHERE key_path = ? AND (value_name = ? OR value_name IS NULL)
                        ''', (key_path, value_name))
                        
                        # Remove from cache
                        if item_key in self.cache["registry"]:
                            del self.cache["registry"][item_key]
                    
                    else:
                        self.logger.warning(f"Unknown baseline item type: {item_type}")
                        return False
                    
                    # Record change
                    self._record_change(
                        change_type="remove",
                        item_type=item_type, 
                        item_key=item_key,
                        source=source,
                        old_data=old_data,
                        new_data=None
                    )
                    
                    conn.commit()
                    return True
                    
                except Exception as e:
                    conn.rollback()
                    self.logger.error(f"Error removing from baseline: {e}")
                    return False
                finally:
                    conn.close()
        except Exception as e:
            self.logger.error(f"Error removing from baseline: {e}")
            return False
    
    def update_from_server(self, server_data: Dict[str, Any]) -> bool:
        """
        Update baseline from server data.
        
        Args:
            server_data: Baseline data from server
            
        Returns:
            True if updated successfully, False otherwise
        """
        try:
            with self.lock:
                # Check version
                server_version = server_data.get("meta", {}).get("version", 0)
                current_version = self.meta.get("version", 0)
                
                if server_version <= current_version:
                    self.logger.info(f"Server baseline version ({server_version}) is not newer than current version ({current_version})")
                    return False
                
                # Process different item types
                items_updated = 0
                
                # Process processes
                if "processes" in server_data:
                    for process_info in server_data["processes"]:
                        if self._add_process(process_info, "server"):
                            items_updated += 1
                
                # Process binaries
                if "binaries" in server_data:
                    for binary_info in server_data["binaries"]:
                        if self._add_binary(binary_info, "server"):
                            items_updated += 1
                
                # Process network connections
                if "network" in server_data:
                    for network_info in server_data["network"]:
                        if self._add_network(network_info, "server"):
                            items_updated += 1
                
                # Process paths
                if "paths" in server_data:
                    for path_info in server_data["paths"]:
                        if self._add_path(path_info, "server"):
                            items_updated += 1
                
                # Process registry
                if "registry" in server_data:
                    for registry_info in server_data["registry"]:
                        if self._add_registry(registry_info, "server"):
                            items_updated += 1
                
                # Process removals
                if "removals" in server_data:
                    for removal in server_data["removals"]:
                        item_type = removal.get("type")
                        item_key = removal.get("key")
                        
                        if item_type and item_key:
                            if self.remove_from_baseline(item_type, item_key, "server"):
                                items_updated += 1
                
                # Update metadata
                if "meta" in server_data:
                    self.meta.update(server_data["meta"])
                    self.meta["last_updated"] = time.time()
                
                self.logger.info(f"Updated {items_updated} baseline items from server (version {server_version})")
                return True
        
        except Exception as e:
            self.logger.error(f"Error updating baseline from server: {e}")
            return False
    
    def _compute_file_hash(self, file_path: str) -> str:
        """Compute SHA-256 hash of a file."""
        try:
            sha256 = hashlib.sha256()
            with open(file_path, 'rb') as f:
                for block in iter(lambda: f.read(4096), b''):
                    sha256.update(block)
            return sha256.hexdigest()
        except Exception as e:
            self.logger.error(f"Error computing file hash: {e}")
            return ""
    
    def get_baseline_stats(self) -> Dict[str, int]:
        """Get statistics about the baseline."""
        with self.lock:
            return {
                "processes_count": len(self.cache["processes"]),
                "binaries_count": len(self.cache["binaries"]),
                "network_count": len(self.cache["network"]),
                "paths_count": len(self.cache["paths"]),
                "registry_count": len(self.cache["registry"]),
                "observations_count": sum(len(items) for items in self.observations.values()),
                "changes_count": len(self.changes),
                "last_updated": self.meta.get("last_updated", 0),
                "version": self.meta.get("version", 0)
            }
    
    def _match_pattern(self, value: str, pattern: str) -> bool:
        """Match a value against a pattern with wildcards."""
        if not pattern:
            return False
            
        # Convert wildcard pattern to regex
        if '*' in pattern:
            regex_pattern = '^' + re.escape(pattern).replace('\\*', '.*') + '$'
            return bool(re.match(regex_pattern, value, re.IGNORECASE))
        else:
            return pattern.lower() == value.lower()
    
    def _match_ip_pattern(self, ip: str, pattern: str) -> bool:
        """Match an IP address against a pattern (exact, wildcard, or CIDR)."""
        if not pattern:
            return False
            
        # Exact match
        if pattern == ip:
            return True
            
        # Wildcard match
        if '*' in pattern:
            regex_pattern = '^' + re.escape(pattern).replace('\\*', '.*') + '$'
            return bool(re.match(regex_pattern, ip))
            
        # CIDR match
        if '/' in pattern:
            try:
                network = ipaddress.ip_network(pattern, strict=False)
                ip_addr = ipaddress.ip_address(ip)
                return ip_addr in network
            except ValueError:
                return False
                
        return False
    
    def _record_change(self, change_type: str, item_type: str, item_key: str, 
                      source: str, old_data: Optional[Dict[str, Any]], 
                      new_data: Optional[Dict[str, Any]]) -> None:
        """Record a change to the baseline."""
        try:
            # Prepare change data
            change = {
                "timestamp": time.time(),
                "type": change_type,
                "item_type": item_type,
                "item_key": item_key,
                "source": source,
                "old_data": old_data,
                "new_data": new_data
            }
            
            # Add to in-memory changes list (limited size)
            self.changes.append(change)
            if len(self.changes) > self.max_changes:
                self.changes = self.changes[-self.max_changes:]
            
            # Add to database
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            try:
                cursor.execute('''
                INSERT INTO changes (
                    timestamp, type, item_type, item_key, source,
                    old_data, new_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    change["timestamp"],
                    change["type"],
                    change["item_type"],
                    change["item_key"],
                    change["source"],
                    json.dumps(change["old_data"]) if change["old_data"] else None,
                    json.dumps(change["new_data"]) if change["new_data"] else None
                ))
                
                conn.commit()
            except Exception as e:
                conn.rollback()
                self.logger.error(f"Error recording change: {e}")
            finally:
                conn.close()
        except Exception as e:
            self.logger.error(f"Error recording change: {e}")
    
    def get_changes(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        """
        Get recent changes to the baseline.
        
        Args:
            limit: Maximum number of changes to return
            offset: Offset for pagination
            
        Returns:
            List of change records
        """
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            cursor.execute('''
            SELECT * FROM changes
            ORDER BY timestamp DESC
            LIMIT ? OFFSET ?
            ''', (limit, offset))
            
            rows = cursor.fetchall()
            changes = []
            
            for row in rows:
                change = dict(row)
                
                # Parse JSON fields
                if change.get("old_data"):
                    try:
                        change["old_data"] = json.loads(change["old_data"])
                    except:
                        change["old_data"] = {}
                
                if change.get("new_data"):
                    try:
                        change["new_data"] = json.loads(change["new_data"])
                    except:
                        change["new_data"] = {}
                
                changes.append(change)
            
            conn.close()
            return changes
        except Exception as e:
            self.logger.error(f"Error retrieving changes: {e}")
            return []
    
    #
    # Learning Mode Functions
    #
    
    def _record_process_observation(self, process_info: Dict[str, Any]) -> None:
        """Record a process observation for learning mode."""
        if not self.learning_config["enabled"]:
            return
            
        try:
            # Extract key details
            name = process_info.get("name", "")
            cmd = " ".join(process_info.get("cmdline", []))
            exe_path = process_info.get("exe", "")
            
            if not name:
                return
            
            # Create observation key
            key = name
            
            # Create observation data
            data = {
                "name": name,
                "path": exe_path,
                "cmdline": cmd,
                "pid": process_info.get("pid"),
                "observed_time": time.time()
            }
            
            # Add file hash if executable exists
            if exe_path and os.path.exists(exe_path):
                data["hash"] = self._compute_file_hash(exe_path)
            
            # Add to observations
            self._add_observation("processes", key, data)
            
            # Check if it's time to promote observations
            self._check_and_promote_observations()
        except Exception as e:
            self.logger.error(f"Error recording process observation: {e}")
    
    def _record_binary_observation(self, file_path: str, file_hash: Optional[str] = None) -> None:
        """Record a binary observation for learning mode."""
        if not self.learning_config["enabled"]:
            return
            
        try:
            # Compute hash if not provided
            if not file_hash and os.path.exists(file_path):
                file_hash = self._compute_file_hash(file_path)
            
            if not file_hash:
                return
            
            # Create observation key
            key = file_hash
            
            # Create observation data
            data = {
                "hash": file_hash,
                "path": file_path,
                "observed_time": time.time()
            }
            
            # Add to observations
            self._add_observation("binaries", key, data)
            
            # Check if it's time to promote observations
            self._check_and_promote_observations()
        except Exception as e:
            self.logger.error(f"Error recording binary observation: {e}")
    
    def _record_network_observation(self, connection_info: Dict[str, Any]) -> None:
        """Record a network observation for learning mode."""
        if not self.learning_config["enabled"]:
            return
            
        try:
            # Extract connection details
            remote_addr = connection_info.get("raddr", {})
            remote_ip = remote_addr.get("ip", "")
            remote_port = remote_addr.get("port", 0)
            
            if not remote_ip:
                return
            
            # Create observation key
            key = remote_ip
            
            # Create observation data
            data = {
                "ip": remote_ip,
                "port": remote_port,
                "observed_time": time.time()
            }
            
            # Add process info if available
            process_pid = connection_info.get("pid", 0)
            if process_pid:
                try:
                    import psutil
                    process = psutil.Process(process_pid)
                    data["process"] = {
                        "pid": process_pid,
                        "name": process.name(),
                        "exe": process.exe() if hasattr(process, 'exe') else ""
                    }
                except:
                    pass
            
            # Add to observations
            self._add_observation("network", key, data)
            
            # Check if it's time to promote observations
            self._check_and_promote_observations()
        except Exception as e:
            self.logger.error(f"Error recording network observation: {e}")
    
    def _add_observation(self, obs_type: str, key: str, data: Dict[str, Any]) -> None:
        """Add an observation to learning storage."""
        try:
            # Initialize type if needed
            if obs_type not in self.observations:
                self.observations[obs_type] = {}
            
            # Initialize key if needed
            if key not in self.observations[obs_type]:
                self.observations[obs_type][key] = []
            
            # Add observation
            observation = {
                "timestamp": time.time(),
                "data": data,
                "source": "observation",
                "context": {}
            }
            
            # Add to in-memory observations
            self.observations[obs_type][key].append(observation)
            
            # Trim observations if too many
            max_observations = self.learning_config["min_observations"] * 2
            if len(self.observations[obs_type][key]) > max_observations:
                self.observations[obs_type][key] = self.observations[obs_type][key][-max_observations:]
            
            # Add to database
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            try:
                cursor.execute('''
                INSERT INTO observations (
                    type, key, data, timestamp, source, context, promoted
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    obs_type,
                    key,
                    json.dumps(data),
                    observation["timestamp"],
                    observation["source"],
                    json.dumps(observation["context"]),
                    False
                ))
                
                conn.commit()
            except Exception as e:
                conn.rollback()
                self.logger.error(f"Error storing observation: {e}")
            finally:
                conn.close()
        except Exception as e:
            self.logger.error(f"Error adding observation: {e}")
    
    def _check_and_promote_observations(self) -> None:
        """Check if there are enough observations to promote to baseline."""
        try:
            # Check processes
            self._promote_process_observations()
            
            # Check binaries
            self._promote_binary_observations()
            
            # Check network
            self._promote_network_observations()
        except Exception as e:
            self.logger.error(f"Error promoting observations: {e}")
    
    def _promote_process_observations(self) -> None:
        """Promote process observations to baseline if threshold met."""
        min_observations = self.learning_config["min_observations"]
        auto_threshold = self.learning_config["auto_promote_threshold"]
        
        for name, observations in self.observations["processes"].items():
            # Skip if not enough observations
            if len(observations) < min_observations:
                continue
            
            # Skip if already in baseline
            if name in self.cache["processes"]:
                continue
            
            # Calculate frequency patterns
            paths = {}
            hashes = {}
            
            for obs in observations:
                data = obs["data"]
                
                # Count paths
                path = data.get("path", "")
                if path:
                    paths.setdefault(path, 0)
                    paths[path] += 1
                
                # Count hashes
                file_hash = data.get("hash", "")
                if file_hash:
                    hashes.setdefault(file_hash, 0)
                    hashes[file_hash] += 1
            
            # Find most common path and hash
            common_path = max(paths.items(), key=lambda x: x[1])[0] if paths else ""
            common_hash = max(hashes.items(), key=lambda x: x[1])[0] if hashes else ""
            
            # Calculate confidence
            confidence = 0.0
            
            # Path consistency
            if paths:
                path_consistency = max(paths.values()) / sum(paths.values())
                confidence += path_consistency * 0.5
            
            # Hash consistency
            if hashes:
                hash_consistency = max(hashes.values()) / sum(hashes.values())
                confidence += hash_consistency * 0.5
            
            # Promote if confidence is high enough
            if confidence >= auto_threshold:
                self.logger.info(f"Auto-promoting process '{name}' to baseline (confidence: {confidence:.2f})")
                
                # Create process data
                process_data = {
                    "name": name,
                    "path_pattern": common_path,
                    "cmd_pattern": "",
                    "hash": common_hash,
                    "reputation": 0.6,  # Moderate confidence
                    "source": "learning",
                    "tags": ["auto-learned"],
                    "metadata": {
                        "observations": len(observations),
                        "confidence": confidence,
                        "promoted_time": time.time()
                    }
                }
                
                # Add to baseline
                self._add_process(process_data, "learning")
                
                # Mark observations as promoted
                self._mark_observations_promoted("processes", name)
    
    def _promote_binary_observations(self) -> None:
        """Promote binary observations to baseline if threshold met."""
        min_observations = self.learning_config["min_observations"]
        
        for file_hash, observations in self.observations["binaries"].items():
            # Skip if not enough observations
            if len(observations) < min_observations:
                continue
            
            # Skip if already in baseline
            if file_hash in self.cache["binaries"]:
                continue
            
            # Calculate path consistency
            paths = {}
            
            for obs in observations:
                data = obs["data"]
                
                # Count paths
                path = data.get("path", "")
                if path:
                    paths.setdefault(path, 0)
                    paths[path] += 1
            
            # Find most common path
            common_path = max(paths.items(), key=lambda x: x[1])[0] if paths else ""
            
            # Calculate confidence based on observations count
            confidence = min(0.7, 0.5 + (len(observations) / min_observations) * 0.1)
            
            self.logger.info(f"Auto-promoting binary '{file_hash}' to baseline (confidence: {confidence:.2f})")
            
            # Create binary data
            binary_data = {
                "hash": file_hash,
                "path": common_path,
                "description": f"Auto-learned binary from {common_path}",
                "reputation": confidence,
                "source": "learning",
                "tags": ["auto-learned"],
                "metadata": {
                    "observations": len(observations),
                    "promoted_time": time.time()
                }
            }
            
            # Add to baseline
            self._add_binary(binary_data, "learning")
            
            # Mark observations as promoted
            self._mark_observations_promoted("binaries", file_hash)
    
    def _promote_network_observations(self) -> None:
        """Promote network observations to baseline if threshold met."""
        min_observations = self.learning_config["min_observations"]
        
        for ip, observations in self.observations["network"].items():
            # Skip if not enough observations
            if len(observations) < min_observations:
                continue
            
            # Skip if already in baseline or if IP is not valid
            if ip in self.cache["network"] or not self._is_valid_ip(ip):
                continue
            
            # Calculate port consistency
            ports = {}
            processes = {}
            
            for obs in observations:
                data = obs["data"]
                
                # Count ports
                port = data.get("port", 0)
                if port:
                    ports.setdefault(port, 0)
                    ports[port] += 1
                
                # Count processes
                process_info = data.get("process", {})
                process_name = process_info.get("name", "")
                if process_name:
                    processes.setdefault(process_name, 0)
                    processes[process_name] += 1
            
            # Find common ports and processes
            common_ports = sorted([(port, count) for port, count in ports.items() 
                                if count >= min_observations])
            common_processes = sorted([(proc, count) for proc, count in processes.items() 
                                     if count >= min_observations])
            
            # Only promote if we have consistent ports or processes
            if common_ports or common_processes:
                # Calculate confidence based on observations count
                confidence = min(0.65, 0.5 + (len(observations) / min_observations) * 0.1)
                
                self.logger.info(f"Auto-promoting network '{ip}' to baseline (confidence: {confidence:.2f})")
                
                # Prepare port ranges
                port_ranges = []
                for port, _ in common_ports:
                    port_ranges.append(port)
                
                # Prepare allowed processes
                allowed_processes = [proc for proc, _ in common_processes]
                
                # Create network data
                network_data = {
                    "ip_pattern": ip,
                    "port_ranges": port_ranges if port_ranges else [],
                    "protocol": "",
                    "allowed_processes": allowed_processes if allowed_processes else [],
                    "reputation": confidence,
                    "source": "learning",
                    "description": f"Auto-learned network connection to {ip}",
                    "tags": ["auto-learned"],
                    "metadata": {
                        "observations": len(observations),
                        "promoted_time": time.time()
                    }
                }
                
                # Add to baseline
                self._add_network(network_data, "learning")
                
                # Mark observations as promoted
                self._mark_observations_promoted("network", ip)
    
    def _mark_observations_promoted(self, obs_type: str, key: str) -> None:
        """Mark observations as promoted in the database."""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            try:
                cursor.execute('''
                UPDATE observations
                SET promoted = 1
                WHERE type = ? AND key = ?
                ''', (obs_type, key))
                
                conn.commit()
            except Exception as e:
                conn.rollback()
                self.logger.error(f"Error marking observations as promoted: {e}")
            finally:
                conn.close()
        except Exception as e:
            self.logger.error(f"Error marking observations as promoted: {e}")
    
    def _is_valid_ip(self, ip: str) -> bool:
        """Check if a string is a valid IP address."""
        try:
            ipaddress.ip_address(ip)
            
            # Skip private and loopback addresses
            ip_obj = ipaddress.ip_address(ip)
            if ip_obj.is_private or ip_obj.is_loopback:
                return False
                
            return True
        except ValueError:
            return False
    
    def enable_learning_mode(self, enabled: bool = True) -> None:
        """
        Enable or disable learning mode.
        
        Args:
            enabled: Whether learning mode is enabled
        """
        self.learning_config["enabled"] = enabled
        self.meta["learning_mode"] = enabled
        
        if enabled:
            self.logger.info("Learning mode enabled")
            # Load observations from database
            self._load_observations()
        else:
            self.logger.info("Learning mode disabled")
            # Clear observations
            self.observations = {
                "processes": {},
                "binaries": {},
                "network": {},
                "paths": {}
            }