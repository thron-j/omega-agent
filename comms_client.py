#!/usr/bin/env python3
# comms_client.py - Enhanced Communication Client with Reliable Persistence
# Part of the Unified AI Caviar-Powered Cybersecurity Platform

import os
import json
import time
import random
import logging
import threading
import queue
import hashlib
import base64
import uuid
import traceback
import pickle
import sqlite3
from typing import Dict, List, Any, Optional, Union, Tuple
from datetime import datetime, timedelta

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    from urllib3.exceptions import InsecureRequestWarning
except ImportError:
    raise ImportError("Required packages not installed. Run 'pip install requests'")

from agent.crypto_utils import CryptoUtils
from utils.logger import SecureLogger
from utils.constants import COMMS_VERSION, LOG_LEVELS, DEFAULT_DATA_DIR

class DiskBackedQueue:
    """
    Persistent disk-backed queue for reliable message storage and forwarding.
    Uses SQLite for durability, with optimized batch operations and priorities.
    """
    
    def __init__(self, db_path: str, logger: Optional[logging.Logger] = None):
        """Initialize the disk-backed queue."""
        self.db_path = db_path
        self.logger = logger or logging.getLogger(__name__)
        self.in_memory_queue = queue.PriorityQueue()
        self.lock = threading.RLock()
        self.initialized = False
        
        # Stats for monitoring
        self.stats = {
            "enqueued": 0,
            "dequeued": 0,
            "persisted": 0,
            "loaded": 0,
            "errors": 0,
            "last_operation": 0
        }
        
        # Initialize database
        self._init_db()
    
    def _init_db(self) -> None:
        """Initialize the SQLite database for the queue."""
        try:
            # Ensure directory exists
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            
            with self.lock:
                # Connect to database
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Create queue table if it doesn't exist
                cursor.execute('''
                CREATE TABLE IF NOT EXISTS queue_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    priority INTEGER NOT NULL,
                    timestamp REAL NOT NULL,
                    endpoint TEXT NOT NULL,
                    data BLOB NOT NULL,
                    attempts INTEGER DEFAULT 0,
                    last_attempt REAL DEFAULT NULL
                )
                ''')
                
                # Create index for efficient retrieval
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_priority_timestamp ON queue_items (priority, timestamp)')
                
                conn.commit()
                conn.close()
                
                self.initialized = True
                self.logger.debug(f"Initialized disk-backed queue at {self.db_path}")
                
                # Load queue items from disk
                self._load_from_disk()
        except Exception as e:
            self.logger.error(f"Failed to initialize disk-backed queue: {e}")
            self.stats["errors"] += 1
    
    def _load_from_disk(self) -> None:
        """Load queue items from disk into memory."""
        if not self.initialized:
            return
            
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Get items ordered by priority and timestamp
                cursor.execute('''
                SELECT id, priority, timestamp, endpoint, data, attempts, last_attempt
                FROM queue_items
                ORDER BY priority ASC, timestamp ASC
                LIMIT 1000
                ''')
                
                items = cursor.fetchall()
                conn.close()
                
                # Add items to memory queue
                items_loaded = 0
                for item_id, priority, timestamp, endpoint, data_blob, attempts, last_attempt in items:
                    try:
                        data = pickle.loads(data_blob)
                        # Store item_id in the data for later reference
                        data["_db_id"] = item_id
                        data["_attempts"] = attempts
                        data["_last_attempt"] = last_attempt
                        self.in_memory_queue.put((priority, timestamp, endpoint, data))
                        items_loaded += 1
                    except Exception as e:
                        self.logger.warning(f"Failed to load queue item {item_id}: {e}")
                        self.stats["errors"] += 1
                
                self.stats["loaded"] += items_loaded
                self.logger.debug(f"Loaded {items_loaded} items from disk queue")
        except Exception as e:
            self.logger.error(f"Failed to load queue from disk: {e}")
            self.stats["errors"] += 1
    
    def put(self, priority: int, timestamp: float, endpoint: str, data: Dict[str, Any]) -> None:
        """Add an item to the queue."""
        try:
            with self.lock:
                # Add to memory queue first
                self.in_memory_queue.put((priority, timestamp, endpoint, data))
                
                # Then persist to disk
                if self.initialized:
                    conn = sqlite3.connect(self.db_path)
                    cursor = conn.cursor()
                    
                    # Prepare data for storage
                    data_blob = pickle.dumps(data)
                    
                    # Store in database
                    cursor.execute('''
                    INSERT INTO queue_items (priority, timestamp, endpoint, data, attempts, last_attempt)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ''', (priority, timestamp, endpoint, data_blob, 0, None))
                    
                    item_id = cursor.lastrowid
                    # Store the ID in the data for later reference
                    data["_db_id"] = item_id
                    data["_attempts"] = 0
                    data["_last_attempt"] = None
                    
                    conn.commit()
                    conn.close()
                    
                    self.stats["persisted"] += 1
                
                self.stats["enqueued"] += 1
                self.stats["last_operation"] = time.time()
        except Exception as e:
            self.logger.error(f"Failed to put item in queue: {e}")
            self.stats["errors"] += 1
    
    def get(self, block=True, timeout=None) -> Optional[Tuple[int, float, str, Dict[str, Any]]]:
        """Get an item from the queue."""
        try:
            # Get item from memory queue
            item = self.in_memory_queue.get(block=block, timeout=timeout)
            self.stats["dequeued"] += 1
            self.stats["last_operation"] = time.time()
            return item
        except queue.Empty:
            if self.initialized:
                # If memory queue is empty, try loading more from disk
                self._load_from_disk()
                try:
                    item = self.in_memory_queue.get(block=False)
                    self.stats["dequeued"] += 1
                    self.stats["last_operation"] = time.time()
                    return item
                except queue.Empty:
                    pass
            return None
        except Exception as e:
            self.logger.error(f"Failed to get item from queue: {e}")
            self.stats["errors"] += 1
            return None
    
    def update_attempt(self, data: Dict[str, Any], new_priority: int) -> None:
        """Update attempt count and priority for an item."""
        if not self.initialized or "_db_id" not in data:
            return
            
        item_id = data["_db_id"]
        attempts = data.get("_attempts", 0) + 1
        
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Update attempt count and priority
                cursor.execute('''
                UPDATE queue_items
                SET attempts = ?, last_attempt = ?, priority = ?
                WHERE id = ?
                ''', (attempts, time.time(), new_priority, item_id))
                
                conn.commit()
                conn.close()
                
                # Update in-memory data
                data["_attempts"] = attempts
                data["_last_attempt"] = time.time()
        except Exception as e:
            self.logger.error(f"Failed to update attempt for item {item_id}: {e}")
            self.stats["errors"] += 1
    
    def remove(self, data: Dict[str, Any]) -> None:
        """Remove an item from the disk queue."""
        if not self.initialized or "_db_id" not in data:
            return
            
        item_id = data["_db_id"]
        
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Delete item from database
                cursor.execute('DELETE FROM queue_items WHERE id = ?', (item_id,))
                
                conn.commit()
                conn.close()
        except Exception as e:
            self.logger.error(f"Failed to remove item {item_id} from queue: {e}")
            self.stats["errors"] += 1
    
    def task_done(self, data: Dict[str, Any]) -> None:
        """Mark a task as done and remove it from disk."""
        self.remove(data)
        self.in_memory_queue.task_done()
    
    def purge_expired(self, max_age: float = 86400) -> int:
        """Purge expired items from the queue."""
        if not self.initialized:
            return 0
            
        try:
            with self.lock:
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                
                # Delete expired items
                cursor.execute('''
                DELETE FROM queue_items 
                WHERE timestamp < ?
                ''', (time.time() - max_age,))
                
                count = cursor.rowcount
                conn.commit()
                conn.close()
                
                self.logger.debug(f"Purged {count} expired items from queue")
                return count
        except Exception as e:
            self.logger.error(f"Failed to purge expired items: {e}")
            self.stats["errors"] += 1
            return 0
    
    def get_stats(self) -> Dict[str, Any]:
        """Get queue statistics."""
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Get total count
            cursor.execute('SELECT COUNT(*) FROM queue_items')
            total_count = cursor.fetchone()[0]
            
            # Get counts by priority
            cursor.execute('''
            SELECT priority, COUNT(*) 
            FROM queue_items 
            GROUP BY priority 
            ORDER BY priority
            ''')
            priority_counts = {priority: count for priority, count in cursor.fetchall()}
            
            # Get oldest and newest items
            cursor.execute('SELECT MIN(timestamp), MAX(timestamp) FROM queue_items')
            min_ts, max_ts = cursor.fetchone()
            
            conn.close()
            
            stats = self.stats.copy()
            stats.update({
                "total_disk_count": total_count,
                "priority_counts": priority_counts,
                "oldest_timestamp": min_ts,
                "newest_timestamp": max_ts,
                "memory_queue_size": self.in_memory_queue.qsize()
            })
            
            return stats

class CommsClient:
    """
    Enhanced secure communication client for the Omega agent with guaranteed delivery.
    
    Features:
    - Disk-backed message queue for durability across restarts
    - Adaptive retry mechanism with back-off
    - Batch processing for efficiency
    - Comprehensive health metrics
    - Dead letter queue for undeliverable messages
    """
    
    def __init__(self, server_url: str, agent_id: str, crypto: CryptoUtils, 
                 cert_verify: bool = True, logger: Optional[SecureLogger] = None):
        """
        Initialize the communications client.
        
        Args:
            server_url: Base URL of the Haven server
            agent_id: Unique identifier for this Omega agent
            crypto: CryptoUtils instance for encryption/signing
            cert_verify: Whether to verify server TLS certificates
            logger: SecureLogger instance for logging
        """
        self.server_url = server_url
        self.agent_id = agent_id
        self.crypto = crypto
        self.cert_verify = cert_verify
        
        # Set up logger
        self.logger = logger or logging.getLogger(__name__)
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)
        
        # Initialize session with retry capabilities
        self.session = self._create_session()
        
        # Command cache to avoid processing duplicates
        self.processed_commands = set()
        self._command_cache_limit = 1000  # Maximum number of command IDs to remember
        
        # Create data directories
        self.data_dir = os.path.join(DEFAULT_DATA_DIR, "queue")
        self.dead_letter_dir = os.path.join(DEFAULT_DATA_DIR, "dead_letters")
        os.makedirs(self.data_dir, exist_ok=True)
        os.makedirs(self.dead_letter_dir, exist_ok=True)
        
        # Enhanced: Initialize disk-backed queue
        queue_db_path = os.path.join(self.data_dir, f"queue_{agent_id}.db")
        self.retry_queue = DiskBackedQueue(queue_db_path, self.logger)
        
        # Initialize dead letter queue for undeliverable messages
        self.dead_letter_count = 0
        
        # Initialize retry thread
        self.retry_thread = None
        self.running = False
        
        # API endpoints
        self.endpoints = {
            "register": "/api/v1/agent/register",
            "telemetry": "/api/v1/agent/telemetry",
            "heartbeat": "/api/v1/agent/heartbeat",
            "command_poll": "/api/v1/agent/commands",
            "command_result": "/api/v1/agent/command/result",
            "model_updates": "/api/v1/agent/updates",
            "forensics": "/api/v1/agent/forensics",
            "health": "/api/v1/agent/health",
            "batch": "/api/v1/agent/batch"  # New endpoint for batch processing
        }
        
        # Random jitter for avoiding thundering herd problems
        self.jitter = lambda base: base * (0.5 + random.random())
        
        # Session token from server
        self.session_token = None
        self.token_expiry = None
        
        # Communication metrics for health monitoring
        self.metrics = {
            "messages_sent": 0,
            "messages_failed": 0,
            "batches_sent": 0,
            "retry_count": 0,
            "last_success_time": 0,
            "last_failure_time": 0,
            "dead_letter_count": 0,
            "avg_latency": 0,
            "total_latency": 0,
            "uptime": time.time(),
            "status": "initialized"
        }
        
        # Batch processing
        self.batch_size = 10  # Max items to batch together
        self.batch_timeout = 5  # Max seconds to wait before sending a batch
        self.batch_queue = queue.Queue()
        self.batch_thread = None
        self.last_batch_time = 0
        
        # Start threads
        self._start_retry_thread()
        self._start_batch_thread()
        
        self.logger.info(f"Enhanced CommsClient initialized for agent {agent_id}")
    
    def _create_session(self) -> requests.Session:
        """Create and configure a requests session with retries and TLS."""
        session = requests.Session()
        
        # Configure retries for transient failures
        retry_strategy = Retry(
            total=3,
            backoff_factor=0.5,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["POST", "GET"]
        )
        
        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        
        # Configure client certificates for mutual TLS if available
        if self.crypto.has_client_certs():
            session.cert = (self.crypto.cert_path, self.crypto.key_path)
        
        # Set default timeout
        session.request = lambda *args, **kwargs: super(requests.Session, session).request(
            *args, **{**kwargs, 'timeout': kwargs.get('timeout', 30)}
        )
        
        # Suppress insecure warnings if verify is disabled (for development only)
        if not self.cert_verify:
            self.logger.warning("TLS certificate verification disabled - INSECURE MODE")
            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
        
        return session
    
    def _start_retry_thread(self) -> None:
        """Start the background thread that retries failed transmissions."""
        if self.retry_thread is not None and self.retry_thread.is_alive():
            return
            
        self.running = True
        self.retry_thread = threading.Thread(target=self._retry_worker, daemon=True)
        self.retry_thread.start()
        self.logger.debug("Retry thread started")
    
    def _start_batch_thread(self) -> None:
        """Start the background thread that processes message batches."""
        if self.batch_thread is not None and self.batch_thread.is_alive():
            return
            
        self.batch_thread = threading.Thread(target=self._batch_worker, daemon=True)
        self.batch_thread.start()
        self.logger.debug("Batch processing thread started")
    
    def _batch_worker(self) -> None:
        """Worker thread that processes message batches."""
        while self.running:
            try:
                current_batch = []
                batch_start_time = time.time()
                
                # Wait for the first message
                try:
                    item = self.batch_queue.get(timeout=0.5)
                    current_batch.append(item)
                    self.batch_queue.task_done()
                except queue.Empty:
                    # No messages in the queue
                    continue
                
                # Collect more messages up to batch size or timeout
                batch_deadline = batch_start_time + self.batch_timeout
                while len(current_batch) < self.batch_size and time.time() < batch_deadline:
                    try:
                        item = self.batch_queue.get(timeout=0.1)
                        current_batch.append(item)
                        self.batch_queue.task_done()
                    except queue.Empty:
                        break
                
                if current_batch:
                    # Process the batch
                    self._send_batch(current_batch)
            except Exception as e:
                self.logger.error(f"Error in batch worker: {e}")
                time.sleep(5)  # Wait a bit on error
    
    def _send_batch(self, batch: List[Dict[str, Any]]) -> None:
        """Send a batch of messages to the server."""
        if not batch:
            return
            
        # Ensure authentication
        if not self._ensure_token_valid():
            # Queue all items for later retry
            for item in batch:
                endpoint = item.pop("_endpoint", self.endpoints["telemetry"])
                self.retry_queue.put(1, time.time(), endpoint, item)
            return
        
        # Prepare batch payload
        batch_payload = {
            "agent_id": self.agent_id,
            "timestamp": time.time(),
            "message_count": len(batch),
            "batch_id": str(uuid.uuid4()),
            "messages": batch
        }
        
        # Sign the payload
        if self.crypto.can_sign():
            batch_json = json.dumps(batch_payload).encode()
            signature = self.crypto.sign_data(batch_json)
            batch_payload["signature"] = signature
        
        # Send batch
        url = f"{self.server_url}{self.endpoints['batch']}"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.session_token}"
        }
        
        try:
            start_time = time.time()
            response = self.session.post(
                url,
                json=batch_payload,
                headers=headers,
                verify=self.cert_verify,
                timeout=30
            )
            
            latency = time.time() - start_time
            
            if response.status_code == 200:
                # Success
                try:
                    resp_data = response.json()
                    if "session_token" in resp_data:
                        self.session_token = resp_data["session_token"]
                        token_lifetime = resp_data.get("token_expiry_seconds", 3600)
                        self.token_expiry = time.time() + (token_lifetime * 0.8)
                        self.logger.debug("Received new session token")
                    
                    # Update metrics
                    self.metrics["messages_sent"] += len(batch)
                    self.metrics["batches_sent"] += 1
                    self.metrics["last_success_time"] = time.time()
                    self.metrics["total_latency"] += latency
                    self.metrics["avg_latency"] = self.metrics["total_latency"] / self.metrics["batches_sent"]
                    self.metrics["status"] = "connected"
                    
                    self.logger.debug(f"Batch of {len(batch)} messages sent successfully")
                    return
                except Exception as e:
                    self.logger.warning(f"Error parsing batch response: {e}")
            
            # Handle errors
            if response.status_code == 429:
                # Rate limited - queue for retry
                retry_after = int(response.headers.get("Retry-After", "5"))
                self.logger.warning(f"Rate limited by server, retry after {retry_after}s")
                priority = max(2, retry_after // 5)
                for item in batch:
                    endpoint = item.pop("_endpoint", self.endpoints["telemetry"])
                    self.retry_queue.put(priority, time.time(), endpoint, item)
                    
                self.metrics["messages_failed"] += len(batch)
                self.metrics["last_failure_time"] = time.time()
                self.metrics["status"] = "rate_limited"
            elif response.status_code in (401, 403):
                # Auth failure - clear token and retry
                self.logger.error("Authentication failed, token may be invalid")
                self.session_token = None
                for item in batch:
                    endpoint = item.pop("_endpoint", self.endpoints["telemetry"])
                    self.retry_queue.put(1, time.time(), endpoint, item)
                    
                self.metrics["messages_failed"] += len(batch)
                self.metrics["last_failure_time"] = time.time()
                self.metrics["status"] = "auth_failure"
            elif response.status_code >= 500:
                # Server error - queue for retry
                self.logger.warning(f"Server error: {response.status_code}")
                for item in batch:
                    endpoint = item.pop("_endpoint", self.endpoints["telemetry"])
                    self.retry_queue.put(2, time.time(), endpoint, item)
                    
                self.metrics["messages_failed"] += len(batch)
                self.metrics["last_failure_time"] = time.time()
                self.metrics["status"] = "server_error"
            else:
                # Other error - queue for retry
                self.logger.warning(f"Batch send failed with status {response.status_code}: {response.text}")
                for item in batch:
                    endpoint = item.pop("_endpoint", self.endpoints["telemetry"])
                    self.retry_queue.put(2, time.time(), endpoint, item)
                    
                self.metrics["messages_failed"] += len(batch)
                self.metrics["last_failure_time"] = time.time()
                self.metrics["status"] = "unknown_error"
                
        except requests.RequestException as e:
            # Network error - queue for retry
            self.logger.warning(f"Network error sending batch: {e}")
            for item in batch:
                endpoint = item.pop("_endpoint", self.endpoints["telemetry"])
                self.retry_queue.put(2, time.time(), endpoint, item)
                
            self.metrics["messages_failed"] += len(batch)
            self.metrics["last_failure_time"] = time.time()
            self.metrics["status"] = "network_error"
    
    def _retry_worker(self) -> None:
        """Worker thread that processes the retry queue."""
        dead_letter_check_time = time.time()
        
        while self.running:
            try:
                # Periodically purge expired items and check dead letter queue
                current_time = time.time()
                if current_time - dead_letter_check_time > 3600:  # Once per hour
                    self.retry_queue.purge_expired(86400)  # Purge items older than 24 hours
                    dead_letter_check_time = current_time
                
                # Get item from queue with timeout to allow for clean shutdown
                queue_item = self.retry_queue.get(block=True, timeout=1.0)
                if not queue_item:
                    continue
                    
                priority, timestamp, endpoint, data = queue_item
                
                # Check if too old (7 days max)
                if time.time() - data.get("timestamp", time.time()) > 7 * 86400:
                    self.logger.warning(f"Dropping expired item (7+ days old): {endpoint}")
                    self._move_to_dead_letter(endpoint, data, "expired")
                    self.retry_queue.task_done(data)
                    continue
                
                # Check attempt count
                attempts = data.get("_attempts", 0)
                if attempts >= 10:  # Maximum attempts
                    self.logger.warning(f"Moving to dead letter queue after {attempts} failed attempts: {endpoint}")
                    self._move_to_dead_letter(endpoint, data, "max_attempts")
                    self.retry_queue.task_done(data)
                    continue
                
                # Calculate exponential backoff based on priority
                # Priority 1 = retry immediately, 2 = retry soon, 3+ = exponential backoff
                backoff = 0 if priority == 1 else min(300, 2 ** (priority - 2))
                backoff = self.jitter(backoff)  # Add randomness to avoid thundering herd
                
                # Sleep before retry
                if backoff > 0:
                    time.sleep(backoff)
                
                # Attempt to send
                self.logger.debug(f"Retrying {endpoint} (attempt {attempts+1})")
                self.metrics["retry_count"] += 1
                success = self._send_request(endpoint, data, is_retry=True)
                
                if success:
                    self.logger.debug(f"Retry successful: {endpoint}")
                    self.retry_queue.task_done(data)
                else:
                    # Re-queue with higher priority
                    new_priority = min(10, priority + 1)  # Limit max priority
                    self.logger.debug(f"Retry failed, re-queueing with priority {new_priority}: {endpoint}")
                    self.retry_queue.update_attempt(data, new_priority)
                    self.retry_queue.task_done(data)
                    # Re-add to queue with new priority
                    self.retry_queue.put(new_priority, time.time(), endpoint, data)
            
            except Exception as e:
                self.logger.error(f"Error in retry worker: {e}")
                self.logger.debug(traceback.format_exc())
                time.sleep(5)  # Wait a bit on error
    
    def _move_to_dead_letter(self, endpoint: str, data: Dict[str, Any], reason: str) -> None:
        """Move a message to the dead letter queue."""
        try:
            # Add metadata
            data["_dead_letter_time"] = time.time()
            data["_dead_letter_reason"] = reason
            data["_endpoint"] = endpoint
            
            # Create filename
            timestamp = datetime.fromtimestamp(data.get("timestamp", time.time()))
            timestamp_str = timestamp.strftime("%Y%m%d_%H%M%S")
            event_type = data.get("type", "unknown")
            filename = f"{timestamp_str}_{event_type}_{self.dead_letter_count}.json"
            filepath = os.path.join(self.dead_letter_dir, filename)
            
            # Write to file
            with open(filepath, 'w') as f:
                json.dump(data, f, indent=2)
            
            self.dead_letter_count += 1
            self.metrics["dead_letter_count"] += 1
            
            self.logger.info(f"Moved message to dead letter queue: {filepath}")
        except Exception as e:
            self.logger.error(f"Failed to move message to dead letter queue: {e}")
    
    def _send_request(self, endpoint: str, data: Dict[str, Any], 
                      is_retry: bool = False) -> bool:
        """
        Send a request to the Haven server.
        
        Args:
            endpoint: API endpoint to call
            data: Data to send
            is_retry: Whether this is a retry attempt
        
        Returns:
            True if successful, False otherwise
        """
        url = f"{self.server_url}{endpoint}"
        headers = {"Content-Type": "application/json"}
        
        # Add session token if we have one
        if self.session_token:
            headers["Authorization"] = f"Bearer {self.session_token}"
        
        # Sign the payload if crypto is available
        if "signature" not in data and self.crypto.can_sign():
            # Create a copy to avoid modifying the original
            data_copy = data.copy()
            
            # Remove any existing signatures (just in case)
            data_copy.pop("signature", None)
            
            # Add timestamp if not present
            if "timestamp" not in data_copy:
                data_copy["timestamp"] = time.time()
            
            # Add agent ID if not present
            if "agent_id" not in data_copy:
                data_copy["agent_id"] = self.agent_id
            
            # Sign the payload
            signature = self.crypto.sign_data(json.dumps(data_copy).encode())
            data_copy["signature"] = signature
            
            # Use the signed data
            data = data_copy
        
        try:
            start_time = time.time()
            response = self.session.post(
                url,
                json=data,
                headers=headers,
                verify=self.cert_verify,
                timeout=30
            )
            
            latency = time.time() - start_time
            
            # Check for token refresh in response
            if response.status_code == 200:
                try:
                    resp_data = response.json()
                    if "session_token" in resp_data:
                        self.session_token = resp_data["session_token"]
                        # Set expiry to 80% of token lifetime to ensure we refresh before expiry
                        token_lifetime = resp_data.get("token_expiry_seconds", 3600)
                        self.token_expiry = time.time() + (token_lifetime * 0.8)
                        self.logger.debug("Received new session token")
                except Exception as e:
                    self.logger.debug(f"Error parsing response JSON: {e}")
                
                # Update metrics
                self.metrics["messages_sent"] += 1
                self.metrics["last_success_time"] = time.time()
                self.metrics["total_latency"] += latency
                self.metrics["avg_latency"] = (
                    self.metrics["total_latency"] / 
                    (self.metrics["messages_sent"] + self.metrics["batches_sent"])
                )
                self.metrics["status"] = "connected"
            
            # Handle rate limiting
            if response.status_code == 429:
                retry_after = int(response.headers.get("Retry-After", "5"))
                self.logger.warning(f"Rate limited by server, retry after {retry_after}s")
                self.metrics["messages_failed"] += 1
                self.metrics["last_failure_time"] = time.time()
                self.metrics["status"] = "rate_limited"
                if not is_retry:
                    # Queue for retry with delay based on Retry-After
                    self.retry_queue.put(max(2, retry_after // 5), time.time(), endpoint, data)
                return False
            
            # Handle authentication issues
            if response.status_code in (401, 403):
                self.logger.error("Authentication failed, token may be invalid")
                self.metrics["messages_failed"] += 1
                self.metrics["last_failure_time"] = time.time()
                self.metrics["status"] = "auth_failure"
                # Clear token to force re-authentication
                self.session_token = None
                return False
            
            # Handle server errors
            if response.status_code >= 500:
                self.logger.warning(f"Server error: {response.status_code}")
                self.metrics["messages_failed"] += 1
                self.metrics["last_failure_time"] = time.time()
                self.metrics["status"] = "server_error"
                if not is_retry:
                    # Queue for retry with exponential backoff
                    self.retry_queue.put(2, time.time(), endpoint, data)
                return False
            
            # Success case
            if 200 <= response.status_code < 300:
                return True
            
            # Other error cases
            self.logger.warning(f"Request failed with status {response.status_code}: {response.text}")
            self.metrics["messages_failed"] += 1
            self.metrics["last_failure_time"] = time.time()
            self.metrics["status"] = f"http_{response.status_code}"
            return False
            
        except requests.RequestException as e:
            self.logger.warning(f"Request error for {endpoint}: {e}")
            self.metrics["messages_failed"] += 1
            self.metrics["last_failure_time"] = time.time()
            self.metrics["status"] = "network_error"
            if not is_retry:
                # Queue for retry with exponential backoff
                self.retry_queue.put(2, time.time(), endpoint, data)
            return False
    
    def _ensure_token_valid(self) -> bool:
        """
        Ensure we have a valid session token.
        
        Returns:
            True if token is valid, False otherwise
        """
        # Check if token exists and is still valid
        if self.session_token and self.token_expiry and time.time() < self.token_expiry:
            return True
        
        # We need to authenticate or re-authenticate
        self.logger.debug("Authenticating to refresh session token")
        
        # Try to register/authenticate
        result = self.register({
            "agent_id": self.agent_id,
            "request_token": True
        })
        
        return result is not None and result.get("status") == "success"
    
    def register(self, registration_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Register this agent with the Haven server.
        
        Args:
            registration_data: Agent information for registration
        
        Returns:
            Response data if successful, None otherwise
        """
        # Ensure agent_id is included
        if "agent_id" not in registration_data:
            registration_data["agent_id"] = self.agent_id
        
        # Add timestamp
        if "timestamp" not in registration_data:
            registration_data["timestamp"] = time.time()
        
        # Add version information
        registration_data["comms_version"] = COMMS_VERSION
        
        # Generate a nonce for replay protection
        registration_data["nonce"] = str(uuid.uuid4())
        
        url = f"{self.server_url}{self.endpoints['register']}"
        headers = {"Content-Type": "application/json"}
        
        # Sign the registration data
        if self.crypto.can_sign():
            signature = self.crypto.sign_data(json.dumps(registration_data).encode())
            registration_data["signature"] = signature
        
        try:
            response = self.session.post(
                url,
                json=registration_data,
                headers=headers,
                verify=self.cert_verify,
                timeout=30
            )
            
            if response.status_code == 200:
                try:
                    resp_data = response.json()
                    
                    # Store session token if provided
                    if "session_token" in resp_data:
                        self.session_token = resp_data["session_token"]
                        # Set expiry to 80% of token lifetime to ensure we refresh before expiry
                        token_lifetime = resp_data.get("token_expiry_seconds", 3600)
                        self.token_expiry = time.time() + (token_lifetime * 0.8)
                        self.logger.debug("Received session token during registration")
                    
                    # Verify server signature if crypto is available
                    if self.crypto.can_verify() and "server_signature" in resp_data:
                        # Extract data to verify (everything except the signature)
                        verify_data = resp_data.copy()
                        server_sig = verify_data.pop("server_signature")
                        
                        if not self.crypto.verify_data(json.dumps(verify_data).encode(), server_sig):
                            self.logger.warning("Server signature verification failed!")
                            return None
                    
                    # Update metrics
                    self.metrics["status"] = "registered"
                    self.metrics["last_success_time"] = time.time()
                    
                    return resp_data
                    
                except Exception as e:
                    self.logger.error(f"Error parsing registration response: {e}")
                    return None
            else:
                self.logger.error(f"Registration failed with status {response.status_code}: {response.text}")
                return None
                
        except requests.RequestException as e:
            self.logger.error(f"Registration request error: {e}")
            return None
    
    def send_telemetry(self, telemetry_data: Dict[str, Any]) -> bool:
        """
        Send telemetry data to Haven.
        
        Args:
            telemetry_data: Telemetry data to send
        
        Returns:
            True if successful or queued, False if failed
        """
        # Ensure we have a valid token
        if not self._ensure_token_valid():
            self.logger.warning("Unable to send telemetry, authentication failed")
            return False
        
        # Add metadata if not present
        if "agent_id" not in telemetry_data:
            telemetry_data["agent_id"] = self.agent_id
            
        if "timestamp" not in telemetry_data:
            telemetry_data["timestamp"] = time.time()
        
        # Add event ID for tracking
        if "event_id" not in telemetry_data:
            telemetry_data["event_id"] = str(uuid.uuid4())
        
        # Encrypt sensitive fields if configured
        if self.crypto.can_encrypt():
            # Create a copy to avoid modifying the original
            telemetry_copy = telemetry_data.copy()
            
            # Encrypt events data if present
            if "events" in telemetry_copy:
                try:
                    events_json = json.dumps(telemetry_copy["events"])
                    encrypted_events = self.crypto.encrypt_data(events_json.encode())
                    telemetry_copy["events"] = encrypted_events
                    telemetry_copy["events_encrypted"] = True
                except Exception as e:
                    self.logger.warning(f"Failed to encrypt events: {e}")
            
            telemetry_data = telemetry_copy
        
        # Add to batch queue
        try:
            item = telemetry_data.copy()
            item["_endpoint"] = self.endpoints["telemetry"]
            self.batch_queue.put(item)
            return True
        except Exception as e:
            self.logger.error(f"Failed to queue telemetry data: {e}")
            return False
    
    def send_heartbeat(self, heartbeat_data: Dict[str, Any]) -> bool:
        """
        Send heartbeat to Haven.
        
        Args:
            heartbeat_data: Heartbeat data including status and metrics
        
        Returns:
            True if successful or queued, False if failed
        """
        # Ensure we have a valid token
        if not self._ensure_token_valid():
            self.logger.warning("Unable to send heartbeat, authentication failed")
            return False
        
        # Add metadata if not present
        if "agent_id" not in heartbeat_data:
            heartbeat_data["agent_id"] = self.agent_id
            
        if "timestamp" not in heartbeat_data:
            heartbeat_data["timestamp"] = time.time()
        
        # Send heartbeat to server (high priority)
        success = self._send_request(self.endpoints["heartbeat"], heartbeat_data)
        
        # If failed, queue with high priority
        if not success:
            self.retry_queue.put(1, time.time(), self.endpoints["heartbeat"], heartbeat_data)
        
        return True
    
    def send_health_report(self, health_data: Dict[str, Any]) -> bool:
        """
        Send agent health report to Haven.
        
        Args:
            health_data: Health information and metrics
        
        Returns:
            True if successful or queued, False if failed
        """
        # Ensure we have a valid token
        if not self._ensure_token_valid():
            self.logger.warning("Unable to send health report, authentication failed")
            return False
        
        # Add metadata if not present
        if "agent_id" not in health_data:
            health_data["agent_id"] = self.agent_id
            
        if "timestamp" not in health_data:
            health_data["timestamp"] = time.time()
        
        # Add comms metrics
        health_data["comms_metrics"] = self.get_metrics()
        health_data["queue_stats"] = self.retry_queue.get_stats()
        
        # Send health data to server (medium priority)
        success = self._send_request(self.endpoints["health"], health_data)
        
        # If failed, queue with medium priority
        if not success:
            self.retry_queue.put(2, time.time(), self.endpoints["health"], health_data)
        
        return True
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get communication metrics."""
        metrics = self.metrics.copy()
        metrics["uptime_seconds"] = time.time() - metrics["uptime"]
        return metrics
    
    def poll_commands(self) -> List[Dict[str, Any]]:
        """
        Poll for commands from Haven.
        
        Returns:
            List of command objects, empty list if none or failed
        """
        # Ensure we have a valid token
        if not self._ensure_token_valid():
            self.logger.warning("Unable to poll commands, authentication failed")
            return []
        
        # Prepare poll request
        poll_data = {
            "agent_id": self.agent_id,
            "timestamp": time.time(),
            "nonce": str(uuid.uuid4())
        }
        
        url = f"{self.server_url}{self.endpoints['command_poll']}"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.session_token}"
        }
        
        # Sign the request if crypto is available
        if self.crypto.can_sign():
            signature = self.crypto.sign_data(json.dumps(poll_data).encode())
            poll_data["signature"] = signature
        
        try:
            response = self.session.post(
                url,
                json=poll_data,
                headers=headers,
                verify=self.cert_verify,
                timeout=30
            )
            
            if response.status_code == 200:
                try:
                    resp_data = response.json()
                    
                    # Verify server signature if crypto is available
                    if self.crypto.can_verify() and "server_signature" in resp_data:
                        # Extract data to verify (everything except the signature)
                        verify_data = resp_data.copy()
                        server_sig = verify_data.pop("server_signature")
                        
                        if not self.crypto.verify_data(json.dumps(verify_data).encode(), server_sig):
                            self.logger.warning("Server signature verification failed!")
                            return []
                    
                    # Check for new session token
                    if "session_token" in resp_data:
                        self.session_token = resp_data["session_token"]
                        # Set expiry to 80% of token lifetime to ensure we refresh before expiry
                        token_lifetime = resp_data.get("token_expiry_seconds", 3600)
                        self.token_expiry = time.time() + (token_lifetime * 0.8)
                    
                    # Extract commands
                    commands = resp_data.get("commands", [])
                    
                    # Filter out already processed commands
                    new_commands = []
                    for cmd in commands:
                        cmd_id = cmd.get("command_id")
                        if cmd_id and cmd_id not in self.processed_commands:
                            new_commands.append(cmd)
                            # Add to processed set to avoid duplicates
                            self.processed_commands.add(cmd_id)
                    
                    # Limit the size of the processed commands set
                    if len(self.processed_commands) > self._command_cache_limit:
                        # Keep the most recent commands
                        self.processed_commands = set(list(self.processed_commands)[-self._command_cache_limit:])
                    
                    # Decrypt encrypted commands if present
                    for i, cmd in enumerate(new_commands):
                        if cmd.get("encrypted", False) and self.crypto.can_decrypt():
                            try:
                                encrypted_data = cmd.get("data", "")
                                if encrypted_data:
                                    decrypted_data = self.crypto.decrypt_data(encrypted_data)
                                    cmd["data"] = json.loads(decrypted_data.decode())
                                    cmd["encrypted"] = False
                                    new_commands[i] = cmd
                            except Exception as e:
                                self.logger.error(f"Failed to decrypt command: {e}")
                    
                    return new_commands
                    
                except Exception as e:
                    self.logger.error(f"Error parsing command poll response: {e}")
                    return []
            else:
                self.logger.warning(f"Command poll failed with status {response.status_code}")
                return []
                
        except requests.RequestException as e:
            self.logger.warning(f"Command poll request error: {e}")
            return []
    
    def send_command_result(self, command_id: str, result_data: Dict[str, Any]) -> bool:
        """
        Send command execution result to Haven.
        
        Args:
            command_id: ID of the command that was executed
            result_data: Result of the command execution
        
        Returns:
            True if successful or queued, False if failed
        """
        # Ensure we have a valid token
        if not self._ensure_token_valid():
            self.logger.warning("Unable to send command result, authentication failed")
            return False
        
        # Prepare result data
        result = {
            "agent_id": self.agent_id,
            "command_id": command_id,
            "timestamp": time.time(),
            "result": result_data
        }
        
        # Encrypt sensitive result data if configured
        if self.crypto.can_encrypt() and "data" in result_data:
            try:
                data_json = json.dumps(result_data["data"])
                encrypted_data = self.crypto.encrypt_data(data_json.encode())
                result_data["data"] = encrypted_data
                result_data["data_encrypted"] = True
                result["result"] = result_data
            except Exception as e:
                self.logger.warning(f"Failed to encrypt result data: {e}")
        
        # Send result to server
        success = self._send_request(self.endpoints["command_result"], result)
        
        # If failed, queue with medium priority
        if not success:
            self.retry_queue.put(2, time.time(), self.endpoints["command_result"], result)
        
        return True
    
    def check_model_updates(self, current_models: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """
        Check for model updates from Haven.
        
        Args:
            current_models: Dictionary of current model versions
        
        Returns:
            Dictionary of updated models if available, None otherwise
        """
        # Ensure we have a valid token
        if not self._ensure_token_valid():
            self.logger.warning("Unable to check model updates, authentication failed")
            return None
        
        # Prepare update check request
        update_data = {
            "agent_id": self.agent_id,
            "timestamp": time.time(),
            "current_versions": current_models
        }
        
        url = f"{self.server_url}{self.endpoints['model_updates']}"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.session_token}"
        }
        
        try:
            response = self.session.post(
                url,
                json=update_data,
                headers=headers,
                verify=self.cert_verify,
                timeout=60  # Longer timeout for model downloads
            )
            
            if response.status_code == 200:
                try:
                    resp_data = response.json()
                    
                    # Check if updates are available
                    if resp_data.get("updates_available", False):
                        updates = resp_data.get("updates", {})
                        
                        # Decrypt model data if encrypted
                        if self.crypto.can_decrypt():
                            for model_key, model_data in updates.items():
                                if isinstance(model_data, dict) and model_data.get("encrypted", False):
                                    try:
                                        encrypted_data = model_data.get("data", "")
                                        if encrypted_data:
                                            decrypted_data = self.crypto.decrypt_data(encrypted_data)
                                            updates[model_key] = decrypted_data
                                    except Exception as e:
                                        self.logger.error(f"Failed to decrypt model data for {model_key}: {e}")
                        
                        return updates
                    else:
                        self.logger.debug("No model updates available")
                        return None
                        
                except Exception as e:
                    self.logger.error(f"Error parsing model update response: {e}")
                    return None
            elif response.status_code == 304:
                # 304 Not Modified - no updates available
                self.logger.debug("No model updates available")
                return None
            else:
                self.logger.warning(f"Model update check failed with status {response.status_code}")
                return None
                
        except requests.RequestException as e:
            self.logger.warning(f"Model update check request error: {e}")
            return None
    
    def send_forensic_data(self, forensic_data: Dict[str, Any]) -> bool:
        """
        Send forensic data to Haven.
        
        Args:
            forensic_data: Forensic data to send
        
        Returns:
            True if successful or queued, False if failed
        """
        # Ensure we have a valid token
        if not self._ensure_token_valid():
            self.logger.warning("Unable to send forensic data, authentication failed")
            return False
        
        # Add metadata if not present
        if "agent_id" not in forensic_data:
            forensic_data["agent_id"] = self.agent_id
            
        if "timestamp" not in forensic_data:
            forensic_data["timestamp"] = time.time()
        
        # Generate a unique ID for this forensic submission
        if "forensic_id" not in forensic_data:
            forensic_data["forensic_id"] = str(uuid.uuid4())
        
        # Encrypt forensic data if configured
        if self.crypto.can_encrypt():
            # Create a copy to avoid modifying the original
            forensic_copy = forensic_data.copy()
            
            # Encrypt evidence data if present
            if "evidence" in forensic_copy:
                try:
                    evidence_json = json.dumps(forensic_copy["evidence"])
                    encrypted_evidence = self.crypto.encrypt_data(evidence_json.encode())
                    forensic_copy["evidence"] = encrypted_evidence
                    forensic_copy["evidence_encrypted"] = True
                except Exception as e:
                    self.logger.warning(f"Failed to encrypt forensic evidence: {e}")
            
            forensic_data = forensic_copy
        
        # Send forensic data to server
        # Use a different timeout for large forensic data
        url = f"{self.server_url}{self.endpoints['forensics']}"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.session_token}"
        }
        
        try:
            response = self.session.post(
                url,
                json=forensic_data,
                headers=headers,
                verify=self.cert_verify,
                timeout=120  # Longer timeout for forensic data
            )
            
            if 200 <= response.status_code < 300:
                self.logger.info(f"Forensic data sent successfully: {forensic_data.get('forensic_id')}")
                return True
            else:
                self.logger.warning(f"Forensic data upload failed with status {response.status_code}")
                # Queue for retry with medium priority
                self.retry_queue.put(2, time.time(), self.endpoints["forensics"], forensic_data)
                return True  # Return true since it's queued
                
        except requests.RequestException as e:
            self.logger.warning(f"Forensic data upload request error: {e}")
            # Queue for retry with medium priority
            self.retry_queue.put(2, time.time(), self.endpoints["forensics"], forensic_data)
            return True  # Return true since it's queued
    
    def process_dead_letters(self) -> Dict[str, Any]:
        """
        Process and optionally retry messages in the dead letter queue.
        
        Returns:
            Statistics about dead letter processing
        """
        stats = {
            "total": 0,
            "retried": 0,
            "deleted": 0,
            "errors": 0
        }
        
        try:
            # Get list of dead letter files
            files = os.listdir(self.dead_letter_dir)
            dead_letters = [f for f in files if f.endswith(".json")]
            
            stats["total"] = len(dead_letters)
            
            for filename in dead_letters:
                try:
                    filepath = os.path.join(self.dead_letter_dir, filename)
                    
                    # Read dead letter
                    with open(filepath, 'r') as f:
                        data = json.load(f)
                    
                    # Check if eligible for retry
                    last_attempt = data.get("_last_attempt")
                    if last_attempt:
                        time_since_attempt = time.time() - last_attempt
                        if time_since_attempt < 86400:  # Less than 1 day since last attempt
                            continue
                    
                    # Get endpoint
                    endpoint = data.pop("_endpoint", None)
                    if not endpoint:
                        os.remove(filepath)  # Remove invalid dead letter
                        stats["deleted"] += 1
                        continue
                    
                    # Retry sending
                    self.logger.info(f"Retrying dead letter: {filename}")
                    self.retry_queue.put(1, time.time(), endpoint, data)
                    stats["retried"] += 1
                    
                    # Remove the dead letter file
                    os.remove(filepath)
                except Exception as e:
                    self.logger.error(f"Error processing dead letter {filename}: {e}")
                    stats["errors"] += 1
        except Exception as e:
            self.logger.error(f"Error processing dead letters: {e}")
            stats["errors"] += 1
        
        return stats
    
    def stop(self) -> None:
        """Stop the communications client and cleanup resources."""
        self.logger.info("Stopping CommsClient")
        
        self.running = False
        
        # Wait for threads to terminate
        if self.retry_thread and self.retry_thread.is_alive():
            self.retry_thread.join(timeout=5)
        
        if self.batch_thread and self.batch_thread.is_alive():
            self.batch_thread.join(timeout=5)
        
        # Close session
        if self.session:
            self.session.close()