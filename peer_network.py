#!/usr/bin/env python3
# peer_network.py - Peer-to-Peer Network Module for Haven + Omega Framework
# Part of the Unified AI Caviar-Powered Cybersecurity Platform
#
# Provides secure peer discovery and communication between Omega agents,
# enabling decentralized threat intelligence sharing and coordination.

import os
import re
import sys
import json
import time
import socket
import random
import struct
import logging
import threading
import ipaddress
import subprocess
import hashlib
import uuid
import queue
import math
from typing import Dict, List, Set, Tuple, Any, Optional, Union
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor

try:
    import psutil
    import netifaces
    from scapy.all import ARP, Ether, srp, ICMP, IP, sr1
except ImportError:
    from warnings import warn
    warn("Optional dependencies missing. Install with: pip install psutil netifaces scapy")

from agent.crypto_utils import CryptoUtils
from utils.logger import SecureLogger
from utils.constants import PEER_PROTOCOL_VERSION

class PeerCommunicator:
    """
    Handles direct communication between Omega agents in a peer-to-peer fashion.
    """
    
    DEFAULT_PORT = 51713  # Custom port for peer communication
    MESSAGE_TYPES = {
        'discovery': 1,
        'heartbeat': 2,
        'threat_intel': 3,
        'command_relay': 4,
        'status_update': 5,
        'authentication': 6,
        # ENHANCEMENT: Add secure messaging types 
        'secure_challenge': 7,
        'secure_response': 8
    }
    
    def __init__(self, port: int = DEFAULT_PORT, logger: Optional[logging.Logger] = None):
        """Initialize the peer communicator with a specific port."""
        self.port = port
        self.socket = None
        self.running = False
        self.thread = None
        self.logger = logger or logging.getLogger(__name__)
        
        # ENHANCEMENT: Add message handlers and buffer
        self.message_handlers = {}
        self.message_buffer = queue.Queue(maxsize=1000)
        
        # ENHANCEMENT: Add tracking for message IDs to prevent replay attacks
        self.processed_message_ids = set()
        self.max_message_cache = 1000
        
        # ENHANCEMENT: Add security enforcement flags
        self.require_authentication = False
        self.require_encryption = False
        self.trusted_peers = set()
        self.peer_challenges = {}
    
    def start_listener(self) -> None:
        """Start the socket listener for peer messages."""
        if self.thread and self.thread.is_alive():
            return
            
        self.running = True
        self.thread = threading.Thread(target=self._listen_loop, daemon=True)
        self.thread.start()
        
        # ENHANCEMENT: Start message processor thread
        self.processor_thread = threading.Thread(target=self._process_messages_loop, daemon=True)
        self.processor_thread.start()
    
    def stop_listener(self) -> None:
        """Stop the socket listener."""
        self.running = False
        if self.socket:
            self.socket.close()
        
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2)
            
        if hasattr(self, 'processor_thread') and self.processor_thread.is_alive():
            self.processor_thread.join(timeout=2)
    
    def _listen_loop(self) -> None:
        """Main loop for listening to peer messages."""
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            
            # ENHANCEMENT: Try to bind to socket with retries
            bind_attempts = 0
            max_attempts = 5
            while bind_attempts < max_attempts:
                try:
                    self.socket.bind(('0.0.0.0', self.port))
                    break
                except OSError as e:
                    bind_attempts += 1
                    if bind_attempts >= max_attempts:
                        self.logger.error(f"Failed to bind to port {self.port} after {max_attempts} attempts: {e}")
                        return
                    self.logger.warning(f"Failed to bind to port {self.port}, retrying ({bind_attempts}/{max_attempts}): {e}")
                    time.sleep(2)
            
            self.socket.settimeout(1.0)  # 1 second timeout for clean shutdown
            
            while self.running:
                try:
                    data, addr = self.socket.recvfrom(4096)
                    
                    # ENHANCEMENT: Process message in separate thread
                    try:
                        # Parse message
                        message = json.loads(data.decode())
                        
                        # Add source address
                        message['_source_addr'] = addr
                        
                        # Queue for processing
                        try:
                            self.message_buffer.put(message, block=False)
                        except queue.Full:
                            self.logger.warning("Message buffer full, dropping message")
                            
                    except json.JSONDecodeError:
                        self.logger.warning(f"Received invalid JSON from {addr}")
                        
                except socket.timeout:
                    continue
                except Exception as e:
                    self.logger.error(f"Error receiving peer message: {e}")
                    time.sleep(1)
        except Exception as e:
            self.logger.error(f"Peer listener error: {e}")
        finally:
            if self.socket:
                self.socket.close()
                self.socket = None
    
    # ENHANCEMENT: Improved message processor with security validation
    def _process_messages_loop(self) -> None:
        """Process messages in the buffer."""
        while self.running:
            try:
                # Get message from buffer
                try:
                    message = self.message_buffer.get(timeout=1.0)
                except queue.Empty:
                    continue
                
                # Extract source address
                source_addr = message.get('_source_addr', ('unknown', 0))
                
                # Check for duplicate messages (anti-replay)
                if self._is_duplicate_message(message):
                    self.logger.debug(f"Dropping duplicate message from {source_addr[0]}")
                    self.message_buffer.task_done()
                    continue
                
                # Validate message security
                if not self._validate_message_security(message, source_addr):
                    self.logger.warning(f"Message from {source_addr[0]} failed security validation")
                    self.message_buffer.task_done()
                    continue
                
                # Process message based on type
                message_type = message.get('type')
                if message_type in self.message_handlers:
                    try:
                        self.message_handlers[message_type](message)
                    except Exception as e:
                        self.logger.error(f"Error processing message of type {message_type}: {e}")
                else:
                    self.logger.warning(f"Received message with unknown type: {message_type}")
                
                # Mark message as processed
                self.message_buffer.task_done()
                
            except Exception as e:
                self.logger.error(f"Error in message processor: {e}")
                time.sleep(1)
    
    # ENHANCEMENT: Add security validation
    def _validate_message_security(self, message: Dict[str, Any], source_addr: Tuple[str, int]) -> bool:
        """
        Validate message security requirements.
        
        Args:
            message: Message to validate
            source_addr: Source address (IP, port)
        
        Returns:
            True if message passes security check, False otherwise
        """
        # Skip validation if not enforced
        if not self.require_authentication:
            return True
        
        # Get source IP
        source_ip = source_addr[0]
        
        # Special case for secure challenge/response messages
        if message.get('type') in [self.MESSAGE_TYPES['secure_challenge'], self.MESSAGE_TYPES['secure_response']]:
            return True
        
        # Check if peer is trusted (authenticated)
        if source_ip not in self.trusted_peers:
            # Initiate challenge for untrusted peer
            self._send_security_challenge(source_ip)
            return False
        
        # Check for signature
        if 'signature' not in message:
            self.logger.warning(f"Unsigned message received from {source_ip}, rejected")
            return False
        
        # Check for encryption if required
        if (self.require_encryption and 
                message.get('type') in [self.MESSAGE_TYPES['threat_intel'], self.MESSAGE_TYPES['command_relay']]):
            if not message.get('encrypted', False):
                self.logger.warning(f"Unencrypted sensitive message from {source_ip}, rejected")
                return False
        
        return True
    
    # ENHANCEMENT: Add security challenge mechanism
    def _send_security_challenge(self, target_ip: str) -> None:
        """
        Send a security challenge to authenticate a peer.
        
        Args:
            target_ip: IP address of the peer to challenge
        """
        # Generate a random challenge
        challenge = os.urandom(32).hex()
        
        # Store challenge for validation
        self.peer_challenges[target_ip] = {
            "challenge": challenge,
            "timestamp": time.time()
        }
        
        # Send challenge
        challenge_msg = {
            "type": self.MESSAGE_TYPES['secure_challenge'],
            "challenge": challenge,
            "timestamp": time.time(),
            "message_id": str(uuid.uuid4())
        }
        
        self._send_raw_message(target_ip, challenge_msg)
        self.logger.debug(f"Sent security challenge to {target_ip}")
    
    # ENHANCEMENT: Add helper method for raw message sending
    def _send_raw_message(self, target_ip: str, message: Dict[str, Any]) -> bool:
        """
        Send a raw message without additional processing.
        
        Args:
            target_ip: IP address of the target
            message: Message to send
            
        Returns:
            True if sent successfully, False otherwise
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(5)
            message_bytes = json.dumps(message).encode()
            sock.sendto(message_bytes, (target_ip, self.port))
            return True
        except Exception as e:
            self.logger.error(f"Error sending raw message to {target_ip}: {e}")
            return False
        finally:
            sock.close()
    
    def _is_duplicate_message(self, message: Dict[str, Any]) -> bool:
        """Check if a message is a duplicate (anti-replay protection)."""
        message_id = message.get('message_id')
        if not message_id:
            return False
            
        if message_id in self.processed_message_ids:
            return True
            
        # Add to processed set
        self.processed_message_ids.add(message_id)
        
        # Limit cache size
        if len(self.processed_message_ids) > self.max_message_cache:
            # Remove oldest entries (approximation)
            self.processed_message_ids = set(list(self.processed_message_ids)[-self.max_message_cache:])
            
        return False
    
    def register_handler(self, message_type: int, handler_func: callable) -> None:
        """Register a handler function for a specific message type."""
        self.message_handlers[message_type] = handler_func
    
    # ENHANCEMENT: Enhanced send_message with enforced security
    def send_message(self, target_ip: str, message_type: str, payload: Dict[str, Any], 
                     crypto: Optional[CryptoUtils] = None) -> bool:
        """
        Send a message to a peer agent.
        
        Args:
            target_ip: IP address of the target peer
            message_type: Type of message (see MESSAGE_TYPES)
            payload: Message data
            crypto: CryptoUtils instance for signing/encryption
        
        Returns:
            True if message was sent successfully, False otherwise
        """
        if message_type not in self.MESSAGE_TYPES:
            self.logger.error(f"Unknown message type: {message_type}")
            return False
        
        # Check if security is required but crypto not available
        if (self.require_authentication or self.require_encryption) and not crypto:
            self.logger.error("Security required but crypto not provided")
            return False
        
        # For sensitive messages, check if target is trusted
        if (self.require_authentication and 
                message_type in ['threat_intel', 'command_relay'] and 
                target_ip not in self.trusted_peers):
            self.logger.warning(f"Cannot send sensitive message to untrusted peer {target_ip}")
            self._send_security_challenge(target_ip)
            return False
        
        # Prepare message
        message = {
            'type': self.MESSAGE_TYPES[message_type],
            'timestamp': time.time(),
            'protocol_version': PEER_PROTOCOL_VERSION,
            'message_id': str(uuid.uuid4()),
            'payload': payload
        }
        
        # Sign and optionally encrypt if crypto is available
        if crypto:
            if crypto.can_sign():
                message_json = json.dumps(message, sort_keys=True).encode()
                signature = crypto.sign_data(message_json)
                message['signature'] = signature
            
            if crypto.can_encrypt() and message_type in ['threat_intel', 'command_relay']:
                # Encrypt sensitive payloads
                payload_json = json.dumps(payload).encode()
                encrypted = crypto.encrypt_data(payload_json)
                message['payload'] = encrypted
                message['encrypted'] = True
        
        # Send message
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(5)
            message_bytes = json.dumps(message).encode()
            sock.sendto(message_bytes, (target_ip, self.port))
            return True
        except Exception as e:
            self.logger.error(f"Error sending peer message to {target_ip}: {e}")
            return False
        finally:
            sock.close()
    
    # ENHANCEMENT: Add security enforcement method
    def enforce_secure_communication(self) -> None:
        """Enforce secure communication by requiring authentication and encryption."""
        self.require_authentication = True
        self.require_encryption = True
        self.logger.info("Enforcing secure peer communication (authentication and encryption required)")
    
    # ENHANCEMENT: Add method to handle security challenge response
    def handle_security_challenge(self, challenge: str, target_ip: str, crypto: CryptoUtils) -> bool:
        """
        Handle a security challenge by sending a signed response.
        
        Args:
            challenge: The challenge string to sign
            target_ip: The IP to send the response to
            crypto: CryptoUtils instance for signing
            
        Returns:
            True if response was sent, False otherwise
        """
        if not crypto or not crypto.can_sign():
            self.logger.error("Cannot respond to security challenge without crypto")
            return False
        
        # Create response with signed challenge
        challenge_bytes = challenge.encode()
        signature = crypto.sign_data(challenge_bytes)
        
        response = {
            "type": self.MESSAGE_TYPES['secure_response'],
            "challenge": challenge,
            "signature": signature,
            "timestamp": time.time(),
            "message_id": str(uuid.uuid4())
        }
        
        # Send response
        return self._send_raw_message(target_ip, response)
    
    # ENHANCEMENT: Add method to verify security response
    def verify_security_response(self, response: Dict[str, Any], source_ip: str, crypto: CryptoUtils) -> bool:
        """
        Verify a security challenge response.
        
        Args:
            response: The response message
            source_ip: Source IP of the response
            crypto: CryptoUtils instance for verification
            
        Returns:
            True if response is valid, False otherwise
        """
        if source_ip not in self.peer_challenges:
            self.logger.warning(f"No pending challenge for {source_ip}")
            return False
            
        challenge_info = self.peer_challenges[source_ip]
        challenge = challenge_info["challenge"]
        timestamp = challenge_info["timestamp"]
        
        # Check if challenge expired (5 minutes max)
        if time.time() - timestamp > 300:
            self.logger.warning(f"Challenge for {source_ip} expired")
            del self.peer_challenges[source_ip]
            return False
            
        # Check if challenge matches
        if response.get("challenge") != challenge:
            self.logger.warning(f"Challenge mismatch from {source_ip}")
            return False
            
        # Verify signature
        signature = response.get("signature")
        if not signature:
            self.logger.warning(f"Missing signature in response from {source_ip}")
            return False
            
        if not crypto.verify_data(challenge.encode(), signature):
            self.logger.warning(f"Invalid signature in response from {source_ip}")
            return False
            
        # Add to trusted peers
        self.trusted_peers.add(source_ip)
        self.logger.info(f"Peer {source_ip} authenticated successfully")
        
        # Remove challenge
        del self.peer_challenges[source_ip]
        
        return True


class PeerNetwork:
    """
    Peer network discovery and communication for Omega agents.
    
    Provides capabilities for:
    - Discovering other Omega agents on the local network
    - Secure peer-to-peer communication
    - Sharing threat intelligence between agents
    - Coordinating responses across hosts
    """
    
    def __init__(self, agent_id: str, config: Dict[str, Any], crypto: Optional[CryptoUtils] = None, 
                 logger: Optional[SecureLogger] = None):
        """
        Initialize the peer network module.
        
        Args:
            agent_id: Unique identifier for this agent
            config: Configuration parameters
            crypto: CryptoUtils instance for secure communication
            logger: SecureLogger instance
        """
        self.agent_id = agent_id
        self.config = config
        self.crypto = crypto
        
        # Set up logger
        self.logger = logger or logging.getLogger(__name__)
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)
        
        # Initialize message handling
        self.message_queue = queue.Queue()
        self.known_peers = {}  # IP -> {last_seen, agent_id, status, capabilities}
        self.discovery_results = {}  # For tracking discovery runs
        
        # Get local network information
        self.local_interfaces = self._get_local_interfaces()
        self.local_subnets = self._get_local_subnets()
        
        # Initialize peer communication
        self.communicator = PeerCommunicator(
            port=config.get('peer_port', PeerCommunicator.DEFAULT_PORT),
            logger=self.logger
        )
        
        # ENHANCEMENT: Set security mode if specified in config
        if config.get('enforce_security', False):
            self.communicator.enforce_secure_communication()
        
        # Register message handlers
        self._register_message_handlers()
        
        # Flags and state
        self.discovery_active = False
        self.running = False
        self.stealth_mode = config.get('stealth_mode', True)
        self.last_scan_time = 0
        
        # ENHANCEMENT: Create scanning thread pool
        thread_pool_size = config.get('thread_pool_size', min(8, (os.cpu_count() or 4)))
        self.thread_pool = ThreadPoolExecutor(max_workers=thread_pool_size)
        
        # ENHANCEMENT: Add health stats
        self.health_stats = {
            "discovery_attempts": 0,
            "discovery_successes": 0,
            "messages_sent": 0,
            "messages_received": 0,
            "last_discovery_time": 0,
            "peers_found_total": 0,
            "errors": 0
        }
        
        # ENHANCEMENT: Add adaptive scan parameters
        self.adaptive_scan = {
            "last_network_load": 0,
            "throttling_active": False,
            "scan_batch_size": 25,  # Default batch size
            "scan_delay": 0.5,      # Default delay between batches
            "max_hosts_per_scan": 256  # Default max hosts per scan
        }
        
        # Scanning threads
        self.threads = []
        
        self.logger.info(f"PeerNetwork initialized with {len(self.local_subnets)} local subnets")
    
    def _register_message_handlers(self) -> None:
        """Register handlers for different message types."""
        msg_types = self.communicator.MESSAGE_TYPES
        
        # Register handlers
        self.communicator.register_handler(msg_types['discovery'], self._handle_discovery_message)
        self.communicator.register_handler(msg_types['heartbeat'], self._handle_heartbeat_message)
        self.communicator.register_handler(msg_types['threat_intel'], self._handle_threat_intel_message)
        self.communicator.register_handler(msg_types['status_update'], self._handle_status_update_message)
        # ENHANCEMENT: Add handlers for security messages
        self.communicator.register_handler(msg_types['secure_challenge'], self._handle_secure_challenge)
        self.communicator.register_handler(msg_types['secure_response'], self._handle_secure_response)
    
    # ENHANCEMENT: Add handler for security challenge
    def _handle_secure_challenge(self, message: Dict[str, Any]) -> None:
        """Handle security challenge messages from other agents."""
        source_addr = message.get('_source_addr', ('unknown', 0))
        source_ip = source_addr[0]
        challenge = message.get('challenge')
        
        self.logger.debug(f"Received security challenge from {source_ip}")
        
        if not challenge or not self.crypto or not self.crypto.can_sign():
            self.logger.warning(f"Cannot respond to security challenge from {source_ip}")
            return
            
        # Respond to challenge
        self.communicator.handle_security_challenge(challenge, source_ip, self.crypto)
    
    # ENHANCEMENT: Add handler for security response
    def _handle_secure_response(self, message: Dict[str, Any]) -> None:
        """Handle security challenge response messages from other agents."""
        source_addr = message.get('_source_addr', ('unknown', 0))
        source_ip = source_addr[0]
        
        self.logger.debug(f"Received security response from {source_ip}")
        
        if not self.crypto or not self.crypto.can_verify():
            self.logger.warning(f"Cannot verify security response from {source_ip}")
            return
            
        # Verify response
        if self.communicator.verify_security_response(message, source_ip, self.crypto):
            self.logger.info(f"Successfully authenticated peer {source_ip}")
            
            # If we have this peer in known_peers, update its status
            if source_ip in self.known_peers:
                self.known_peers[source_ip].update({
                    'last_seen': time.time(),
                    'status': 'active',
                    'authenticated': True
                })
    
    def _handle_discovery_message(self, message: Dict[str, Any]) -> None:
        """Handle discovery messages from other agents."""
        # Extract data
        source_addr = message.get('_source_addr', ('unknown', 0))[0]
        payload = message.get('payload', {})
        sender_agent_id = payload.get('agent_id', 'unknown')
        
        self.logger.debug(f"Received discovery message from {source_addr} (Agent: {sender_agent_id})")
        
        # Update known peers
        if source_addr not in self.known_peers:
            self.known_peers[source_addr] = {
                'last_seen': time.time(),
                'agent_id': sender_agent_id,
                'status': 'active',
                'capabilities': payload.get('capabilities', []),
                'authenticated': source_addr in self.communicator.trusted_peers
            }
        else:
            # Update existing peer info
            self.known_peers[source_addr].update({
                'last_seen': time.time(),
                'agent_id': sender_agent_id,
                'status': 'active',
                'capabilities': payload.get('capabilities', []),
                'authenticated': source_addr in self.communicator.trusted_peers
            })
        
        # Send response
        self._send_discovery_response(source_addr, payload.get('nonce'))
        
        # Add to message queue for main agent
        self.message_queue.put(('peer_found', {
            'ip': source_addr,
            'agent_id': sender_agent_id,
            'timestamp': time.time()
        }))
        
        # Update stats
        self.health_stats["messages_received"] += 1
    
    def _send_discovery_response(self, target_ip: str, nonce: Optional[str] = None) -> bool:
        """Send a discovery response to a peer."""
        response = {
            'agent_id': self.agent_id,
            'response_to': nonce,
            'hostname': socket.gethostname(),
            'capabilities': self.config.get('capabilities', []),
            'timestamp': time.time()
        }
        
        # ENHANCEMENT: Add randomized delay before responding
        delay = random.uniform(0.1, 0.3)
        time.sleep(delay)
        
        result = self.communicator.send_message(
            target_ip,
            'discovery',
            response,
            self.crypto
        )
        
        if result:
            self.health_stats["messages_sent"] += 1
            
        return result
    
    def _handle_heartbeat_message(self, message: Dict[str, Any]) -> None:
        """Handle heartbeat messages from other agents."""
        source_addr = message.get('_source_addr', ('unknown', 0))[0]
        payload = message.get('payload', {})
        sender_agent_id = payload.get('agent_id', 'unknown')
        
        # Update known peers
        if source_addr in self.known_peers:
            self.known_peers[source_addr].update({
                'last_seen': time.time(),
                'status': payload.get('status', 'active'),
                'metrics': payload.get('metrics', {}),
                'authenticated': source_addr in self.communicator.trusted_peers
            })
            
            self.logger.debug(f"Received heartbeat from {source_addr} (Agent: {sender_agent_id})")
        
        # Update stats
        self.health_stats["messages_received"] += 1
    
    def _handle_threat_intel_message(self, message: Dict[str, Any]) -> None:
        """Handle threat intelligence from other agents."""
        source_addr = message.get('_source_addr', ('unknown', 0))[0]
        payload = message.get('payload', {})
        
        # If encrypted, decrypt first
        if message.get('encrypted', False) and self.crypto and self.crypto.can_decrypt():
            try:
                decrypted = self.crypto.decrypt_data(payload)
                payload = json.loads(decrypted.decode())
            except Exception as e:
                self.logger.error(f"Failed to decrypt threat intel from {source_addr}: {e}")
                return
        
        # Add to message queue for main agent
        self.message_queue.put(('threat_intel', {
            'source_ip': source_addr,
            'source_agent': payload.get('source_agent', 'unknown'),
            'indicators': payload.get('indicators', []),
            'timestamp': time.time()
        }))
        
        self.logger.info(f"Received threat intelligence from peer {source_addr}")
        
        # Update stats
        self.health_stats["messages_received"] += 1
    
    def _handle_status_update_message(self, message: Dict[str, Any]) -> None:
        """Handle status updates from other agents."""
        source_addr = message.get('_source_addr', ('unknown', 0))[0]
        payload = message.get('payload', {})
        
        # Update known peers
        if source_addr in self.known_peers:
            self.known_peers[source_addr].update({
                'last_seen': time.time(),
                'status': payload.get('status', 'active'),
                'metrics': payload.get('metrics', {}),
                'authenticated': source_addr in self.communicator.trusted_peers
            })
        
        # Add to message queue for main agent
        self.message_queue.put(('peer_status', {
            'ip': source_addr,
            'agent_id': payload.get('agent_id', 'unknown'),
            'status': payload.get('status', 'active'),
            'metrics': payload.get('metrics', {}),
            'timestamp': time.time()
        }))
        
        # Update stats
        self.health_stats["messages_received"] += 1
    
    def start(self) -> None:
        """Start the peer network module."""
        if self.running:
            return
            
        self.running = True
        
        # Start peer communicator
        self.communicator.start_listener()
        
        # Start processing thread
        process_thread = threading.Thread(target=self._process_messages_loop, daemon=True)
        process_thread.start()
        self.threads.append(process_thread)
        
        # Start discovery if configured to run on startup
        if self.config.get('discover_on_startup', True):
            self.trigger_discovery()
        
        # Start periodic discovery if configured
        if self.config.get('periodic_discovery', True):
            interval = self.config.get('discovery_interval', 3600)  # Default: 1 hour
            discovery_thread = threading.Thread(target=self._periodic_discovery_loop, 
                                             args=(interval,), daemon=True)
            discovery_thread.start()
            self.threads.append(discovery_thread)
            
        # ENHANCEMENT: Start heartbeat thread
        if self.config.get('send_heartbeats', True):
            heartbeat_thread = threading.Thread(target=self._heartbeat_loop, daemon=True)
            heartbeat_thread.start()
            self.threads.append(heartbeat_thread)
            
        # ENHANCEMENT: Start health monitoring thread
        health_thread = threading.Thread(target=self._health_monitoring_loop, daemon=True)
        health_thread.start()
        self.threads.append(health_thread)
        
        self.logger.info("Peer network module started")
    
    def stop(self) -> None:
        """Stop the peer network module."""
        self.running = False
        self.communicator.stop_listener()
        
        # Wait for threads to terminate
        for thread in self.threads:
            if thread.is_alive():
                thread.join(timeout=2)
        
        # ENHANCEMENT: Shutdown thread pool
        self.thread_pool.shutdown(wait=False)
        
        self.logger.info("Peer network module stopped")
    
    def trigger_discovery(self) -> str:
        """
        Trigger an immediate network discovery.
        
        Returns:
            Discovery ID string
        """
        if self.discovery_active:
            self.logger.info("Discovery already in progress")
            return "already_active"
        
        self.discovery_active = True
        
        # Create a unique ID for this discovery run
        discovery_id = str(uuid.uuid4())
        self.discovery_results[discovery_id] = {
            'start_time': time.time(),
            'subnets_scanned': [],
            'hosts_found': [],
            'peers_found': [],
            'complete': False
        }
        
        # Update stats
        self.health_stats["discovery_attempts"] += 1
        self.health_stats["last_discovery_time"] = time.time()
        
        # Start discovery thread
        discovery_thread = threading.Thread(target=self._discovery_worker, 
                                         args=(discovery_id,), daemon=True)
        discovery_thread.start()
        
        self.logger.info(f"Network discovery triggered (ID: {discovery_id})")
        
        return discovery_id
    
    # ENHANCEMENT: Improved randomized discovery loop
    def _periodic_discovery_loop(self, base_interval: int) -> None:
        """
        Run periodic network discovery with complex randomized patterns.
        
        Args:
            base_interval: Base interval in seconds between discovery runs
        """
        while self.running:
            try:
                # ENHANCEMENT: Use more complex random distribution
                # Combine normal distribution with uniform for less predictable timing
                from numpy.random import normal as np_normal
                normal_component = np_normal(base_interval, base_interval * 0.15)
                uniform_component = random.uniform(-base_interval * 0.1, base_interval * 0.1)
                interval = max(base_interval * 0.5, normal_component + uniform_component)
                
                # ENHANCEMENT: Add some randomness to the timing pattern itself
                # Occasionally use very different intervals to prevent pattern detection
                if random.random() < 0.1:  # 10% chance of using a very different interval
                    interval = random.choice([
                        base_interval * 0.3,  # Much shorter
                        base_interval * 1.7   # Much longer
                    ])
                
                self.logger.debug(f"Next peer discovery in {interval:.1f} seconds")
                
                # Break the sleep into smaller chunks with variable sizes for unpredictability
                sleep_until = time.time() + interval
                while self.running and time.time() < sleep_until:
                    # Random sleep chunk between 5 and 15 seconds
                    chunk_time = min(random.uniform(5, 15), sleep_until - time.time())
                    if chunk_time <= 0:
                        break
                    time.sleep(chunk_time)
                
                if not self.running:
                    break
                
                # ENHANCEMENT: Randomize scan strategy
                scan_types = ["full", "passive", "selective", "minimal"]
                
                # Weight towards stealthier options if stealth mode is on
                if self.stealth_mode:
                    scan_types = ["passive"] * 3 + ["selective"] * 2 + ["minimal"] * 3 + ["full"]
                else:
                    scan_types = ["passive"] + ["selective"] + ["minimal"] + ["full"] * 2
                
                scan_type = random.choice(scan_types)
                self.logger.debug(f"Selected scan type: {scan_type}")
                
                # Trigger discovery with the chosen strategy
                self._trigger_discovery_with_strategy(scan_type)
                
            except Exception as e:
                self.logger.error(f"Error in periodic discovery: {e}")
                self.health_stats["errors"] += 1
                time.sleep(60)  # Back off on error
    
    def _trigger_discovery_with_strategy(self, scan_type: str) -> str:
        """
        Trigger discovery with a specific scan strategy.
        
        Args:
            scan_type: Type of scan strategy to use
            
        Returns:
            Discovery ID string
        """
        if self.discovery_active:
            return "already_active"
            
        self.discovery_active = True
        
        # Create a unique ID for this discovery run
        discovery_id = str(uuid.uuid4())
        self.discovery_results[discovery_id] = {
            'start_time': time.time(),
            'scan_type': scan_type,
            'subnets_scanned': [],
            'hosts_found': [],
            'peers_found': [],
            'complete': False
        }
        
        # Update stats
        self.health_stats["discovery_attempts"] += 1
        self.health_stats["last_discovery_time"] = time.time()
        
        # Start discovery thread with specific strategy
        discovery_thread = threading.Thread(target=self._discovery_worker, 
                                         args=(discovery_id, scan_type), daemon=True)
        discovery_thread.start()
        
        self.logger.info(f"Network discovery triggered (ID: {discovery_id}, type: {scan_type})")
        
        return discovery_id
    
    # ENHANCEMENT: Enhanced discovery worker with scan strategies
    def _discovery_worker(self, discovery_id: str, scan_type: str = "full") -> None:
        """
        Worker thread for network discovery with different scan strategies.
        
        Args:
            discovery_id: Unique identifier for this discovery run
            scan_type: Type of scan to perform (full, passive, selective, minimal)
        """
        try:
            self.logger.debug(f"Starting peer discovery ({scan_type})")
            self.last_scan_time = time.time()
            
            discovery_result = self.discovery_results[discovery_id]
            discovery_result['scan_type'] = scan_type
            hosts_found = []
            peers_found = []
            
            # ENHANCEMENT: Adapt scan behavior based on type
            if scan_type == "passive":
                # Only use passive techniques
                passive_hosts = self._passive_host_discovery()
                hosts_found.extend(passive_hosts)
                discovery_result['subnets_scanned'] = ["passive_only"]
                
            elif scan_type == "minimal":
                # Only check common hosts and previously known peers
                # Scan common hosts on subnets
                for subnet in self.local_subnets:
                    discovery_result['subnets_scanned'].append(subnet)
                    common_hosts = self._identify_common_hosts(subnet)
                    hosts_found.extend(common_hosts)
                
                # Add previously known peers
                for peer_ip, peer_info in self.known_peers.items():
                    if peer_ip not in hosts_found:
                        hosts_found.append(peer_ip)
                
            elif scan_type == "selective":
                # Selectively scan subnets (limited hosts per subnet)
                # Randomize subnet order
                subnets_to_scan = list(self.local_subnets)
                random.shuffle(subnets_to_scan)
                
                for subnet in subnets_to_scan:
                    discovery_result['subnets_scanned'].append(subnet)
                    subnet_hosts = self._selective_scan_subnet(subnet)
                    hosts_found.extend(subnet_hosts)
                    
            else:  # "full" scan
                # Scan each local subnet
                # Randomize subnet order
                subnets_to_scan = list(self.local_subnets)
                random.shuffle(subnets_to_scan)
                
                for subnet in subnets_to_scan:
                    try:
                        self.logger.debug(f"Scanning subnet: {subnet}")
                        discovery_result['subnets_scanned'].append(subnet)
                        
                        # Determine scan method based on configuration and stealth mode
                        if self.stealth_mode:
                            subnet_hosts = self._stealth_scan_subnet(subnet)
                        else:
                            subnet_hosts = self._scan_subnet(subnet)
                        
                        hosts_found.extend(subnet_hosts)
                        
                    except Exception as e:
                        self.logger.error(f"Error scanning subnet {subnet}: {e}")
                        self.health_stats["errors"] += 1
            
            # Remove duplicates
            hosts_found = list(set(hosts_found))
            
            # ENHANCEMENT: Use thread pool to verify peers in parallel
            peer_futures = []
            for host in hosts_found:
                # Submit verification to thread pool
                future = self.thread_pool.submit(self._verify_peer, host)
                peer_futures.append((host, future))
            
            # Process results as they complete
            for host, future in peer_futures:
                try:
                    is_peer = future.result(timeout=10)
                    if is_peer:
                        peers_found.append(host)
                except Exception as e:
                    self.logger.error(f"Error verifying peer {host}: {e}")
                    self.health_stats["errors"] += 1
            
            # Update discovery results
            discovery_result['hosts_found'] = hosts_found
            discovery_result['peers_found'] = peers_found
            discovery_result['complete'] = True
            discovery_result['end_time'] = time.time()
            
            self.logger.info(f"Peer discovery complete ({scan_type}). Found {len(hosts_found)} hosts, {len(peers_found)} peers")
            
            # Update statistics
            self.health_stats["discovery_successes"] += 1
            self.health_stats["peers_found_total"] += len(peers_found)
            
            # Send discovery results to Haven (through the Omega agent) if configured
            if self.config.get('report_discovery', True):
                self._report_discovery_results(discovery_id)
            
        except Exception as e:
            self.logger.error(f"Error in discovery worker: {e}")
            self.health_stats["errors"] += 1
        finally:
            self.discovery_active = False
    
    def _process_messages_loop(self) -> None:
        """Process incoming peer messages."""
        while self.running:
            try:
                # Process messages from the queue
                try:
                    message_type, message_data = self.message_queue.get(timeout=1.0)
                    
                    # Forward to main agent
                    # This is intentionally empty - the main agent pulls messages
                    # using the receive_messages() method
                    
                    self.message_queue.task_done()
                except queue.Empty:
                    pass
            except Exception as e:
                self.logger.error(f"Error processing messages: {e}")
                self.health_stats["errors"] += 1
                time.sleep(5)
    
    def receive_messages(self) -> List[Tuple[str, Dict[str, Any]]]:
        """
        Get any pending messages from peers.
        
        Returns:
            List of (message_type, message_data) tuples
        """
        messages = []
        try:
            while not self.message_queue.empty():
                messages.append(self.message_queue.get_nowait())
                self.message_queue.task_done()
        except queue.Empty:
            pass
        
        return messages
    
    # ENHANCEMENT: Improved broadcast with throttling and randomization 
    def broadcast_message(self, message_type: str, message: Dict[str, Any]) -> int:
        """
        Broadcast a message to all known peers.
        
        Args:
            message_type: Type of message (discovery, heartbeat, threat_intel, etc.)
            message: Message content to broadcast
            
        Returns:
            Number of peers the message was sent to
        """
        sent_count = 0
        current_time = time.time()
        
        # Get list of peers to send to
        active_peers = []
        for peer_ip, peer_info in self.known_peers.items():
            # Only send to peers seen in the last hour
            if current_time - peer_info.get('last_seen', 0) <= 3600:
                # For sensitive messages, only send to authenticated peers if security is enforced
                if (message_type in ['threat_intel', 'command_relay'] and 
                        self.communicator.require_authentication and 
                        not peer_info.get('authenticated', False)):
                    continue
                active_peers.append(peer_ip)
        
        # ENHANCEMENT: Randomize peer order
        random.shuffle(active_peers)
        
        # ENHANCEMENT: Check system load and adjust batch size accordingly
        self._check_and_apply_throttling()
        batch_size = 5 if self.adaptive_scan["throttling_active"] else 10
        
        # Send to peers in batches with randomized delays
        for i in range(0, len(active_peers), batch_size):
            batch_peers = active_peers[i:i+batch_size]
            
            for peer_ip in batch_peers:
                # Add small random delay between messages
                time.sleep(random.uniform(0.1, 0.3))
                
                if self.communicator.send_message(
                    peer_ip,
                    message_type,
                    message,
                    self.crypto
                ):
                    sent_count += 1
                    self.health_stats["messages_sent"] += 1
            
            # Add delay between batches if throttling
            if self.adaptive_scan["throttling_active"] and i + batch_size < len(active_peers):
                time.sleep(random.uniform(0.5, 1.5))
        
        return sent_count
    
    def share_threat_intelligence(self, intel_data: Dict[str, Any]) -> int:
        """
        Share threat intelligence with peer agents.
        
        Args:
            intel_data: Threat intelligence data to share
            
        Returns:
            Number of peers the intelligence was shared with
        """
        # Prepare message with our agent ID
        message = {
            'source_agent': self.agent_id,
            'indicators': intel_data.get('indicators', []),
            'timestamp': time.time(),
            'detection_type': intel_data.get('detection_type', 'unknown'),
            'confidence': intel_data.get('confidence', 0.0)
        }
        
        # Broadcast to peers
        return self.broadcast_message('threat_intel', message)
    
    # ENHANCEMENT: Add heartbeat loop
    def _heartbeat_loop(self) -> None:
        """Send periodic heartbeats to known peers."""
        while self.running:
            try:
                # Calculate heartbeat interval (randomized to avoid patterns)
                interval = self.config.get('heartbeat_interval', 300)  # Default 5 minutes
                interval = random.uniform(interval * 0.8, interval * 1.2)  # Add randomness
                
                # Send heartbeats to active peers
                self._send_heartbeat()
                
                # Sleep until next heartbeat
                time.sleep(interval)
            except Exception as e:
                self.logger.error(f"Error in heartbeat loop: {e}")
                time.sleep(60)  # Back off on error
    
    def _send_heartbeat(self) -> int:
        """
        Send heartbeat to known peers.
        
        Returns:
            Number of peers heartbeat was sent to
        """
        # Prepare heartbeat message
        heartbeat = {
            'agent_id': self.agent_id,
            'status': 'active',
            'version': PEER_PROTOCOL_VERSION,
            'timestamp': time.time()
        }
        
        # Add additional metrics if available
        if hasattr(self, 'health_stats'):
            heartbeat['metrics'] = {
                'peers_count': len(self.known_peers),
                'messages_sent': self.health_stats["messages_sent"],
                'messages_received': self.health_stats["messages_received"]
            }
        
        # Broadcast heartbeat
        return self.broadcast_message('heartbeat', heartbeat)
    
    # ENHANCEMENT: Add health monitoring loop
    def _health_monitoring_loop(self) -> None:
        """Monitor peer network health."""
        while self.running:
            try:
                # Check local interfaces
                interfaces = self._get_local_interfaces()
                
                # Detect network changes
                if self.local_interfaces != interfaces:
                    # Network configuration has changed
                    self.logger.info("Network configuration changed, updating interfaces")
                    self.local_interfaces = interfaces
                    self.local_subnets = self._get_local_subnets()
                    
                    # Force discovery to refresh peers
                    if not self.discovery_active:
                        self.trigger_discovery()
                
                # Check for stale peers
                current_time = time.time()
                stale_peers = []
                for peer_ip, peer_info in self.known_peers.items():
                    # Mark peers not seen in 1 hour as stale
                    if current_time - peer_info.get('last_seen', 0) > 3600:
                        peer_info['status'] = 'stale'
                        stale_peers.append(peer_ip)
                
                if stale_peers:
                    self.logger.debug(f"Found {len(stale_peers)} stale peers")
                
                # Wait before next check
                time.sleep(60)  # Check every minute
                
            except Exception as e:
                self.logger.error(f"Error in health monitoring: {e}")
                time.sleep(60)  # Back off on error
    
    # ENHANCEMENT: Add throttling check
    def _check_and_apply_throttling(self) -> None:
        """Check system load and apply throttling if needed."""
        try:
            # Get current CPU usage
            cpu_percent = psutil.cpu_percent(interval=0.1)
            
            # Apply throttling if CPU usage is high
            if cpu_percent > 70:  # High CPU usage
                self.adaptive_scan["throttling_active"] = True
                self.adaptive_scan["scan_batch_size"] = 10  # Reduce batch size
                self.adaptive_scan["scan_delay"] = 1.0  # Increase delay
                self.adaptive_scan["max_hosts_per_scan"] = 128  # Reduce scope
            elif cpu_percent > 40:  # Moderate CPU usage
                self.adaptive_scan["throttling_active"] = True
                self.adaptive_scan["scan_batch_size"] = 15  # Moderate batch size
                self.adaptive_scan["scan_delay"] = 0.5  # Moderate delay
                self.adaptive_scan["max_hosts_per_scan"] = 192  # Moderate scope
            else:  # Normal CPU usage
                self.adaptive_scan["throttling_active"] = False
                self.adaptive_scan["scan_batch_size"] = 25  # Normal batch size
                self.adaptive_scan["scan_delay"] = 0.2  # Normal delay
                self.adaptive_scan["max_hosts_per_scan"] = 256  # Normal scope
            
            # Update last network load
            self.adaptive_scan["last_network_load"] = cpu_percent
            
        except Exception as e:
            self.logger.debug(f"Error checking system load: {e}")
    
    def _get_local_interfaces(self) -> Dict[str, Dict[str, Any]]:
        """
        Get information about local network interfaces.
        
        Returns:
            Dictionary of interface information by interface name
        """
        interfaces = {}
        
        try:
            # Get network interfaces using netifaces if available
            if HAVE_NETIFACES:
                for iface in netifaces.interfaces():
                    # Skip loopback interfaces
                    if iface.startswith('lo'):
                        continue
                        
                    # Get interface addresses
                    addresses = {
                        'ipv4': [],
                        'ipv6': [],
                        'mac': None
                    }
                    
                    # Parse addresses by family
                    iface_addrs = netifaces.ifaddresses(iface)
                    
                    # IPv4 addresses
                    if netifaces.AF_INET in iface_addrs:
                        for addr in iface_addrs[netifaces.AF_INET]:
                            if 'addr' in addr:
                                addresses['ipv4'].append({
                                    'addr': addr['addr'],
                                    'netmask': addr.get('netmask'),
                                    'broadcast': addr.get('broadcast')
                                })
                    
                    # IPv6 addresses
                    if netifaces.AF_INET6 in iface_addrs:
                        for addr in iface_addrs[netifaces.AF_INET6]:
                            if 'addr' in addr:
                                addresses['ipv6'].append({
                                    'addr': addr['addr'],
                                    'netmask': addr.get('netmask'),
                                    'scope': addr.get('scope')
                                })
                    
                    # MAC address
                    if netifaces.AF_LINK in iface_addrs:
                        for addr in iface_addrs[netifaces.AF_LINK]:
                            if 'addr' in addr:
                                addresses['mac'] = addr['addr']
                                break
                    
                    # Add interface to result
                    interfaces[iface] = {
                        'name': iface,
                        'addresses': addresses,
                        'is_up': self._is_interface_up(iface)
                    }
            else:
                # Fall back to psutil network interfaces
                net_if_addrs = psutil.net_if_addrs()
                net_if_stats = psutil.net_if_stats()
                
                for iface, addrs in net_if_addrs.items():
                    # Skip loopback interfaces
                    if iface.startswith('lo'):
                        continue
                        
                    # Get interface addresses
                    addresses = {
                        'ipv4': [],
                        'ipv6': [],
                        'mac': None
                    }
                    
                    # Parse addresses by family
                    for addr in addrs:
                        if addr.family == socket.AF_INET:
                            addresses['ipv4'].append({
                                'addr': addr.address,
                                'netmask': addr.netmask,
                                'broadcast': addr.broadcast
                            })
                        elif addr.family == socket.AF_INET6:
                            addresses['ipv6'].append({
                                'addr': addr.address,
                                'netmask': addr.netmask,
                                'scope': 'unknown'
                            })
                        elif addr.family == psutil.AF_LINK:
                            addresses['mac'] = addr.address
                    
                    # Get interface status
                    is_up = False
                    if iface in net_if_stats:
                        is_up = net_if_stats[iface].isup
                    
                    # Add interface to result
                    interfaces[iface] = {
                        'name': iface,
                        'addresses': addresses,
                        'is_up': is_up
                    }
        except Exception as e:
            self.logger.error(f"Error getting local interfaces: {e}")
        
        return interfaces
    
    def _is_interface_up(self, interface: str) -> bool:
        """
        Check if a network interface is up.
        
        Args:
            interface: Interface name
            
        Returns:
            True if interface is up, False otherwise
        """
        try:
            # Use psutil interface statistics
            stats = psutil.net_if_stats()
            if interface in stats:
                return stats[interface].isup
        except Exception:
            pass
        
        return False
    
    def _get_local_subnets(self) -> List[str]:
        """
        Get local subnets for network discovery.
        
        Returns:
            List of subnet CIDR strings
        """
        subnets = []
        
        try:
            # Process local interfaces
            for iface, info in self.local_interfaces.items():
                # Skip interfaces that are down
                if not info['is_up']:
                    continue
                
                # Process IPv4 addresses
                for addr_info in info['addresses']['ipv4']:
                    try:
                        # Extract IP and netmask
                        ip = addr_info['addr']
                        netmask = addr_info['netmask']
                        
                        if ip and netmask:
                            # Calculate CIDR prefix length
                            try:
                                # Parse as IP address
                                netmask_int = 0
                                for octet in netmask.split('.'):
                                    netmask_int = (netmask_int << 8) + int(octet)
                                
                                # Count 1 bits in the netmask
                                prefix_len = bin(netmask_int).count('1')
                                
                                # Calculate network address
                                ip_int = 0
                                for octet in ip.split('.'):
                                    ip_int = (ip_int << 8) + int(octet)
                                
                                # Apply netmask
                                network_int = ip_int & netmask_int
                                
                                # Convert back to dotted-decimal
                                network = '.'.join(str((network_int >> i) & 0xFF) for i in [24, 16, 8, 0])
                                
                                # Create CIDR string
                                subnet = f"{network}/{prefix_len}"
                                
                                # Validate and add
                                ipaddress.IPv4Network(subnet, strict=False)
                                subnets.append(subnet)
                            except Exception as e:
                                self.logger.debug(f"Error calculating subnet for {ip}/{netmask}: {e}")
                    except Exception as e:
                        self.logger.debug(f"Error processing address info: {e}")
        except Exception as e:
            self.logger.error(f"Error getting local subnets: {e}")
        
        return subnets
    
    def _scan_subnet(self, subnet: str) -> List[str]:
        """
        Scan a subnet for alive hosts using various techniques.
        
        Args:
            subnet: Subnet in CIDR notation (e.g., '192.168.1.0/24')
        
        Returns:
            List of IP addresses of alive hosts
        """
        alive_hosts = []
        
        try:
            # Convert string to IPv4Network object
            network = ipaddress.IPv4Network(subnet, strict=False)
            
            # ENHANCEMENT: Check network load and apply throttling if needed
            self._check_and_apply_throttling()
            
            # Determine scan method based on network size
            if network.num_addresses <= 256:  # Small network
                # Use ARP scan for local networks (faster and stealthier)
                try:
                    if self._is_local_subnet(subnet):
                        arp_results = self._arp_scan(subnet)
                        if arp_results:
                            alive_hosts.extend(arp_results)
                            return alive_hosts
                except Exception as e:
                    self.logger.debug(f"ARP scan failed, falling back to ping: {e}")
                
                # Fall back to ping scan
                # ENHANCEMENT: Use thread pool for parallel scanning
                ip_futures = []
                
                # Get list of hosts to scan
                hosts_to_scan = list(network.hosts())
                
                # ENHANCEMENT: Apply adaptive scanning parameters
                max_hosts = self.adaptive_scan["max_hosts_per_scan"] 
                if len(hosts_to_scan) > max_hosts:
                    hosts_to_scan = random.sample(hosts_to_scan, max_hosts)
                
                # Scan hosts in parallel
                for ip in hosts_to_scan:
                    ip_str = str(ip)
                    future = self.thread_pool.submit(self._ping_host, ip_str)
                    ip_futures.append((ip_str, future))
                
                # Collect results
                for ip_str, future in ip_futures:
                    try:
                        is_alive = future.result(timeout=5)
                        if is_alive:
                            alive_hosts.append(ip_str)
                    except Exception as e:
                        self.logger.debug(f"Error pinging {ip_str}: {e}")
                
            else:
                # For larger networks, sample a portion of hosts
                sample_size = min(self.adaptive_scan["max_hosts_per_scan"], network.num_addresses // 4)
                
                # Convert to list and sample randomly
                all_hosts = list(network.hosts())
                sampled_hosts = random.sample(all_hosts, sample_size)
                
                # Scan in parallel
                ip_futures = []
                for ip in sampled_hosts:
                    ip_str = str(ip)
                    future = self.thread_pool.submit(self._ping_host, ip_str)
                    ip_futures.append((ip_str, future))
                
                # Collect results
                for ip_str, future in ip_futures:
                    try:
                        is_alive = future.result(timeout=5)
                        if is_alive:
                            alive_hosts.append(ip_str)
                    except Exception as e:
                        self.logger.debug(f"Error pinging {ip_str}: {e}")
        
        except Exception as e:
            self.logger.error(f"Error scanning subnet {subnet}: {e}")
            self.health_stats["errors"] += 1
        
        return alive_hosts
    
    def _is_local_subnet(self, subnet: str) -> bool:
        """
        Check if a subnet is directly connected (local).
        
        Args:
            subnet: Subnet in CIDR notation
            
        Returns:
            True if subnet is local, False otherwise
        """
        try:
            # Parse subnet
            network = ipaddress.IPv4Network(subnet, strict=False)
            
            # Check if any local interface is in this subnet
            for iface, info in self.local_interfaces.items():
                for addr_info in info['addresses']['ipv4']:
                    ip = addr_info['addr']
                    if ip:
                        # Check if IP is in the subnet
                        if ipaddress.IPv4Address(ip) in network:
                            return True
        except Exception as e:
            self.logger.debug(f"Error checking if subnet {subnet} is local: {e}")
        
        return False
    
    def _arp_scan(self, subnet: str) -> List[str]:
        """
        Perform an ARP scan to find hosts on a subnet.
        
        Args:
            subnet: Subnet in CIDR notation
            
        Returns:
            List of discovered IP addresses
        """
        alive_hosts = []
        
        try:
            if not HAVE_NETIFACES:
                return []
            
            # Make sure subnet is valid
            network = ipaddress.IPv4Network(subnet, strict=False)
            
            # Create ARP request
            arp_request = ARP(pdst=subnet)
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = broadcast/arp_request
            
            # Send packet and receive responses (with timeout)
            answered, _ = srp(packet, timeout=2, verbose=0)
            
            # Process responses
            for sent, received in answered:
                alive_hosts.append(received.psrc)
            
        except Exception as e:
            self.logger.debug(f"Error in ARP scan for subnet {subnet}: {e}")
        
        return alive_hosts
    
    def _ping_host(self, ip: str) -> bool:
        """
        Check if a host is alive using ping.
        
        Args:
            ip: IP address to ping
            
        Returns:
            True if host is alive, False otherwise
        """
        try:
            # Create ICMP echo request
            packet = IP(dst=ip)/ICMP()
            
            # Send packet and wait for response
            reply = sr1(packet, timeout=1, verbose=0)
            
            # Check if we got a response
            return reply is not None and reply.type != 3
            
        except Exception as e:
            # Likely permission error, fall back to subprocess ping
            return self._subprocess_ping(ip)
    
    def _subprocess_ping(self, ip: str) -> bool:
        """
        Ping a host using subprocess (fallback method).
        
        Args:
            ip: IP address to ping
            
        Returns:
            True if host is alive, False otherwise
        """
        try:
            # Construct ping command based on platform
            if self.is_windows():
                args = ["ping", "-n", "1", "-w", "1000", ip]
            else:
                args = ["ping", "-c", "1", "-W", "1", ip]
            
            # Execute ping command
            result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2)
            
            # Check if ping was successful
            return result.returncode == 0
            
        except Exception:
            return False
    
    def is_windows(self) -> bool:
        """Check if running on Windows."""
        return os.name == 'nt'
    
    def _stealth_scan_subnet(self, subnet: str) -> List[str]:
        """
        Scan a subnet using stealth techniques.
        
        Args:
            subnet: Subnet in CIDR notation
            
        Returns:
            List of IP addresses of alive hosts
        """
        # In stealth mode, prefer ARP and passive techniques
        alive_hosts = []
        
        try:
            # Try ARP scan first (less detectable)
            if self._is_local_subnet(subnet):
                arp_results = self._arp_scan(subnet)
                if arp_results:
                    alive_hosts.extend(arp_results)
                    return alive_hosts
            
            # Add common hosts
            common_hosts = self._identify_common_hosts(subnet)
            alive_hosts.extend(common_hosts)
            
            # Add known peers
            for peer_ip in self.known_peers.keys():
                try:
                    # Check if peer IP is in this subnet
                    peer_addr = ipaddress.IPv4Address(peer_ip)
                    network = ipaddress.IPv4Network(subnet, strict=False)
                    if peer_addr in network:
                        alive_hosts.append(peer_ip)
                except Exception:
                    pass
            
            # If not enough hosts found, perform a very limited ping scan
            if len(alive_hosts) < 5:
                network = ipaddress.IPv4Network(subnet, strict=False)
                hosts_to_scan = list(network.hosts())
                
                # Limit to a small number of random hosts
                max_hosts = min(10, len(hosts_to_scan))
                if len(hosts_to_scan) > max_hosts:
                    hosts_to_scan = random.sample(hosts_to_scan, max_hosts)
                
                # Scan with large delays between pings
                for ip in hosts_to_scan:
                    ip_str = str(ip)
                    if ip_str not in alive_hosts and self._ping_host(ip_str):
                        alive_hosts.append(ip_str)
                    
                    # Add random delay to avoid detection
                    time.sleep(random.uniform(0.5, 1.5))
        except Exception as e:
            self.logger.error(f"Error in stealth scan for subnet {subnet}: {e}")
        
        return list(set(alive_hosts))  # Remove duplicates
    
    def _selective_scan_subnet(self, subnet: str) -> List[str]:
        """
        Selectively scan a subnet (targeting likely hosts).
        
        Args:
            subnet: Subnet in CIDR notation
            
        Returns:
            List of IP addresses of alive hosts
        """
        alive_hosts = []
        
        try:
            # Try ARP scan first for local subnets
            if self._is_local_subnet(subnet):
                arp_results = self._arp_scan(subnet)
                if arp_results:
                    alive_hosts.extend(arp_results)
                    return alive_hosts
            
            # Add common hosts
            common_hosts = self._identify_common_hosts(subnet)
            alive_hosts.extend(common_hosts)
            
            # Add scan of selected IP ranges based on subnet size
            network = ipaddress.IPv4Network(subnet, strict=False)
            
            if network.num_addresses <= 256:  # Small network
                # For small networks, scan a random selection of hosts
                hosts_to_scan = list(network.hosts())
                
                # Limit to a reasonable number of hosts
                max_hosts = min(self.adaptive_scan["max_hosts_per_scan"] // 2, len(hosts_to_scan))
                if len(hosts_to_scan) > max_hosts:
                    hosts_to_scan = random.sample(hosts_to_scan, max_hosts)
                
                # Scan hosts in parallel with throttling
                ip_futures = []
                for ip in hosts_to_scan:
                    ip_str = str(ip)
                    if ip_str not in alive_hosts:
                        future = self.thread_pool.submit(self._ping_host, ip_str)
                        ip_futures.append((ip_str, future))
                    
                    # Add delay if throttling is active
                    if self.adaptive_scan["throttling_active"]:
                        time.sleep(random.uniform(0.2, 0.5))
                
                # Collect results
                for ip_str, future in ip_futures:
                    try:
                        is_alive = future.result(timeout=5)
                        if is_alive:
                            alive_hosts.append(ip_str)
                    except Exception as e:
                        self.logger.debug(f"Error pinging {ip_str}: {e}")
                
            else:
                # For larger networks, focus on likely IP ranges
                # Examples: .1, .254 (routers), .100-.150 (DHCP ranges)
                host_part_ranges = [(1, 5), (100, 150), (250, 254)]
                
                for start, end in host_part_ranges:
                    for host_part in range(start, end + 1):
                        try:
                            # Create IP by replacing the host part
                            network_addr = str(network.network_address)
                            network_prefix = network_addr.rsplit('.', 1)[0]
                            ip_str = f"{network_prefix}.{host_part}"
                            
                            # Make sure IP is in the subnet
                            if ipaddress.IPv4Address(ip_str) in network:
                                # Don't scan IPs we already found
                                if ip_str not in alive_hosts and self._ping_host(ip_str):
                                    alive_hosts.append(ip_str)
                                
                                # Add delay if throttling is active
                                if self.adaptive_scan["throttling_active"]:
                                    time.sleep(random.uniform(0.2, 0.5))
                        except Exception as e:
                            self.logger.debug(f"Error scanning IP {ip_str}: {e}")
        
        except Exception as e:
            self.logger.error(f"Error in selective scan for subnet {subnet}: {e}")
        
        return list(set(alive_hosts))  # Remove duplicates
    
    def _identify_common_hosts(self, subnet: str) -> List[str]:
        """
        Identify common hosts in a subnet (gateways, servers, etc.).
        
        Args:
            subnet: Subnet in CIDR notation
            
        Returns:
            List of IP addresses of likely hosts
        """
        common_hosts = []
        
        try:
            network = ipaddress.IPv4Network(subnet, strict=False)
            
            # Add network boundary addresses
            try:
                # Gateway (.1 or .254)
                gateway_candidates = []
                
                # For IPv4, the gateway is often .1
                network_addr = str(network.network_address)
                network_prefix = network_addr.rsplit('.', 1)[0]
                gateway_candidates.append(f"{network_prefix}.1")
                
                # Alternative gateway (.254)
                gateway_candidates.append(f"{network_prefix}.254")
                
                # Check candidates
                for gateway in gateway_candidates:
                    try:
                        if ipaddress.IPv4Address(gateway) in network:
                            common_hosts.append(gateway)
                    except Exception:
                        pass
            except Exception as e:
                self.logger.debug(f"Error identifying gateway for subnet {subnet}: {e}")
            
            # Add known servers if they're in this subnet
            common_server_ports = [53, 80, 443, 8080, 8443]
            for peer_ip, peer_info in self.known_peers.items():
                try:
                    # Check if peer IP is in this subnet
                    peer_addr = ipaddress.IPv4Address(peer_ip)
                    if peer_addr in network:
                        common_hosts.append(peer_ip)
                except Exception:
                    pass
        
        except Exception as e:
            self.logger.debug(f"Error identifying common hosts for subnet {subnet}: {e}")
        
        return common_hosts
    
    def _passive_host_discovery(self) -> List[str]:
        """
        Use passive techniques to discover hosts.
        
        Returns:
            List of IP addresses of discovered hosts
        """
        hosts = []
        
        try:
            # Use passive techniques that don't generate network traffic
            
            # 1. Get hosts from network connections
            connections = psutil.net_connections()
            for conn in connections:
                if conn.status == "ESTABLISHED" and conn.raddr:
                    remote_ip = conn.raddr.ip
                    # Skip localhost and non-IPv4
                    if remote_ip != '127.0.0.1' and ':' not in remote_ip:
                        hosts.append(remote_ip)
            
            # 2. Get hosts from ARP cache
            arp_entries = self._get_arp_cache()
            hosts.extend(arp_entries)
            
            # 3. Add known peers
            for peer_ip in self.known_peers.keys():
                if ':' not in peer_ip:  # Skip IPv6
                    hosts.append(peer_ip)
        
        except Exception as e:
            self.logger.error(f"Error in passive host discovery: {e}")
        
        return list(set(hosts))  # Remove duplicates
    
    def _get_arp_cache(self) -> List[str]:
        """
        Get IP addresses from ARP cache.
        
        Returns:
            List of IP addresses found in ARP cache
        """
        ips = []
        
        try:
            if self.is_windows():
                # Windows ARP cache
                output = subprocess.check_output(["arp", "-a"], universal_newlines=True)
                for line in output.splitlines():
                    # Parse the ARP output
                    parts = line.split()
                    if len(parts) >= 2:
                        ip = parts[0]
                        # Skip headlines and entries without valid IPs
                        if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', ip):
                            ips.append(ip)
            else:
                # Linux/Unix ARP cache
                output = subprocess.check_output(["arp", "-n"], universal_newlines=True)
                for line in output.splitlines():
                    # Skip headers
                    if "Address" in line or "entries" in line:
                        continue
                    
                    # Parse the ARP output
                    parts = line.split()
                    if len(parts) >= 3:
                        ip = parts[0]
                        # Check if it's a valid IP
                        if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', ip):
                            ips.append(ip)
        
        except Exception as e:
            self.logger.debug(f"Error getting ARP cache: {e}")
        
        return ips
    
    def _verify_peer(self, host_ip: str) -> bool:
        """
        Verify if a host is a peer agent.
        
        Args:
            host_ip: IP address to check
            
        Returns:
            True if host is a peer agent, False otherwise
        """
        try:
            # If already known, skip verification
            if host_ip in self.known_peers:
                return True
            
            # Create discovery message
            discovery_msg = {
                'agent_id': self.agent_id,
                'nonce': str(uuid.uuid4()),
                'timestamp': time.time(),
                'hostname': socket.gethostname(),
                'capabilities': self.config.get('capabilities', [])
            }
            
            # Send discovery message
            result = self.communicator.send_message(
                host_ip,
                'discovery',
                discovery_msg,
                self.crypto
            )
            
            # If message was sent successfully, assume host is alive
            # Response processing happens asynchronously via message handlers
            if result:
                self.health_stats["messages_sent"] += 1
                
                # Note: Don't add to known_peers yet, wait for response
                # It will be added in _handle_discovery_message when response arrives
                return True
            
            return False
        
        except Exception as e:
            self.logger.debug(f"Error verifying peer {host_ip}: {e}")
            return False
    
    def _report_discovery_results(self, discovery_id: str) -> None:
        """
        Report discovery results to Haven.
        
        Args:
            discovery_id: ID of the discovery run
        """
        if discovery_id not in self.discovery_results:
            return
            
        result = self.discovery_results[discovery_id]
        
        # Skip if discovery is not complete
        if not result.get('complete', False):
            return
        
        # Build report
        report = {
            'discovery_id': discovery_id,
            'agent_id': self.agent_id,
            'start_time': result.get('start_time'),
            'end_time': result.get('end_time'),
            'scan_type': result.get('scan_type'),
            'subnets_scanned': result.get('subnets_scanned', []),
            'hosts_found': len(result.get('hosts_found', [])),
            'peers_found': len(result.get('peers_found', [])),
            'peer_ips': result.get('peers_found', [])
        }
        
        # Add to message queue for main agent to forward to Haven
        self.message_queue.put(('discovery_report', report))


# Example usage and testing code
if __name__ == "__main__":
    # Set up logging
    logging.basicConfig(level=logging.DEBUG, 
                    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    logger = logging.getLogger("PeerNetworkTest")
    
    # Create peer network instance
    agent_id = str(uuid.uuid4())
    config = {
        'peer_port': 51713,
        'stealth_mode': True,
        'discover_on_startup': True,
        'periodic_discovery': True,
        'discovery_interval': 3600,
        'send_heartbeats': True,
        'heartbeat_interval': 300,
        'capabilities': ['threat_intel', 'command_relay']
    }
    
    # Create CryptoUtils (if available)
    try:
        from agent.crypto_utils import CryptoUtils
        crypto = CryptoUtils()
    except ImportError:
        logger.warning("CryptoUtils not available, running without encryption")
        crypto = None
    
    # Create peer network
    peer_network = PeerNetwork(agent_id, config, crypto, logger)
    
    # Start peer network
    peer_network.start()
    
    try:
        # Main loop
        logger.info("Peer network running. Press Ctrl+C to exit.")
        while True:
            # Process messages
            messages = peer_network.receive_messages()
            for msg_type, msg_data in messages:
                logger.info(f"Received message: {msg_type}")
                logger.debug(f"Message data: {msg_data}")
            
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("Shutting down...")
    finally:
        # Stop peer network
        peer_network.stop()