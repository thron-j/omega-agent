#!/usr/bin/env python3
# license_checker.py - Enhanced License Validation for Haven + Omega Framework
# Part of the Unified AI Caviar-Powered Cybersecurity Platform

import os
import json
import time
import logging
import hashlib
import hmac
import base64
import uuid
import sqlite3
import threading
import requests
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Union, Tuple

class LicenseStore:
    """
    Secure storage for license data with persistence and caching.
    
    Features:
    - Database-backed storage for license keys
    - Encryption for sensitive data
    - Multi-device tracking and validation
    - Online/offline validation support
    """
    
    def __init__(self, store_path: str, encryption_key: Optional[bytes] = None, 
                logger: Optional[logging.Logger] = None):
        """Initialize the license store."""
        self.store_path = store_path
        self.logger = logger or logging.getLogger(__name__)
        
        # Ensure directory exists
        os.makedirs(os.path.dirname(store_path), exist_ok=True)
        
        # Create/initialize database
        self.conn = sqlite3.connect(store_path)
        self._initialize_db()
        
        # Set up encryption
        self.encryption_key = encryption_key
        if not self.encryption_key:
            # Generate a device-specific key
            system_id = self._get_device_id()
            salt = b"havenlicense"
            self.encryption_key = hashlib.pbkdf2_hmac('sha256', system_id.encode(), salt, 100000)
        
        # Cache for validation results
        self.validation_cache = {}
        self.cache_lock = threading.RLock()
    
    def _initialize_db(self) -> None:
        """Initialize the database tables."""
        cursor = self.conn.cursor()
        
        # Create licenses table
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS licenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            license_key TEXT UNIQUE,
            license_data TEXT,
            encrypted BOOLEAN DEFAULT 0,
            timestamp REAL,
            valid_until REAL,
            last_validation REAL,
            validation_status TEXT,
            tier TEXT,
            device_id TEXT,
            tenant_id TEXT
        )
        ''')
        
        # Create validation history table
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS validation_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            license_id INTEGER,
            timestamp REAL,
            status TEXT,
            device_id TEXT,
            source TEXT,
            FOREIGN KEY(license_id) REFERENCES licenses(id)
        )
        ''')
        
        self.conn.commit()
    
    def _get_device_id(self) -> str:
        """Get a unique identifier for this device."""
        try:
            # Try platform-specific methods
            system_id = ""
            
            if os.name == "nt":  # Windows
                try:
                    import winreg
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, 
                                      r"SOFTWARE\Microsoft\Cryptography") as key:
                        system_id = winreg.QueryValueEx(key, "MachineGuid")[0]
                except:
                    pass
            
            if not system_id:
                # Try using hostname and platform info
                import platform
                system_info = platform.node() + platform.platform()
                system_id = hashlib.sha256(system_info.encode()).hexdigest()
            
            return system_id
        except:
            # Fallback to a random ID
            return str(uuid.uuid4())
    
    def _encrypt_data(self, data: str) -> str:
        """Encrypt license data."""
        try:
            if not self.encryption_key:
                return data
                
            from cryptography.fernet import Fernet
            key = base64.urlsafe_b64encode(self.encryption_key)
            f = Fernet(key)
            return f.encrypt(data.encode()).decode()
        except Exception as e:
            self.logger.warning(f"Encryption failed: {e}, storing unencrypted")
            return data
    
    def _decrypt_data(self, data: str) -> str:
        """Decrypt license data."""
        try:
            if not self.encryption_key:
                return data
                
            from cryptography.fernet import Fernet
            key = base64.urlsafe_b64encode(self.encryption_key)
            f = Fernet(key)
            return f.decrypt(data.encode()).decode()
        except:
            # If decryption fails, it might not be encrypted
            return data
    
    def store_license(self, license_key: str, license_data: Dict[str, Any], 
                     encrypt: bool = True) -> bool:
        """
        Store a license key and its data.
        
        Args:
            license_key: License key string
            license_data: License data dictionary
            encrypt: Whether to encrypt the license data
            
        Returns:
            True if successful, False otherwise
        """
        try:
            cursor = self.conn.cursor()
            
            # Check if license already exists
            cursor.execute("SELECT id FROM licenses WHERE license_key = ?", (license_key,))
            existing = cursor.fetchone()
            
            # Prepare data
            data_json = json.dumps(license_data)
            if encrypt:
                data_json = self._encrypt_data(data_json)
            
            timestamp = time.time()
            valid_until = license_data.get("valid_until", timestamp + 365 * 24 * 3600)  # Default 1 year
            tier = license_data.get("tier", "free")
            device_id = license_data.get("device_id", self._get_device_id())
            tenant_id = license_data.get("tenant_id", "")
            
            if existing:
                # Update existing license
                cursor.execute('''
                UPDATE licenses SET
                    license_data = ?,
                    encrypted = ?,
                    timestamp = ?,
                    valid_until = ?,
                    tier = ?,
                    device_id = ?,
                    tenant_id = ?
                WHERE license_key = ?
                ''', (data_json, encrypt, timestamp, valid_until, tier, device_id, tenant_id, license_key))
            else:
                # Insert new license
                cursor.execute('''
                INSERT INTO licenses (
                    license_key, license_data, encrypted, timestamp, 
                    valid_until, tier, device_id, tenant_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ''', (license_key, data_json, encrypt, timestamp, 
                     valid_until, tier, device_id, tenant_id))
            
            self.conn.commit()
            
            # Clear validation cache for this license
            with self.cache_lock:
                if license_key in self.validation_cache:
                    del self.validation_cache[license_key]
            
            return True
        except Exception as e:
            self.logger.error(f"Error storing license: {e}")
            return False
    
    def get_license(self, license_key: str) -> Optional[Dict[str, Any]]:
        """
        Retrieve a license and its data.
        
        Args:
            license_key: License key to retrieve
            
        Returns:
            License data dictionary or None if not found
        """
        try:
            cursor = self.conn.cursor()
            cursor.execute('''
            SELECT license_data, encrypted, timestamp, valid_until, 
                   last_validation, validation_status, tier, device_id, tenant_id 
            FROM licenses WHERE license_key = ?
            ''', (license_key,))
            
            row = cursor.fetchone()
            if not row:
                return None
            
            license_data, encrypted, timestamp, valid_until, last_validation, \
            validation_status, tier, device_id, tenant_id = row
            
            # Decrypt if needed
            if encrypted:
                try:
                    license_data = self._decrypt_data(license_data)
                except Exception as e:
                    self.logger.error(f"Failed to decrypt license data: {e}")
                    return None
            
            # Parse JSON data
            try:
                data = json.loads(license_data)
            except json.JSONDecodeError:
                self.logger.error("Invalid license data format")
                return None
            
            # Add metadata
            data.update({
                "timestamp": timestamp,
                "valid_until": valid_until,
                "last_validation": last_validation,
                "validation_status": validation_status,
                "tier": tier,
                "device_id": device_id,
                "tenant_id": tenant_id
            })
            
            return data
        except Exception as e:
            self.logger.error(f"Error retrieving license: {e}")
            return None
    
    def delete_license(self, license_key: str) -> bool:
        """
        Delete a license from the store.
        
        Args:
            license_key: License key to delete
            
        Returns:
            True if successful, False otherwise
        """
        try:
            cursor = self.conn.cursor()
            
            # Get license ID first for history cleanup
            cursor.execute("SELECT id FROM licenses WHERE license_key = ?", (license_key,))
            row = cursor.fetchone()
            if not row:
                return False
                
            license_id = row[0]
            
            # Delete validation history
            cursor.execute("DELETE FROM validation_history WHERE license_id = ?", (license_id,))
            
            # Delete license
            cursor.execute("DELETE FROM licenses WHERE id = ?", (license_id,))
            
            self.conn.commit()
            
            # Clear from cache
            with self.cache_lock:
                if license_key in self.validation_cache:
                    del self.validation_cache[license_key]
            
            return True
        except Exception as e:
            self.logger.error(f"Error deleting license: {e}")
            return False
    
    def update_validation_status(self, license_key: str, status: str, 
                               source: str = "local") -> bool:
        """
        Update validation status for a license.
        
        Args:
            license_key: License key
            status: Validation status
            source: Source of validation
            
        Returns:
            True if successful, False otherwise
        """
        try:
            cursor = self.conn.cursor()
            
            # Get license ID
            cursor.execute("SELECT id FROM licenses WHERE license_key = ?", (license_key,))
            row = cursor.fetchone()
            if not row:
                return False
                
            license_id = row[0]
            device_id = self._get_device_id()
            timestamp = time.time()
            
            # Update license
            cursor.execute('''
            UPDATE licenses SET
                last_validation = ?,
                validation_status = ?
            WHERE id = ?
            ''', (timestamp, status, license_id))
            
            # Add to validation history
            cursor.execute('''
            INSERT INTO validation_history (
                license_id, timestamp, status, device_id, source
            ) VALUES (?, ?, ?, ?, ?)
            ''', (license_id, timestamp, status, device_id, source))
            
            self.conn.commit()
            
            # Update cache
            with self.cache_lock:
                if license_key in self.validation_cache:
                    self.validation_cache[license_key]["status"] = status
                    self.validation_cache[license_key]["timestamp"] = timestamp
            
            return True
        except Exception as e:
            self.logger.error(f"Error updating validation status: {e}")
            return False
    
    def get_validation_history(self, license_key: str, limit: int = 10) -> List[Dict[str, Any]]:
        """
        Get validation history for a license.
        
        Args:
            license_key: License key
            limit: Maximum number of history entries to return
            
        Returns:
            List of validation history entries
        """
        try:
            cursor = self.conn.cursor()
            
            # Get license ID
            cursor.execute("SELECT id FROM licenses WHERE license_key = ?", (license_key,))
            row = cursor.fetchone()
            if not row:
                return []
                
            license_id = row[0]
            
            # Get validation history
            cursor.execute('''
            SELECT timestamp, status, device_id, source
            FROM validation_history
            WHERE license_id = ?
            ORDER BY timestamp DESC
            LIMIT ?
            ''', (license_id, limit))
            
            history = []
            for row in cursor.fetchall():
                timestamp, status, device_id, source = row
                history.append({
                    "timestamp": timestamp,
                    "status": status,
                    "device_id": device_id,
                    "source": source
                })
            
            return history
        except Exception as e:
            self.logger.error(f"Error getting validation history: {e}")
            return []
    
    def close(self) -> None:
        """Close database connection."""
        if self.conn:
            self.conn.close()


class LicenseChecker:
    """
    License validation system for the Haven + Omega Framework.
    
    Features:
    - Validates cryptographically signed license keys
    - Determines feature access based on tier
    - Enforces expiration dates
    - Supports online and offline validation
    - Cloud license validation for enterprise deployments
    - Hardware binding validation
    """
    
    # Public key for verifying license signatures
    # This would be hardcoded in production to prevent tampering
    VERIFICATION_KEY = "5f67b3d7c8a12e94f6d9b5a2e8c7d6a5f4b3c2d1"
    
    def __init__(self, license_path: str, logger: Optional[logging.Logger] = None, 
                cloud_validation_url: Optional[str] = None,
                store_path: Optional[str] = None):
        """
        Initialize the license checker.
        
        Args:
            license_path: Path to the license key file
            logger: Logger instance
            cloud_validation_url: Optional URL for cloud validation
            store_path: Path to license store database
        """
        self.license_path = license_path
        self.logger = logger or logging.getLogger(__name__)
        self.cloud_validation_url = cloud_validation_url
        
        # Set up license store
        if store_path is None:
            store_dir = os.path.dirname(license_path)
            store_path = os.path.join(store_dir, "license_store.db")
        
        self.store = LicenseStore(store_path, logger=self.logger)
        
        # Cache for license validation to avoid repeated file reads
        self.license_cache = None
        self.last_validation_time = 0
        self.validation_cache_ttl = 3600  # 1 hour cache
        
        # Thread lock for thread-safe operations
        self.lock = threading.RLock()
    
    def _load_license_file(self) -> Optional[Dict[str, Any]]:
        """
        Load license data from file.
        
        Returns:
            License data dictionary or None on error
        """
        if not os.path.exists(self.license_path):
            self.logger.warning(f"License file not found at {self.license_path}")
            return None
        
        try:
            with open(self.license_path, 'r') as f:
                data = json.load(f)
            return data
        except Exception as e:
            self.logger.error(f"Error loading license file: {e}")
            return None
    
    def _verify_signature(self, license_data: Dict[str, Any]) -> bool:
        """
        Verify the cryptographic signature of the license.
        
        Args:
            license_data: License data dictionary
            
        Returns:
            True if signature is valid, False otherwise
        """
        try:
            # Extract signature and data
            signature = license_data.get("signature")
            if not signature:
                return False
                
            data = license_data.get("data")
            if not data:
                return False
            
            # Convert data to string for verification
            data_string = json.dumps(data, sort_keys=True).encode()
            
            # Verify HMAC signature
            key = self.VERIFICATION_KEY.encode()
            computed_signature = hmac.new(key, data_string, hashlib.sha256).hexdigest()
            
            return hmac.compare_digest(signature, computed_signature)
            
        except Exception as e:
            self.logger.error(f"Error verifying signature: {e}")
            return False
    
    def _verify_expiration(self, license_info: Dict[str, Any]) -> bool:
        """
        Verify if the license has expired.
        
        Args:
            license_info: License information dictionary
            
        Returns:
            True if license is still valid, False if expired
        """
        try:
            # Extract expiration date
            expiration = license_info.get("expiration")
            if not expiration:
                return False
                
            # Parse expiration timestamp (ISO format)
            expiration_date = datetime.fromisoformat(expiration.replace("Z", "+00:00"))
            current_date = datetime.now().astimezone()
            
            # Check if expired
            return current_date < expiration_date
            
        except Exception as e:
            self.logger.error(f"Error verifying expiration: {e}")
            return False
    
    def _verify_machine_binding(self, license_info: Dict[str, Any]) -> bool:
        """
        Verify if the license is bound to this machine.
        
        Args:
            license_info: License information dictionary
            
        Returns:
            True if license is valid for this machine, False otherwise
        """
        try:
            # Extract machine ID from license
            license_machine_id = license_info.get("machine_id")
            if not license_machine_id:
                # No machine binding, so it's valid
                return True
                
            # Get this machine's ID
            machine_id = self.store._get_device_id()
            
            # Compare
            return license_machine_id == machine_id
            
        except Exception as e:
            self.logger.error(f"Error verifying machine binding: {e}")
            return False
    
    def _verify_version_compatibility(self, license_info: Dict[str, Any]) -> bool:
        """
        Verify if the license is compatible with this version.
        
        Args:
            license_info: License information dictionary
            
        Returns:
            True if license is compatible, False otherwise
        """
        try:
            # Extract minimum and maximum versions from license
            min_version = license_info.get("min_version")
            max_version = license_info.get("max_version")
            
            # Get current version
            # This would be imported from constants in a real implementation
            current_version = "2.1.0"
            
            # If no version constraints, it's compatible
            if not min_version and not max_version:
                return True
            
            # Parse versions
            def parse_version(version_str):
                if not version_str:
                    return (0, 0, 0)
                parts = version_str.split('.')
                return tuple(int(p) for p in parts)
            
            current_ver = parse_version(current_version)
            min_ver = parse_version(min_version)
            max_ver = parse_version(max_version)
            
            # Check compatibility
            if min_version and current_ver < min_ver:
                return False
            if max_version and current_ver > max_ver:
                return False
            
            return True
            
        except Exception as e:
            self.logger.error(f"Error verifying version compatibility: {e}")
            return True  # Assume compatible on error
    
    def _validate_with_cloud(self) -> Optional[Dict[str, Any]]:
        """
        Validate license with cloud service.
        
        Returns:
            License validation result or None on error
        """
        if not self.cloud_validation_url:
            return None
        
        try:
            # Read license data to send to cloud
            license_data = self._load_license_file()
            if not license_data:
                return None
            
            # Add machine ID for binding validation
            validation_request = {
                "license_data": license_data,
                "machine_id": self.store._get_device_id(),
                "timestamp": time.time()
            }
            
            # Send validation request to cloud
            response = requests.post(
                self.cloud_validation_url,
                json=validation_request,
                timeout=30
            )
            
            if response.status_code == 200:
                try:
                    result = response.json()
                    
                    # Check if validation was successful
                    if result.get("valid", False):
                        self.logger.info("License validated successfully with cloud service")
                        
                        # Get the validated license info
                        license_info = result.get("license_info", {})
                        
                        # Store enterprise-specific features
                        if "enterprise_features" in result:
                            license_info["enterprise_features"] = result["enterprise_features"]
                        
                        # Update status in license store
                        license_key = license_data.get("key", "")
                        if license_key:
                            self.store.update_validation_status(
                                license_key, "valid", "cloud"
                            )
                        
                        return license_info
                    else:
                        self.logger.warning(f"Cloud validation failed: {result.get('error', 'Unknown error')}")
                        return None
                except ValueError:
                    self.logger.error("Invalid JSON response from cloud validation service")
                    return None
            else:
                self.logger.warning(f"Cloud validation request failed with status {response.status_code}")
                return None
        except Exception as e:
            self.logger.error(f"Error in cloud validation: {e}")
            return None
    
    def validate_license(self, force_refresh: bool = False, 
                       try_cloud: bool = True) -> Optional[Dict[str, Any]]:
        """
        Validate the license key and return license information.
        
        Args:
            force_refresh: If True, ignore cache and revalidate
            try_cloud: If True, attempt cloud validation if available
            
        Returns:
            License information dict if valid, None if invalid
        """
        with self.lock:
            current_time = time.time()
            
            # Use cached result if available and not expired
            if not force_refresh and self.license_cache and (current_time - self.last_validation_time) < self.validation_cache_ttl:
                return self.license_cache
            
            # ENHANCEMENT: Try cloud validation first if enabled
            if try_cloud and self.cloud_validation_url:
                cloud_result = self._validate_with_cloud()
                if cloud_result:
                    # Update cache with cloud result
                    self.license_cache = cloud_result
                    self.last_validation_time = current_time
                    return cloud_result
            
            # Fall back to local validation
            # Check if license file exists
            if not os.path.exists(self.license_path):
                self.logger.warning(f"License file not found at {self.license_path}, falling back to free tier")
                # Return free tier license
                self.license_cache = {
                    "valid": True,
                    "tier": "free",
                    "issue_date": "2025-01-01T00:00:00",
                    "expiration": "9999-12-31T23:59:59",
                    "features": []
                }
                self.last_validation_time = current_time
                return self.license_cache
            
            try:
                # Read license file
                license_data = self._load_license_file()
                if not license_data:
                    return None
                
                # Verify signature
                if not self._verify_signature(license_data):
                    self.logger.error("Invalid license signature")
                    return None
                
                # Extract license information
                license_info = license_data.get("data", {})
                
                # Verify expiration
                if not self._verify_expiration(license_info):
                    self.logger.error("License has expired")
                    return None
                
                # Verify hardware binding if present
                if "machine_id" in license_info and not self._verify_machine_binding(license_info):
                    self.logger.error("License is not valid for this machine")
                    return None
                
                # License is valid
                self.logger.info(f"Valid {license_info.get('tier', 'unknown')} license detected")
                
                # Check version compatibility
                if not self._verify_version_compatibility(license_info):
                    self.logger.warning("License may not be fully compatible with this version")
                
                # Store in license database
                license_key = license_data.get("key", "")
                if license_key:
                    self.store.store_license(license_key, license_info)
                    self.store.update_validation_status(license_key, "valid", "local")
                
                # Cache the result
                self.license_cache = license_info
                self.last_validation_time = current_time
                
                return license_info
                
            except Exception as e:
                self.logger.error(f"Error validating license: {e}")
                return None
    
    def get_tier(self) -> str:
        """
        Get the current license tier.
        
        Returns:
            License tier ("free", "pro", or "legacy")
        """
        license_info = self.validate_license()
        return license_info.get("tier", "free") if license_info else "free"
    
    def has_feature(self, feature_name: str) -> bool:
        """
        Check if the current license includes a specific feature.
        
        Args:
            feature_name: Name of the feature to check
            
        Returns:
            True if feature is included in license, False otherwise
        """
        license_info = self.validate_license()
        if not license_info:
            return False
            
        # Check tier-based features
        tier = license_info.get("tier", "free")
        if tier == "pro":
            # Pro tier has all features
            return True
        elif tier == "legacy":
            # Legacy has most features except those requiring online connectivity
            return feature_name not in ["model_updates", "cloud_telemetry"]
        elif tier == "free":
            # Free tier has limited features
            free_features = ["basic_detection", "local_logging"]
            return feature_name in free_features
        
        # Check explicit features list if present
        features = license_info.get("features", [])
        return feature_name in features
    
    def has_enterprise_feature(self, feature_name: str) -> bool:
        """
        Check if the current license includes a specific enterprise feature.
        
        Args:
            feature_name: Name of the enterprise feature to check
            
        Returns:
            True if enterprise feature is included in license, False otherwise
        """
        license_info = self.validate_license()
        if not license_info:
            return False
            
        # Must be Pro tier to have enterprise features
        if license_info.get("tier", "free") != "pro":
            return False
            
        # Check enterprise features list from cloud validation
        enterprise_features = license_info.get("enterprise_features", [])
        return feature_name in enterprise_features
    
    def validate_bulk_license(self, license_key: str, devices: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Validate a license for bulk deployment.
        
        Args:
            license_key: License key string
            devices: List of device information dictionaries
            
        Returns:
            Validation result with per-device status
        """
        if not self.cloud_validation_url:
            self.logger.error("Cloud validation URL not configured for bulk validation")
            return {"valid": False, "error": "Cloud validation not configured"}
        
        try:
            # Prepare bulk validation request
            validation_request = {
                "license_key": license_key,
                "devices": devices,
                "timestamp": time.time()
            }
            
            # Send validation request to cloud
            response = requests.post(
                f"{self.cloud_validation_url}/bulk",
                json=validation_request,
                timeout=60  # Longer timeout for bulk validation
            )
            
            if response.status_code == 200:
                try:
                    result = response.json()
                    
                    # Check if validation was successful
                    if result.get("valid", False):
                        self.logger.info(f"Bulk license validation successful for {len(devices)} devices")
                        return result
                    else:
                        self.logger.warning(f"Bulk license validation failed: {result.get('error', 'Unknown error')}")
                        return result
                except ValueError:
                    self.logger.error("Invalid JSON response from cloud validation service")
                    return {"valid": False, "error": "Invalid response from validation service"}
            else:
                self.logger.warning(f"Bulk validation request failed with status {response.status_code}")
                return {"valid": False, "error": f"Request failed with status {response.status_code}"}
        except Exception as e:
            self.logger.error(f"Error in bulk license validation: {e}")
            return {"valid": False, "error": str(e)}


# Enhanced functionality: License key generator for testing
def generate_license_key(tier: str, expiration_days: int = 365, 
                        machine_id: Optional[str] = None) -> Dict[str, Any]:
    """
    Generate a license key for testing.
    
    Args:
        tier: License tier (free, pro, legacy)
        expiration_days: Number of days until expiration
        machine_id: Machine ID to bind the license to (optional)
        
    Returns:
        License key data
    """
    # Create license data
    from datetime import datetime, timedelta
    
    issue_date = datetime.now()
    expiration_date = issue_date + timedelta(days=expiration_days)
    
    # Generate a unique license key
    key = str(uuid.uuid4())
    
    data = {
        "tier": tier,
        "issue_date": issue_date.isoformat(),
        "expiration": expiration_date.isoformat(),
        "features": [],
        "key": key
    }
    
    # Add machine binding if specified
    if machine_id:
        data["machine_id"] = machine_id
    
    # Add features based on tier
    if tier == "pro":
        data["features"] = [
            "ml_enabled", "model_updates", "self_healing", 
            "web_interface", "peer_network", "threat_chaining"
        ]
    elif tier == "legacy":
        data["features"] = [
            "ml_enabled", "self_healing", "web_interface", 
            "peer_network", "threat_chaining"
        ]
    
    # Sign the data
    key = LicenseChecker.VERIFICATION_KEY.encode()
    data_string = json.dumps(data, sort_keys=True).encode()
    signature = hmac.new(key, data_string, hashlib.sha256).hexdigest()
    
    # Create license key
    license_key = {
        "data": data,
        "signature": signature
    }
    
    return license_key


# Command-line interface for license key generation and validation
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="License Management for Haven + Omega")
    parser.add_argument("--tier", choices=["free", "pro", "legacy"], default="free", help="License tier")
    parser.add_argument("--days", type=int, default=365, help="Days until expiration")
    parser.add_argument("--machine", help="Machine ID to bind license to")
    parser.add_argument("--output", default="license.key", help="Output file")
    parser.add_argument("--validate", action="store_true", help="Validate license instead of generating")
    parser.add_argument("--cloud-validate", help="URL for cloud validation")
    args = parser.parse_args()
    
    if args.validate:
        # Validate an existing license
        checker = LicenseChecker(args.output, cloud_validation_url=args.cloud_validate)
        result = checker.validate_license(force_refresh=True, try_cloud=bool(args.cloud_validate))
        if result:
            print(f"License validation successful. Tier: {result.get('tier', 'unknown')}")
            print(f"Expiration: {result.get('expiration', 'unknown')}")
            print(f"Features: {', '.join(result.get('features', []))}")
        else:
            print("License validation failed.")
    else:
        # Generate license key
        license_key = generate_license_key(args.tier, args.days, args.machine)
        
        # Save to file
        with open(args.output, 'w') as f:
            json.dump(license_key, f, indent=2)
        
        print(f"Generated {args.tier} license key valid for {args.days} days")
        print(f"Saved to {args.output}")