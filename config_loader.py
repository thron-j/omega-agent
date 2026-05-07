#!/usr/bin/env python3
# config_loader.py - Configuration Management for Haven + Omega Framework
# Part of the Unified AI Caviar-Powered Cybersecurity Platform

import os
import json
import logging
import yaml
from typing import Dict, Any, Optional

# Direct imports for flat structure
from license_checker import LicenseChecker

class ConfigLoader:
    """
    Configuration management with dynamic feature toggling based on license tier.
    
    Handles:
    - Loading configuration from file
    - Validating configuration against schema
    - Dynamic feature enabling/disabling based on license tier
    - Providing safe defaults for missing configuration
    """
    
    DEFAULT_CONFIG = {
        # Base configuration (available in all tiers)
        "log_level": "INFO",
        "buffer_size": 1000,
        "process_check_interval": 0.5,
        "file_check_interval": 1.0,
        "network_check_interval": 1.0,
        "heartbeat_interval": 300,
        
        # Feature flags (controlled by license tier)
        "ml_enabled": False,  # Only true in Pro tier
        "model_updates": False,  # Only true in Pro tier
        "self_healing": False,  # Only true in Pro tier
        "web_interface": {"enabled": False},  # Only true in Pro tier
        "peer_network": {"enabled": False},  # Available in Pro and Legacy
        "threat_chaining": False,  # Only true in Pro tier
        
        # Resource management
        "thread_pool_size": 8,
        "max_memory": "256MB",
        
        # Legacy mode settings (when enabled)
        "legacy_mode": {
            "enabled": False,
            "offline_only": False,
            "reduced_telemetry": False
        }
    }
    
    # Define which features are available in each tier
    TIER_FEATURES = {
        "free": {
            "ml_enabled": False,
            "model_updates": False,
            "self_healing": False,
            "web_interface.enabled": False,
            "peer_network.enabled": False,
            "threat_chaining": False
        },
        "pro": {
            "ml_enabled": True,
            "model_updates": True,
            "self_healing": True,
            "web_interface.enabled": True,
            "peer_network.enabled": True,
            "threat_chaining": True
        },
        "legacy": {
            "ml_enabled": True,  # Uses quantized model
            "model_updates": False,  # No updates in air-gapped mode
            "self_healing": True,
            "web_interface.enabled": True,
            "peer_network.enabled": True,
            "threat_chaining": True,
            "legacy_mode.enabled": True,
            "legacy_mode.offline_only": True,
            "legacy_mode.reduced_telemetry": True
        }
    }
    
    def __init__(self, config_path: str, license_path: Optional[str] = None):
        """
        Initialize configuration loader with paths to config and license files.
        
        Args:
            config_path: Path to the configuration file
            license_path: Path to the license key file (optional)
        """
        self.config_path = config_path
        self.license_path = license_path or os.path.join(os.path.dirname(config_path), "license.key")
        
        self.logger = logging.getLogger("ConfigLoader")
        
        # Set up license checker
        self.license_checker = LicenseChecker(self.license_path)
        
        # Initialize configuration
        self.config = self.DEFAULT_CONFIG.copy()
        
        # Load config from file if it exists
        self._load_from_file()
        
        # Apply license tier restrictions
        self._apply_tier_features()
    
    def _load_from_file(self) -> None:
        """Load configuration from file, if it exists."""
        if os.path.exists(self.config_path):
            try:
                # Determine file type from extension
                file_ext = os.path.splitext(self.config_path)[1].lower()
                
                with open(self.config_path, 'r') as f:
                    if file_ext == '.json':
                        file_config = json.load(f)
                    elif file_ext in ('.yml', '.yaml'):
                        file_config = yaml.safe_load(f)
                    else:
                        # Default to JSON
                        file_config = json.load(f)
                    
                # Merge with defaults
                self._update_nested_dict(self.config, file_config)
                self.logger.info(f"Loaded configuration from {self.config_path}")
            except Exception as e:
                self.logger.error(f"Error loading configuration: {e}")
                # Continue with defaults
        else:
            self.logger.warning(f"Configuration file {self.config_path} not found, using defaults")
            # Create default config
            self.save(self.config)
    
    def _update_nested_dict(self, d: Dict[str, Any], u: Dict[str, Any]) -> Dict[str, Any]:
        """Update a nested dictionary with another dictionary (recursive)."""
        for k, v in u.items():
            if isinstance(v, dict) and k in d and isinstance(d[k], dict):
                self._update_nested_dict(d[k], v)
            else:
                d[k] = v
        return d
    
    def _apply_tier_features(self) -> None:
        """Apply feature restrictions based on license tier."""
        # Get license tier
        license_info = self.license_checker.validate_license()
        tier = license_info.get("tier", "free") if license_info else "free"
        
        # Get feature set for this tier
        tier_features = self.TIER_FEATURES.get(tier, self.TIER_FEATURES["free"])
        
        # Apply feature restrictions
        for feature_path, value in tier_features.items():
            if "." in feature_path:
                # Handle nested features (e.g., "web_interface.enabled")
                parts = feature_path.split(".")
                config_section = self.config
                for part in parts[:-1]:
                    if part not in config_section:
                        config_section[part] = {}
                    config_section = config_section[part]
                config_section[parts[-1]] = value
            else:
                # Handle top-level features
                self.config[feature_path] = value
        
        # Enhanced: Check for system constraints
        self._check_system_constraints()
        
        # Log active tier
        self.logger.info(f"Configured for {tier.upper()} tier")
    
    def _check_system_constraints(self) -> None:
        """Check system constraints and adjust settings if needed."""
        try:
            import psutil
            
            # Check available memory
            vm = psutil.virtual_memory()
            total_mem_mb = vm.total / (1024 * 1024)
            
            # Adjust thread pool size based on available cores
            cpu_count = psutil.cpu_count(logical=False) or psutil.cpu_count()
            if cpu_count < 4:
                self.config["thread_pool_size"] = min(self.config["thread_pool_size"], cpu_count * 2)
            
            # Adjust memory settings for low-memory systems
            if total_mem_mb < 2048:  # Less than 2GB
                # Reduce buffer sizes
                self.config["buffer_size"] = min(self.config["buffer_size"], 500)
                # Disable memory-intensive features
                if not self.config.get("legacy_mode", {}).get("enabled", False):
                    self.config["legacy_mode"] = {
                        "enabled": True,
                        "reduced_telemetry": True
                    }
                self.logger.warning(f"Low memory detected ({total_mem_mb:.0f}MB), enabling reduced resource usage")
        except ImportError:
            self.logger.debug("psutil not available, skipping system constraint checks")
        except Exception as e:
            self.logger.warning(f"Error checking system constraints: {e}")
    
    def get(self, key: str, default: Any = None) -> Any:
        """
        Get a configuration value, with optional default.
        
        Args:
            key: Configuration key
            default: Default value if key not found
            
        Returns:
            Configuration value, or default if not found
        """
        return self.config.get(key, default)
    
    def get_nested(self, key_path: str, default: Any = None) -> Any:
        """
        Get a nested configuration value using dot notation.
        
        Args:
            key_path: Configuration key path (e.g., "web_interface.enabled")
            default: Default value if key not found
            
        Returns:
            Configuration value, or default if not found
        """
        keys = key_path.split('.')
        value = self.config
        
        try:
            for key in keys:
                value = value[key]
            return value
        except (KeyError, TypeError):
            return default
    
    def get_default(self, key: str, default: Any = None) -> Any:
        """
        Get the default value for a configuration key.
        
        Args:
            key: Configuration key
            default: Fallback default if not in DEFAULT_CONFIG
            
        Returns:
            Default configuration value, or provided default if not found
        """
        return self.DEFAULT_CONFIG.get(key, default)
    
    def set(self, key: str, value: Any) -> None:
        """
        Set a configuration value.
        
        Args:
            key: Configuration key
            value: Value to set
        """
        self.config[key] = value
    
    def set_nested(self, key_path: str, value: Any) -> None:
        """
        Set a nested configuration value using dot notation.
        
        Args:
            key_path: Configuration key path (e.g., "web_interface.enabled")
            value: Value to set
        """
        keys = key_path.split('.')
        config = self.config
        
        # Navigate to the correct nesting level
        for key in keys[:-1]:
            if key not in config:
                config[key] = {}
            config = config[key]
        
        # Set the value
        config[keys[-1]] = value
    
    def save(self, new_config: Optional[Dict[str, Any]] = None) -> bool:
        """
        Save configuration to file.
        
        Args:
            new_config: New configuration to save, or None to save current
            
        Returns:
            True if saved successfully, False otherwise
        """
        try:
            config_to_save = new_config if new_config is not None else self.config
            
            # Create directory if it doesn't exist
            os.makedirs(os.path.dirname(self.config_path), exist_ok=True)
            
            # Determine file type from extension
            file_ext = os.path.splitext(self.config_path)[1].lower()
            
            with open(self.config_path, 'w') as f:
                if file_ext in ('.yml', '.yaml'):
                    yaml.dump(config_to_save, f, default_flow_style=False)
                else:
                    # Default to JSON
                    json.dump(config_to_save, f, indent=2)
                
            self.logger.info(f"Configuration saved to {self.config_path}")
            return True
        except Exception as e:
            self.logger.error(f"Error saving configuration: {e}")
            return False
    
    def load(self) -> Dict[str, Any]:
        """
        Load configuration and return it.
        
        Returns:
            Current configuration
        """
        return self.config

# Add support for config file creation
def create_default_config(output_path: str, license_mode: str = "free") -> bool:
    """
    Create a default configuration file.
    
    Args:
        output_path: Path to save the configuration
        license_mode: License mode (free, pro, legacy)
    
    Returns:
        True if successful, False otherwise
    """
    try:
        # Start with default config
        config = ConfigLoader.DEFAULT_CONFIG.copy()
        
        # Set license mode
        config["license_mode"] = license_mode
        
        # Create directory if needed
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        # Determine file type from extension
        file_ext = os.path.splitext(output_path)[1].lower()
        
        with open(output_path, 'w') as f:
            if file_ext in ('.yml', '.yaml'):
                yaml.dump(config, f, default_flow_style=False)
            else:
                # Default to JSON
                json.dump(config, f, indent=2)
        
        return True
    except Exception as e:
        print(f"Error creating default configuration: {e}")
        return False

if __name__ == "__main__":
    # Example: Create a default configuration file
    import argparse
    parser = argparse.ArgumentParser(description="Omega Agent Configuration Tool")
    parser.add_argument("--create", help="Create default configuration file", action="store_true")
    parser.add_argument("--output", help="Output configuration file path", default="config.yml")
    parser.add_argument("--mode", help="License mode (free, pro, legacy)", default="free", choices=["free", "pro", "legacy"])
    args = parser.parse_args()
    
    if args.create:
        if create_default_config(args.output, args.mode):
            print(f"Created default configuration at {args.output}")
        else:
            print(f"Failed to create configuration")
    else:
        # Load and display configuration
        config_loader = ConfigLoader(args.output)
        config = config_loader.load()
        print(f"Loaded configuration for {config.get('license_mode', 'free')} tier")
        print(json.dumps(config, indent=2))