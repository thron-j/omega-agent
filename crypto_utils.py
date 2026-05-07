#!/usr/bin/env python3
# crypto_utils.py - Cryptographic Utilities for Haven + Omega Framework
# Part of the Unified AI Caviar-Powered Cybersecurity Platform
#
# Provides cryptographic operations for secure communication, including:
# - Certificate and key management
# - Digital signatures
# - Encryption/decryption
# - Cryptographic hashing
# - Secure random generation

import os
import time
import json
import base64
import logging
import hashlib
import uuid
from typing import Dict, Any, Optional, Union, Tuple, List, BinaryIO

try:
    # Core cryptography libraries
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, hmac, serialization, padding as sym_padding
    from cryptography.hazmat.primitives.asymmetric import padding, rsa, ec, utils as asym_utils
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm, InvalidKey
    
    # For certificate operations
    from cryptography.x509.extensions import SubjectAlternativeName, ExtensionNotFound
    
    # For system-level random generation
    import secrets
except ImportError as e:
    raise ImportError(f"Required cryptography packages not installed: {e}. Run 'pip install cryptography'")

class CryptoUtils:
    """
    Comprehensive cryptographic utilities for the Haven + Omega security framework.
    
    Provides secure operations for:
    - Certificate management and verification
    - Data signing and signature verification
    - Encryption and decryption
    - Secure random generation
    - Cryptographic hashing
    
    This class implements the cryptographic requirements described in the Haven + Omega
    whitepaper, ensuring secure communication between agents and the Haven SIEM.
    """
    
    # Supported hash algorithms
    HASH_ALGORITHMS = {
        'sha256': hashes.SHA256(),
        'sha384': hashes.SHA384(),
        'sha512': hashes.SHA512()
    }
    
    # Default encryption parameters
    DEFAULT_ENCRYPTION_PARAMS = {
        'iterations': 100000,
        'salt_size': 16,
        'iv_size': 16,
        'key_size': 32,  # 256 bits
        'tag_size': 16   # For AES-GCM
    }
    
    def __init__(self, cert_path: Optional[str] = None, key_path: Optional[str] = None, 
                 ca_path: Optional[str] = None, haven_cert_path: Optional[str] = None,
                 encryption_key_path: Optional[str] = None, logger: Optional[logging.Logger] = None):
        """
        Initialize the cryptographic utilities.
        
        Args:
            cert_path: Path to the agent's certificate file (PEM format)
            key_path: Path to the agent's private key file (PEM format)
            ca_path: Path to the trusted CA certificate(s) (PEM format)
            haven_cert_path: Path to Haven server's public certificate (PEM format)
            encryption_key_path: Path to symmetric encryption key file
            logger: Logger instance to use
        """
        # Set up logging
        self.logger = logger or logging.getLogger(__name__)
        if not self.logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            self.logger.addHandler(handler)
            self.logger.setLevel(logging.INFO)
        
        # Store paths
        self.cert_path = cert_path
        self.key_path = key_path
        self.ca_path = ca_path
        self.haven_cert_path = haven_cert_path
        self.encryption_key_path = encryption_key_path
        
        # Initialize certificate and key objects
        self._cert = None
        self._private_key = None
        self._ca_certs = []
        self._haven_cert = None
        self._encryption_key = None
        
        # Load certificates and keys if paths are provided
        self._load_certificates_and_keys()
        
        # Generate a random identity for this instance
        self._instance_id = uuid.uuid4().hex
        
        self.logger.debug("CryptoUtils initialized")
    
    def _load_certificates_and_keys(self) -> None:
        """Load certificates and keys from the provided paths."""
        # Load agent certificate
        if self.cert_path and os.path.exists(self.cert_path):
            try:
                with open(self.cert_path, 'rb') as f:
                    cert_data = f.read()
                self._cert = x509.load_pem_x509_certificate(cert_data)
                self.logger.debug(f"Loaded agent certificate from {self.cert_path}")
            except Exception as e:
                self.logger.error(f"Error loading agent certificate: {e}")
        
        # Load agent private key
        if self.key_path and os.path.exists(self.key_path):
            try:
                with open(self.key_path, 'rb') as f:
                    key_data = f.read()
                self._private_key = serialization.load_pem_private_key(key_data, password=None)
                self.logger.debug(f"Loaded agent private key from {self.key_path}")
            except Exception as e:
                self.logger.error(f"Error loading agent private key: {e}")
        
        # Load CA certificates
        if self.ca_path and os.path.exists(self.ca_path):
            try:
                with open(self.ca_path, 'rb') as f:
                    ca_data = f.read()
                
                # Handle multiple certificates in a single file
                current_position = 0
                while current_position < len(ca_data):
                    # Find certificate markers
                    begin_marker = b"-----BEGIN CERTIFICATE-----"
                    end_marker = b"-----END CERTIFICATE-----"
                    
                    begin_pos = ca_data.find(begin_marker, current_position)
                    if begin_pos == -1:
                        break
                    
                    end_pos = ca_data.find(end_marker, begin_pos) + len(end_marker)
                    if end_pos == -1:
                        break
                    
                    # Extract certificate data
                    cert_bytes = ca_data[begin_pos:end_pos]
                    try:
                        cert = x509.load_pem_x509_certificate(cert_bytes)
                        self._ca_certs.append(cert)
                        self.logger.debug(f"Loaded CA certificate: {cert.subject}")
                    except Exception as e:
                        self.logger.warning(f"Failed to load CA certificate: {e}")
                    
                    current_position = end_pos
                
                self.logger.debug(f"Loaded {len(self._ca_certs)} CA certificates from {self.ca_path}")
            except Exception as e:
                self.logger.error(f"Error loading CA certificates: {e}")
        
        # Load Haven server certificate
        if self.haven_cert_path and os.path.exists(self.haven_cert_path):
            try:
                with open(self.haven_cert_path, 'rb') as f:
                    haven_cert_data = f.read()
                self._haven_cert = x509.load_pem_x509_certificate(haven_cert_data)
                self.logger.debug(f"Loaded Haven server certificate from {self.haven_cert_path}")
            except Exception as e:
                self.logger.error(f"Error loading Haven server certificate: {e}")
        
        # Load encryption key if available
        if self.encryption_key_path and os.path.exists(self.encryption_key_path):
            try:
                with open(self.encryption_key_path, 'rb') as f:
                    self._encryption_key = f.read()
                self.logger.debug(f"Loaded encryption key from {self.encryption_key_path}")
            except Exception as e:
                self.logger.error(f"Error loading encryption key: {e}")
    
    def has_client_certs(self) -> bool:
        """Check if the client certificate and private key are available."""
        return self._cert is not None and self._private_key is not None
    
    def can_sign(self) -> bool:
        """Check if signing operations can be performed."""
        return self._private_key is not None
    
    def can_verify(self) -> bool:
        """Check if signature verification can be performed."""
        return self._haven_cert is not None
    
    def can_encrypt(self) -> bool:
        """Check if encryption operations can be performed."""
        return self._encryption_key is not None or self._haven_cert is not None
    
    def can_decrypt(self) -> bool:
        """Check if decryption operations can be performed."""
        return self._encryption_key is not None or self._private_key is not None
    
    def generate_nonce(self, length: int = 16) -> str:
        """
        Generate a secure random nonce.
        
        Args:
            length: Length of the nonce in bytes
        
        Returns:
            Nonce as a hex string
        """
        return secrets.token_hex(length)
    
    def generate_random_bytes(self, length: int) -> bytes:
        """
        Generate secure random bytes.
        
        Args:
            length: Number of random bytes to generate
        
        Returns:
            Random bytes
        """
        return secrets.token_bytes(length)
    
    def hash_data(self, data: bytes, algorithm: str = 'sha256') -> bytes:
        """
        Hash data using the specified algorithm.
        
        Args:
            data: Data to hash
            algorithm: Hash algorithm to use (sha256, sha384, sha512)
        
        Returns:
            Hash digest
        """
        if algorithm not in self.HASH_ALGORITHMS:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")
        
        digest = hashes.Hash(self.HASH_ALGORITHMS[algorithm])
        digest.update(data)
        return digest.finalize()
    
    def sign_data(self, data: bytes, algorithm: str = 'sha256') -> str:
        """
        Sign data using the agent's private key.
        
        Args:
            data: Data to sign
            algorithm: Hash algorithm to use
        
        Returns:
            Base64-encoded signature
        """
        if not self.can_sign():
            raise ValueError("Private key not available for signing")
        
        if algorithm not in self.HASH_ALGORITHMS:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")
        
        # Determine signature algorithm based on key type
        if isinstance(self._private_key, rsa.RSAPrivateKey):
            # RSA signature
            signature = self._private_key.sign(
                data,
                padding.PKCS1v15(),
                self.HASH_ALGORITHMS[algorithm]
            )
        elif isinstance(self._private_key, ec.EllipticCurvePrivateKey):
            # ECC signature
            signature = self._private_key.sign(
                data,
                ec.ECDSA(self.HASH_ALGORITHMS[algorithm])
            )
        else:
            raise ValueError("Unsupported private key type")
        
        return base64.b64encode(signature).decode('utf-8')
    
    def verify_data(self, data: bytes, signature: str, cert: Optional[Any] = None, 
                   algorithm: str = 'sha256') -> bool:
        """
        Verify signature using a certificate's public key.
        
        Args:
            data: Signed data
            signature: Base64-encoded signature
            cert: Certificate to use (Haven server cert by default)
            algorithm: Hash algorithm used for signing
        
        Returns:
            True if signature is valid, False otherwise
        """
        if algorithm not in self.HASH_ALGORITHMS:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")
        
        # Decode signature
        try:
            sig_bytes = base64.b64decode(signature)
        except Exception as e:
            self.logger.warning(f"Invalid signature encoding: {e}")
            return False
        
        # Get certificate to use
        if cert is None:
            if self._haven_cert is None:
                raise ValueError("Haven server certificate not available for verification")
            cert = self._haven_cert
        
        # Get public key from certificate
        public_key = cert.public_key()
        
        # Determine verification method based on key type
        try:
            if isinstance(public_key, rsa.RSAPublicKey):
                # RSA verification
                public_key.verify(
                    sig_bytes,
                    data,
                    padding.PKCS1v15(),
                    self.HASH_ALGORITHMS[algorithm]
                )
                return True
            elif isinstance(public_key, ec.EllipticCurvePublicKey):
                # ECC verification
                public_key.verify(
                    sig_bytes,
                    data,
                    ec.ECDSA(self.HASH_ALGORITHMS[algorithm])
                )
                return True
            else:
                self.logger.warning("Unsupported public key type")
                return False
        except InvalidSignature:
            self.logger.warning("Invalid signature detected")
            return False
        except Exception as e:
            self.logger.error(f"Signature verification error: {e}")
            return False
    
    def verify_certificate(self, cert: Optional[Any] = None) -> bool:
        """
        Verify a certificate against trusted CA certificates.
        
        Args:
            cert: Certificate to verify (agent certificate by default)
        
        Returns:
            True if certificate is valid, False otherwise
        """
        if not self._ca_certs:
            self.logger.warning("No CA certificates available for verification")
            return False
        
        # Use agent certificate by default
        if cert is None:
            if self._cert is None:
                raise ValueError("Agent certificate not available")
            cert = self._cert
        
        # Check certificate expiration
        now = datetime.utcnow()
        if now < cert.not_valid_before or now > cert.not_valid_after:
            self.logger.warning("Certificate is not valid at the current time")
            return False
        
        # Check if certificate is signed by a trusted CA
        # Note: This is a simplified check; a production implementation would
        # validate the entire certificate chain and check revocation status
        for ca_cert in self._ca_certs:
            try:
                # Extract the certificate issuer and CA subject
                cert_issuer = cert.issuer
                ca_subject = ca_cert.subject
                
                # Check if the certificate was issued by this CA
                if cert_issuer == ca_subject:
                    # Verify the signature
                    public_key = ca_cert.public_key()
                    if isinstance(public_key, rsa.RSAPublicKey):
                        public_key.verify(
                            cert.signature,
                            cert.tbs_certificate_bytes,
                            padding.PKCS1v15(),
                            cert.signature_hash_algorithm
                        )
                        return True
                    elif isinstance(public_key, ec.EllipticCurvePublicKey):
                        public_key.verify(
                            cert.signature,
                            cert.tbs_certificate_bytes,
                            ec.ECDSA(cert.signature_hash_algorithm)
                        )
                        return True
            except InvalidSignature:
                continue  # Try next CA
            except Exception as e:
                self.logger.debug(f"Certificate verification error: {e}")
                continue  # Try next CA
        
        self.logger.warning("Certificate is not signed by a trusted CA")
        return False
    
    def encrypt_data(self, data: bytes, recipient_cert: Optional[Any] = None) -> str:
        """
        Encrypt data using symmetric or asymmetric encryption.
        
        If a symmetric encryption key is available, AES-GCM is used.
        Otherwise, a hybrid approach is used with the recipient's public key.
        
        Args:
            data: Data to encrypt
            recipient_cert: Recipient's certificate (Haven server cert by default)
        
        Returns:
            Base64-encoded encrypted data
        """
        if self._encryption_key:
            # Use symmetric encryption (AES-GCM)
            return self._encrypt_symmetric(data)
        elif recipient_cert or self._haven_cert:
            # Use asymmetric encryption (RSA/ECC)
            cert = recipient_cert if recipient_cert else self._haven_cert
            return self._encrypt_asymmetric(data, cert)
        else:
            raise ValueError("No encryption keys available")
    
    def _encrypt_symmetric(self, data: bytes) -> str:
        """
        Encrypt data using symmetric encryption (AES-GCM).
        
        Args:
            data: Data to encrypt
        
        Returns:
            Base64-encoded encrypted data with format: 
            base64(salt|iv|ciphertext|tag)
        """
        params = self.DEFAULT_ENCRYPTION_PARAMS
        
        # Generate salt and derive key
        salt = self.generate_random_bytes(params['salt_size'])
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=params['key_size'],
            salt=salt,
            iterations=params['iterations']
        )
        key = kdf.derive(self._encryption_key)
        
        # Generate initialization vector
        iv = self.generate_random_bytes(params['iv_size'])
        
        # Create cipher and encryptor
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
        encryptor = cipher.encryptor()
        
        # Encrypt and get tag
        ciphertext = encryptor.update(data) + encryptor.finalize()
        tag = encryptor.tag
        
        # Combine salt, iv, ciphertext, and tag
        result = salt + iv + ciphertext + tag
        
        return base64.b64encode(result).decode('utf-8')
    
    def _encrypt_asymmetric(self, data: bytes, cert: Any) -> str:
        """
        Encrypt data using hybrid encryption (RSA/ECC + AES).
        
        For large data, a symmetric key is generated and encrypted with the
        recipient's public key, then the data is encrypted with the symmetric key.
        
        Args:
            data: Data to encrypt
            cert: Recipient's certificate
        
        Returns:
            Base64-encoded encrypted data
        """
        # Get public key from certificate
        public_key = cert.public_key()
        
        params = self.DEFAULT_ENCRYPTION_PARAMS
        
        # Generate a random symmetric key
        sym_key = self.generate_random_bytes(params['key_size'])
        
        # Encrypt the symmetric key using recipient's public key
        if isinstance(public_key, rsa.RSAPublicKey):
            # RSA encryption
            encrypted_key = public_key.encrypt(
                sym_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            key_type = b'R'  # RSA
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            # ECC - use ECIES (simplified version)
            # In a real implementation, use a proper ECIES library
            raise NotImplementedError("ECC encryption not implemented")
        else:
            raise ValueError("Unsupported public key type")
        
        # Generate IV
        iv = self.generate_random_bytes(params['iv_size'])
        
        # Encrypt data with symmetric key
        cipher = Cipher(algorithms.AES(sym_key), modes.GCM(iv))
        encryptor = cipher.encryptor()
        
        ciphertext = encryptor.update(data) + encryptor.finalize()
        tag = encryptor.tag
        
        # Combine key_type, encrypted_key length, encrypted_key, iv, ciphertext, and tag
        key_len = len(encrypted_key).to_bytes(2, byteorder='big')
        result = key_type + key_len + encrypted_key + iv + ciphertext + tag
        
        return base64.b64encode(result).decode('utf-8')
    
    def decrypt_data(self, encrypted_data: str) -> bytes:
        """
        Decrypt data that was encrypted with encrypt_data.
        
        Args:
            encrypted_data: Base64-encoded encrypted data
        
        Returns:
            Decrypted data
        """
        # Decode from base64
        try:
            data = base64.b64decode(encrypted_data)
        except Exception as e:
            raise ValueError(f"Invalid base64 encoding: {e}")
        
        # Check if this is symmetric or asymmetric encryption
        if len(data) > 2 and data[0] in (b'R', b'E'):
            # Asymmetric encryption
            return self._decrypt_asymmetric(data)
        else:
            # Symmetric encryption
            return self._decrypt_symmetric(data)
    
    def _decrypt_symmetric(self, data: bytes) -> bytes:
        """
        Decrypt data that was encrypted with symmetric encryption.
        
        Args:
            data: Encrypted data (salt|iv|ciphertext|tag)
        
        Returns:
            Decrypted data
        """
        if not self._encryption_key:
            raise ValueError("No symmetric key available for decryption")
        
        params = self.DEFAULT_ENCRYPTION_PARAMS
        
        # Extract salt, iv, ciphertext, and tag
        salt = data[:params['salt_size']]
        iv = data[params['salt_size']:params['salt_size'] + params['iv_size']]
        tag = data[-params['tag_size']:]
        ciphertext = data[params['salt_size'] + params['iv_size']:-params['tag_size']]
        
        # Derive key from salt and master key
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=params['key_size'],
            salt=salt,
            iterations=params['iterations']
        )
        key = kdf.derive(self._encryption_key)
        
        # Create cipher and decryptor
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag))
        decryptor = cipher.decryptor()
        
        # Decrypt
        try:
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            return plaintext
        except InvalidTag:
            raise ValueError("Decryption failed: Invalid authentication tag")
    
    def _decrypt_asymmetric(self, data: bytes) -> bytes:
        """
        Decrypt data that was encrypted with hybrid encryption.
        
        Args:
            data: Encrypted data (key_type|key_len|encrypted_key|iv|ciphertext|tag)
        
        Returns:
            Decrypted data
        """
        if not self._private_key:
            raise ValueError("No private key available for decryption")
        
        params = self.DEFAULT_ENCRYPTION_PARAMS
        
        # Extract components
        key_type = data[0:1]
        key_len = int.from_bytes(data[1:3], byteorder='big')
        encrypted_key = data[3:3 + key_len]
        iv = data[3 + key_len:3 + key_len + params['iv_size']]
        tag = data[-params['tag_size']:]
        ciphertext = data[3 + key_len + params['iv_size']:-params['tag_size']]
        
        # Decrypt the symmetric key
        if key_type == b'R' and isinstance(self._private_key, rsa.RSAPrivateKey):
            # RSA decryption
            try:
                sym_key = self._private_key.decrypt(
                    encrypted_key,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
            except Exception as e:
                raise ValueError(f"Failed to decrypt symmetric key: {e}")
        elif key_type == b'E' and isinstance(self._private_key, ec.EllipticCurvePrivateKey):
            # ECC decryption (ECIES)
            raise NotImplementedError("ECC decryption not implemented")
        else:
            raise ValueError(f"Unsupported key type or mismatch: {key_type}")
        
        # Decrypt the data using the symmetric key
        cipher = Cipher(algorithms.AES(sym_key), modes.GCM(iv, tag))
        decryptor = cipher.decryptor()
        
        try:
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            return plaintext
        except InvalidTag:
            raise ValueError("Decryption failed: Invalid authentication tag")
    
    def encrypt_file_content(self, file_content: bytes) -> bytes:
        """
        Encrypt file content for secure storage or transmission.
        
        Args:
            file_content: Binary content of the file
        
        Returns:
            Encrypted file content
        """
        # Use symmetric encryption for larger data
        if self._encryption_key:
            # Use direct symmetric encryption
            encrypted = self._encrypt_symmetric(file_content)
            return base64.b64decode(encrypted)
        else:
            # Generate a temporary encryption key
            temp_key = self.generate_random_bytes(self.DEFAULT_ENCRYPTION_PARAMS['key_size'])
            self._encryption_key = temp_key
            
            try:
                encrypted = self._encrypt_symmetric(file_content)
                return base64.b64decode(encrypted)
            finally:
                # Clear temporary key
                self._encryption_key = None
    
    def decrypt_file_content(self, encrypted_content: bytes) -> bytes:
        """
        Decrypt file content that was encrypted with encrypt_file_content.
        
        Args:
            encrypted_content: Encrypted file content
        
        Returns:
            Decrypted file content
        """
        # Convert to base64 for the decryption function
        b64_data = base64.b64encode(encrypted_content).decode('utf-8')
        return self.decrypt_data(b64_data)
    
    def calculate_file_hash(self, file_path: str, algorithm: str = 'sha256') -> str:
        """
        Calculate the hash of a file.
        
        Args:
            file_path: Path to the file
            algorithm: Hash algorithm to use
        
        Returns:
            Hex-encoded hash
        """
        if algorithm not in self.HASH_ALGORITHMS:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")
        
        hasher = getattr(hashlib, algorithm)()
        
        with open(file_path, 'rb') as f:
            # Read and update hash in chunks for memory efficiency
            for chunk in iter(lambda: f.read(4096), b''):
                hasher.update(chunk)
        
        return hasher.hexdigest()
    
    def generate_key_pair(self, key_type: str = 'rsa', key_size: int = 2048,
                          output_dir: str = '.', name_prefix: str = 'agent') -> Tuple[str, str]:
        """
        Generate a new key pair for an agent.
        
        Args:
            key_type: Type of key ('rsa' or 'ec')
            key_size: Size of the key in bits (for RSA)
            output_dir: Directory to save the keys
            name_prefix: Prefix for key filenames
        
        Returns:
            Tuple of (private_key_path, public_key_path)
        """
        # Ensure output directory exists
        os.makedirs(output_dir, exist_ok=True)
        
        # Generate private key
        if key_type.lower() == 'rsa':
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=key_size
            )
        elif key_type.lower() == 'ec':
            private_key = ec.generate_private_key(
                curve=ec.SECP256R1()  # P-256 curve
            )
        else:
            raise ValueError(f"Unsupported key type: {key_type}")
        
        # Extract public key
        public_key = private_key.public_key()
        
        # Generate filenames
        timestamp = int(time.time())
        private_key_path = os.path.join(output_dir, f"{name_prefix}_{timestamp}.key")
        public_key_path = os.path.join(output_dir, f"{name_prefix}_{timestamp}.pub")
        
        # Save private key
        with open(private_key_path, 'wb') as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))
        
        # Save public key
        with open(public_key_path, 'wb') as f:
            f.write(public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))
        
        self.logger.info(f"Generated {key_type.upper()} key pair:\n"
                        f"Private key: {private_key_path}\n"
                        f"Public key: {public_key_path}")
        
        return private_key_path, public_key_path
    
    def generate_self_signed_cert(self, key_path: str, subject_name: str, 
                                 output_path: str = None, days_valid: int = 365) -> str:
        """
        Generate a self-signed certificate for an agent.
        
        Args:
            key_path: Path to the private key
            subject_name: Subject name for the certificate
            output_path: Path to save the certificate
            days_valid: Number of days the certificate is valid
        
        Returns:
            Path to the generated certificate
        """
        # Load private key
        with open(key_path, 'rb') as f:
            private_key = serialization.load_pem_private_key(f.read(), password=None)
        
        # Prepare subject name
        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, subject_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Haven+Omega Security Framework"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Omega Agent"),
        ])
        
        # Prepare certificate
        import datetime
        builder = x509.CertificateBuilder()
        builder = builder.subject_name(subject)
        builder = builder.issuer_name(subject)  # Self-signed
        builder = builder.not_valid_before(datetime.datetime.utcnow())
        builder = builder.not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=days_valid))
        builder = builder.serial_number(x509.random_serial_number())
        builder = builder.public_key(private_key.public_key())
        
        # Add extensions
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(subject_name)]),
            critical=False
        )
        builder = builder.add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True
        )
        
        # Sign the certificate with the private key
        certificate = builder.sign(
            private_key=private_key,
            algorithm=hashes.SHA256()
        )
        
        # Determine output path
        if output_path is None:
            output_path = os.path.splitext(key_path)[0] + '.crt'
        
        # Save the certificate
        with open(output_path, 'wb') as f:
            f.write(certificate.public_bytes(serialization.Encoding.PEM))
        
        self.logger.info(f"Generated self-signed certificate: {output_path}")
        
        return output_path
    
    def generate_symmetric_key(self, key_size: int = 32, output_path: str = None) -> str:
        """
        Generate a symmetric encryption key.
        
        Args:
            key_size: Size of the key in bytes (32 for AES-256)
            output_path: Path to save the key
        
        Returns:
            Path to the generated key
        """
        # Generate random key
        key = self.generate_random_bytes(key_size)
        
        # Determine output path
        if output_path is None:
            timestamp = int(time.time())
            output_path = f"encryption_key_{timestamp}.bin"
        
        # Save the key
        with open(output_path, 'wb') as f:
            f.write(key)
        
        self.logger.info(f"Generated symmetric encryption key: {output_path}")
        
        return output_path
    
    def hmac_sign(self, data: bytes, key: Optional[bytes] = None, 
                 algorithm: str = 'sha256') -> bytes:
        """
        Create an HMAC signature for data authentication.
        
        Args:
            data: Data to sign
            key: Key to use (uses encryption key if not provided)
            algorithm: Hash algorithm to use
        
        Returns:
            HMAC signature
        """
        if algorithm not in self.HASH_ALGORITHMS:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")
        
        if key is None:
            if self._encryption_key is None:
                raise ValueError("No encryption key available for HMAC")
            key = self._encryption_key
        
        h = hmac.HMAC(key, self.HASH_ALGORITHMS[algorithm])
        h.update(data)
        return h.finalize()
    
    def hmac_verify(self, data: bytes, signature: bytes, key: Optional[bytes] = None,
                   algorithm: str = 'sha256') -> bool:
        """
        Verify an HMAC signature.
        
        Args:
            data: Signed data
            signature: HMAC signature
            key: Key to use (uses encryption key if not provided)
            algorithm: Hash algorithm used for signing
        
        Returns:
            True if signature is valid, False otherwise
        """
        if algorithm not in self.HASH_ALGORITHMS:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")
        
        if key is None:
            if self._encryption_key is None:
                raise ValueError("No encryption key available for HMAC verification")
            key = self._encryption_key
        
        h = hmac.HMAC(key, self.HASH_ALGORITHMS[algorithm])
        h.update(data)
        try:
            h.verify(signature)
            return True
        except InvalidSignature:
            return False

# Utility functions for JSON processing with signatures
def sign_json_data(data: Dict[str, Any], private_key_path: str) -> Dict[str, Any]:
    """
    Sign a JSON object using a private key.
    
    Args:
        data: JSON-serializable data to sign
        private_key_path: Path to the private key
    
    Returns:
        JSON object with added signature
    """
    # Create a crypto utils instance for signing
    crypto = CryptoUtils(key_path=private_key_path)
    
    # Make a copy of the data to avoid modifying the original
    data_copy = data.copy()
    
    # Sort keys to ensure consistent serialization
    json_data = json.dumps(data_copy, sort_keys=True).encode('utf-8')
    
    # Sign the data
    signature = crypto.sign_data(json_data)
    
    # Return a new object with the signature
    return {
        "data": data_copy,
        "signature": signature
    }

def verify_signed_json(signed_data: Dict[str, Any], cert_path: str) -> Tuple[bool, Dict[str, Any]]:
    """
    Verify a signed JSON object.
    
    Args:
        signed_data: Signed JSON object
        cert_path: Path to the certificate for verification
    
    Returns:
        Tuple of (is_valid, data) where is_valid is a boolean and data is the original data
    """
    # Check if the object has the expected format
    if "data" not in signed_data or "signature" not in signed_data:
        return False, {}
    
    # Extract data and signature
    data = signed_data["data"]
    signature = signed_data["signature"]
    
    # Create a crypto utils instance for verification
    crypto = CryptoUtils(haven_cert_path=cert_path)
    
    # Serialize the data for verification
    json_data = json.dumps(data, sort_keys=True).encode('utf-8')
    
    # Verify the signature
    is_valid = crypto.verify_data(json_data, signature)
    
    return is_valid, data

# Example usage
if __name__ == "__main__":
    # Set up logging
    logging.basicConfig(level=logging.DEBUG)
    logger = logging.getLogger("CryptoUtilsTest")
    
    # Create basic crypto utils instance
    crypto = CryptoUtils(logger=logger)
    
    # Generate test data
    test_data = b"Hello, Haven+Omega Secure Framework!"
    logger.info(f"Test data: {test_data.decode()}")
    
    # Generate a key pair
    key_dir = "test_keys"
    private_key_path, public_key_path = crypto.generate_key_pair(output_dir=key_dir)
    
    # Generate a self-signed certificate
    cert_path = crypto.generate_self_signed_cert(private_key_path, "test-agent.haven-omega.local")
    
    # Create a crypto utils instance with the generated keys
    test_crypto = CryptoUtils(
        cert_path=cert_path,
        key_path=private_key_path,
        haven_cert_path=cert_path,  # Use the same cert for testing
        logger=logger
    )
    
    # Test signing and verification
    signature = test_crypto.sign_data(test_data)
    logger.info(f"Signature: {signature}")
    
    is_valid = test_crypto.verify_data(test_data, signature)
    logger.info(f"Signature verification: {is_valid}")
    
    # Test encryption and decryption
    # Generate a symmetric key
    sym_key_path = crypto.generate_symmetric_key(output_dir=key_dir)
    
    # Create a crypto utils instance with the symmetric key
    sym_crypto = CryptoUtils(
        encryption_key_path=sym_key_path,
        logger=logger
    )
    
    # Encrypt and decrypt test data
    encrypted = sym_crypto.encrypt_data(test_data)
    logger.info(f"Encrypted data: {encrypted[:40]}...")
    
    decrypted = sym_crypto.decrypt_data(encrypted)
    logger.info(f"Decryption successful: {decrypted == test_data}")
    logger.info(f"Decrypted data: {decrypted.decode()}")
    
    logger.info("All tests completed")
