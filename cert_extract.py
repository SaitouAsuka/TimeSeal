import struct
import hashlib
import json
import time
from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.backends import default_backend
import base64
from typing import Dict, Any, Tuple, Union


class CertificateValidationError(Exception):
    pass


class TimeValidationError(CertificateValidationError):
    pass


class SignatureValidationError(CertificateValidationError):
    pass


class BCV:
    MAGIC_NUMBER = b'TCERT'
    VERSION = 1
    
    def __init__(self, public_key_pem: Union[str, bytes] = None, 
                 public_key_path: str = None):
        if public_key_pem:
            if isinstance(public_key_pem, str):
                public_key_pem = public_key_pem.encode('utf-8')
            self.public_key = load_pem_public_key(
                public_key_pem,
                backend=default_backend()
            )
        elif public_key_path:
            with open(public_key_path, 'rb') as f:
                self.public_key = load_pem_public_key(
                    f.read(),
                    backend=default_backend()
                )
        else:
            raise ValueError("Pem has been lost")
        
        self.public_key_fingerprint = self._calculate_public_key_fingerprint()
    
    def _calculate_public_key_fingerprint(self) -> str:
        pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        lines = pem.decode('utf-8').strip().split('\n')[1:-1]
        key_data = ''.join(lines)
        der = base64.b64decode(key_data)
        fingerprint = hashlib.sha256(der).hexdigest()[:32]
        return fingerprint
    
    def parse_certificate(self, cert_data: bytes) -> Tuple[Dict[str, Any], bytes]:
        if len(cert_data) < 12:
            raise CertificateValidationError("Bin file is too short")
        
        magic = cert_data[:5]
        if magic != self.MAGIC_NUMBER:
            raise CertificateValidationError(f"Invaild magic number: {magic}")
        
        version = cert_data[5]
        if version != self.VERSION:
            raise CertificateValidationError(f"version : {version}")
        
        data_len = struct.unpack('>I', cert_data[6:10])[0]
        sig_len = struct.unpack('>H', cert_data[10:12])[0]
        
        if len(cert_data) < 12 + data_len + sig_len:
            raise CertificateValidationError("Uncompleted bin file")
        
        cert_json_bytes = cert_data[12:12 + data_len]
        signature = cert_data[12 + data_len:12 + data_len + sig_len]
        
        try:
            cert_info = json.loads(cert_json_bytes.decode('utf-8'))
        except json.JSONDecodeError as e:
            raise CertificateValidationError(f"Json interpret failed: {e}")
        
        return cert_info, signature
    
    def validate_certificate(self, cert_data: bytes, 
                           check_time: bool = True,
                           allowed_time_skew: int = 300) -> Dict[str, Any]:
        cert_info, signature = self.parse_certificate(cert_data)
        
        cert_fingerprint = cert_info.get('public_key_fingerprint')
        if cert_fingerprint != self.public_key_fingerprint:
            raise CertificateValidationError(
                f"Unmatched fingerprint: cert={cert_fingerprint}, current={self.public_key_fingerprint}"
            )
        
        magic = cert_data[:5]
        version = cert_data[5]
        data_len = struct.unpack('>I', cert_data[6:10])[0]
        sig_len = struct.unpack('>H', cert_data[10:12])[0]
        cert_json_bytes = cert_data[12:12 + data_len]
        
        data_hash = hashlib.sha256(cert_json_bytes).digest()
        
        try:
            self.public_key.verify(
                signature,
                data_hash,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
        except Exception as e:
            raise SignatureValidationError(f"Siganture Failed: {e}")
        
        if check_time:
            current_time = int(time.time())
            not_before = cert_info.get('not_before', 0)
            not_after = cert_info.get('not_after', 0)
            
            if current_time < not_before - allowed_time_skew:
                raise TimeValidationError(
                    f"cert not effected: current={datetime.fromtimestamp(current_time)}, "
                    f"effected time={datetime.fromtimestamp(not_before)}"
                )
            
            if current_time > not_after + allowed_time_skew:
                raise TimeValidationError(
                    f"cert expired: current={datetime.fromtimestamp(current_time)}, "
                    f"expired={datetime.fromtimestamp(not_after)}"
                )
        
        return cert_info
    
    def isPassVal(self, cert_data: bytes, 
                           check_time: bool = True,
                           allowed_time_skew: int = 300) -> bool:
        
        cert_info, signature = self.parse_certificate(cert_data)
        
        cert_fingerprint = cert_info.get('public_key_fingerprint')
        if cert_fingerprint != self.public_key_fingerprint:
            print(
                f"Unmatched fingerprint: cert={cert_fingerprint}, current={self.public_key_fingerprint}"
            )
            return False
        
        magic = cert_data[:5]
        version = cert_data[5]
        data_len = struct.unpack('>I', cert_data[6:10])[0]
        sig_len = struct.unpack('>H', cert_data[10:12])[0]
        cert_json_bytes = cert_data[12:12 + data_len]
        
        data_hash = hashlib.sha256(cert_json_bytes).digest()
        
        try:
            self.public_key.verify(
                signature,
                data_hash,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
        except Exception as e:
            print(f"Siganture Failed: {e}")
            return False
        
        if check_time:
            current_time = int(time.time())
            not_before = cert_info.get('not_before', 0)
            not_after = cert_info.get('not_after', 0)
            
            if current_time < not_before - allowed_time_skew:
                print(
                    f"cert not effected: current={datetime.fromtimestamp(current_time)}, "
                    f"effected time={datetime.fromtimestamp(not_before)}"
                )
                return False
            
            if current_time > not_after + allowed_time_skew:
                print(
                    f"cert expired: current={datetime.fromtimestamp(current_time)}, "
                    f"expired={datetime.fromtimestamp(not_after)}"
                )
                return False
        
        return True
    
    def validate_certificate_file(self, cert_path: str, **kwargs) -> Dict[str, Any]:
        with open(cert_path, 'rb') as f:
            cert_data = f.read()
        return self.validate_certificate(cert_data, **kwargs)
    
    def get_certificate_info(self, cert_data: bytes) -> Dict[str, Any]:
        cert_info, _ = self.parse_certificate(cert_data)
        return cert_info


# 辅助函数
def load_public_key_from_file(path: str):
    with open(path, 'rb') as f:
        return load_pem_public_key(f.read(), backend=default_backend())


def validate_certificate_with_public_key(cert_data: bytes, public_key_pem: str, 
                                       **kwargs) -> Dict[str, Any]:
    validator = BCV(public_key_pem=public_key_pem)
    return validator.validate_certificate(cert_data, **kwargs)