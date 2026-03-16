import struct
import hashlib
import json
import time
from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.backends import default_backend
import base64
import os
from typing import Dict, Any
import mushroom


class BinaryCertificateGenerator:
    
    # 证书结构定义
    MAGIC_NUMBER = b'TCERT'  # 魔术字节，标识证书格式
    VERSION = 1              # 版本号
    
    def __init__(self, private_key_path: str = None, cert_duration_days: int = 365):
        """
        初始化证书生成器
        
        Args:
            private_key_path: 私钥文件路径，如果为None则自动生成
            cert_duration_days: 证书有效期（天）
        """
        self.isNewPrivateKey= False
        self.cert_duration_days = cert_duration_days
        
        if private_key_path and os.path.exists(private_key_path):
            # 加载现有私钥
            with open(private_key_path, 'rb') as f:
                self.private_key = load_pem_private_key(
                    f.read(),
                    password=None,
                    backend=default_backend()
                )
        else:
            # 生成新的RSA密钥对
            self.isNewPrivateKey = True
            self.private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
                backend=default_backend()
            )
            
            # 保存私钥
            if private_key_path:
                self.save_private_key(private_key_path)
        
        # 获取公钥
        self.public_key = self.private_key.public_key()
        
    def save_private_key(self, path: str):
        """保存私钥到文件"""
        pem = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        with open(path, 'wb') as f:
            f.write(pem)
        print(f"私钥已保存到: {path}")
    
    def get_public_key_pem(self) -> str:
        """获取PEM格式的公钥字符串"""
        pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem.decode('utf-8')
    
    def get_public_key_fingerprint(self) -> str:
        """获取公钥指纹"""
        pem = self.get_public_key_pem()
        # 移除PEM头尾和换行符
        lines = pem.strip().split('\n')[1:-1]
        key_data = ''.join(lines)
        der = base64.b64decode(key_data)
        fingerprint = hashlib.sha256(der).hexdigest()[:32]
        return fingerprint
    
    def create_certificate(self, 
                          issuer: str = "ServerA",
                          subject: str = "ServerB",
                          custom_data: Dict[str, Any] = None) -> bytes:
        """
        创建二进制证书
        
        Args:
            issuer: 颁发者
            subject: 使用者
            custom_data: 自定义数据
            
        Returns:
            二进制证书数据
        """
        # 生成时间信息
        issue_time = int(time.time())
        not_before = issue_time
        not_after = issue_time + (self.cert_duration_days * 24 * 3600)
        
        # 构建证书数据字典
        cert_data = {
            "version": self.VERSION,
            "issuer": issuer,
            "subject": subject,
            "not_before": not_before,
            "not_before_str": datetime.fromtimestamp(not_before).isoformat(),
            "not_after": not_after,
            "not_after_str": datetime.fromtimestamp(not_after).isoformat(),
            "public_key_fingerprint": self.get_public_key_fingerprint(),
            "issue_time": issue_time,
            "custom_data": custom_data or {},
        }
        
        # 将证书数据转换为JSON
        cert_json = json.dumps(cert_data, separators=(',', ':'), ensure_ascii=False)
        cert_json_bytes = cert_json.encode('utf-8')
        
        # 计算数据哈希
        data_hash = hashlib.sha256(cert_json_bytes).digest()
        
        # 使用私钥签名
        signature = self.private_key.sign(
            data_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        # 构建二进制证书
        # 结构: [魔术字节(5)][版本(1)][数据长度(4)][签名长度(2)][证书数据][签名]
        cert_binary = bytearray()
        
        # 魔术字节
        cert_binary.extend(self.MAGIC_NUMBER)
        
        # 版本
        cert_binary.append(self.VERSION)
        
        # 证书数据长度
        cert_binary.extend(struct.pack('>I', len(cert_json_bytes)))
        
        # 签名长度
        cert_binary.extend(struct.pack('>H', len(signature)))
        
        # 证书数据
        cert_binary.extend(cert_json_bytes)
        
        # 签名
        cert_binary.extend(signature)
        
        return bytes(cert_binary)
    
    def save_certificate(self, cert_data: bytes, filepath: str):
        """保存证书到文件"""
        with open(filepath, 'wb') as f:
            f.write(cert_data)
        print(f"证书已保存到: {filepath}")
        
    def export_public_key(self, filepath: str):
        """导出公钥到文件"""
        pem = self.get_public_key_pem()
        with open(filepath, 'w') as f:
            f.write(pem)
        print(f"公钥已导出到: {filepath}")


def main(private_key_path, cert_path, public_key_path:str="", duartion:int=90, custom_data_path:str="", issuer:str="", subject:str=""):
    """
    @param : private_key_path : 私钥位置
    @param : public_key_path : 公钥位置
    @param : cert_path : 保存证书位置
    @param : custom_data_path : 自定义json数据保存位置
    @param : issuer : 发布者名称，默认为空
    @param : subject : 接收者名称，默认为空
    """

    print("生成证书...")
    generator = BinaryCertificateGenerator(private_key_path=private_key_path, cert_duration_days=duartion)

    # 读取自定义数据
    if custom_data_path:
        with open(custom_data_path) as f:
            custom_data = json.loads(f.read())
    else:
        custom_data = dict()

    # 创建证书
    certificate = generator.create_certificate(
        issuer=issuer,
        subject=subject, 
        custom_data=custom_data
    )

    # 保存证书
    generator.save_certificate(certificate, cert_path)

    # 保存公钥
    if generator.isNewPrivateKey:
        print("保存公钥")
        # 新建了私钥需要保存公钥
        if not public_key_path:
            public_key_path = private_key_path + ".pub"
        
        generator.export_public_key(public_key_path)

    # 显示证书信息
    print("\n证书生成完成!")
    print(f"私钥: {private_key_path}")
    print(f"公钥: {public_key_path}")
    print(f"证书: {cert_path}")
    print(f"公钥指纹: {generator.get_public_key_fingerprint()}")


# 证书生成主程序
if __name__ == "__main__":
    mushroom.Mushroom(main)