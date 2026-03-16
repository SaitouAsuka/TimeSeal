# 二进制时间验证证书系统

## 概述

这是一个完整的二进制时间验证证书系统，包含证书生成器和证书验证模块两个核心模块。系统实现了基于RSA-PSS签名的数字证书，包含时间有效性验证、完整性校验和安全验证机制。

## 功能特点

✅ **安全签名**：使用RSA-PSS算法确保证书完整性
✅ **时间验证**：证书包含生效时间和过期时间
✅ **自定义数据**：支持在证书中嵌入任意自定义数据
✅ **自包含**：证书为二进制格式，紧凑高效
✅ **易于集成**：模块化设计，易于与其他系统集成
✅ **完整验证**：支持签名、时间和格式三重验证

## 文件结构

```
cert_generate.py         # 证书生成器
cert_extract.py  # 证书验证模块
```

## 快速开始

### 安装依赖

```bash
pip install mushroom-cli
```

### 生成证书

```shell
python cert_generate.py --private_key_path test/ser.pem --public_key_path test/ser.pem.pub --cert_path test/cert.bin --duartion 100 --custom_data_path custom_data.json --issuer SerA --subject SerB
```
> --private_key_path 私钥路径（必需）
> --public_key_path 公钥路径（非必需，如果不提供，则直接从私钥推断公钥）
> --cert_path 证书路径（必需）
> --duartion 持续时间（必需，多少天）
> --issuer 发布者id （非必需，默认空）
> --subject 接收者id （非必需，默认空）

### 验证证书
如果有需要的话也可以通过setup.py编译成so的形式

```SHELL
python setup.py build_ext --inplace
```

```python
from cert_extract import BCV

# 1. 创建验证器，读取公钥
validator = BCV(public_key_path="test/ser.pem.pub")

# 2. 验证证书
with open("test/cert.bin", "rb") as f:
    cert_data = f.read()

try:
    # 获取对应的信息
    cert_info = validator.validate_certificate(
        cert_data,
        check_time=True,     # 检查时间有效性
        allowed_time_skew=300  # 允许5分钟时间偏差
    )
    print("✅ 证书验证通过")
    print(f"颁发者: {cert_info['issuer']}")
    print(f"有效期: {cert_info['not_before_str']} 至 {cert_info['not_after_str']}")
    print(f"自定义数据: {cert_info['custom_data']}")
    
except Exception as e:
    print(f"❌ 证书验证失败: {e}")

# 3. 只检验，不获取信息
isPass = cert_info = validator.isPassVal(
        cert_data,
        check_time=True,     # 检查时间有效性
        allowed_time_skew=300  # 允许5分钟时间偏差
    )

if not isPass:
    print("❌ 证书验证失败")

```

## 证书格式

### 二进制结构
```
+----------------+------------+--------------+---------------+----------------+--------------+
| 魔术字节(5B)  | 版本(1B)  | 数据长度(4B) | 签名长度(2B) | 证书数据(变长) | 签名(变长)   |
+----------------+------------+--------------+---------------+----------------+--------------+
|    "TCERT"     |    1       | 大端整数     | 大端整数      | JSON字符串     | RSA-PSS签名  |
+----------------+------------+--------------+---------------+----------------+--------------+
```

### 证书数据（JSON格式）
完全可以自定义字段，不提供则留空
```json
{
  "version": 1,
  "issuer": "Server-A-Production",
  "subject": "Server-B-Client",
  "not_before": 1672502400,
  "not_before_str": "2023-01-01T00:00:00",
  "not_after": 1704038400,
  "not_after_str": "2023-12-31T23:59:59",
  "public_key_fingerprint": "a1b2c3d4e5f678901234567890123456",
  "issue_time": 1672502400,
  "custom_data": {
    "server_id": "SRV-A-001",
    "permissions": ["read", "write"]
  }
}
```

