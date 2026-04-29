"""
安全相关功能模块 - 简化版，只保留核心功能
"""

from datetime import datetime, timedelta
from typing import Any, Dict, Optional
import httpx
from jose import JWTError, jwt
from passlib.context import CryptContext

from src.core.config import settings

# 密码加密上下文
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class SecurityError(Exception):
    """安全相关异常基类"""
    pass


class TokenError(SecurityError):
    """Token相关异常"""
    pass


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """验证密码"""
    try:
        import bcrypt
        return bcrypt.checkpw(
            plain_password.encode('utf-8'),
            hashed_password.encode('utf-8')
        )
    except Exception:
        return False


def get_password_hash(password: str) -> str:
    """生成密码哈希"""
    try:
        import bcrypt
        # 直接使用 bcrypt 库，避免 passlib 兼容性问题
        salt = bcrypt.gensalt()
        hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
        return hashed.decode('utf-8')
    except Exception as e:
        raise SecurityError(f"密码哈希生成失败: {str(e)}")


def create_access_token(
        data: Dict[str, Any],
        expires_delta: Optional[timedelta] = None
) -> str:
    """创建访问令牌"""
    to_encode = data.copy()

    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(
            minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES
        )

    to_encode.update({"exp": expire, "iat": datetime.utcnow()})

    try:
        encoded_jwt = jwt.encode(
            to_encode,
            settings.JWT_SECRET_KEY,
            algorithm=settings.JWT_ALGORITHM
        )
        return encoded_jwt
    except Exception as e:
        raise TokenError("令牌创建失败")


def verify_token(token: str) -> Dict[str, Any]:
    """验证令牌"""
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM]
        )

        # 检查过期时间
        exp = payload.get("exp")
        if exp is None or datetime.fromtimestamp(exp) < datetime.utcnow():
            raise TokenError("令牌已过期")

        return payload

    except JWTError as e:
        raise TokenError("无效令牌")
    except Exception as e:
        raise TokenError("令牌验证失败")


def verify_websocket_token(token: str) -> Dict[str, Any]:
    """验证WebSocket令牌"""
    return verify_token(token)


def authorize_url() -> str:
    """生成授权URL - 这里可以根据实际需求构建URL"""
    # 例如，可以返回一个OAuth2授权URL，或者其他认证服务的URL
    return settings.AUTH_URL["authorize"]

def exchange_token(code: str) -> str:
    """令牌交换 - 使用第三方授权码与第三方服务交换访问令牌"""
    # 这里可以实现授权码换取令牌逻辑
    url = settings.AUTH_URL["accessToken"]
    
    with httpx.Client(
        timeout=10.0
        ) as client:
        response = client.post(
            url, 
            data={"code": code})
        if response.status_code != 200:
            raise TokenError("无法获取访问令牌")
    
        data = response.json()
        try:
            return data.get("access_token")
        except Exception as e:
            raise TokenError(f"无法获取访问令牌: {str(e)}")
    
    return None


def refresh_token(refresh_token: str) -> str:
    """刷新令牌 - 使用刷新令牌获取新的访问令牌"""
    # 这里可以实现刷新令牌逻辑
    try:
        return refresh_token
    except Exception as e:
        raise TokenError(f"无法刷新令牌: {str(e)}")



def get_user_info(access_token: str) -> Dict[str, Any]:
    """获取用户信息 - 使用访问令牌从第三方服务获取用户信息"""
    # 这里可以实现使用访问令牌获取用户信息的逻辑
    with httpx.Client(
        timeout=10.0
        ) as client:
        response = client.get(
            settings.AUTH_URL["userInfo"],
            headers={"Authorization": f"Bearer {access_token}"}
        )
        if response.status_code != 200:
            raise TokenError("无法获取用户信息")
        
        return response.json()
    return None


__all__ = [
    "verify_password",
    "get_password_hash",
    "create_access_token",
    "verify_token",
    "verify_websocket_token",
    "authorize_url",
    "exchange_token",
    "refresh_token",
    "SecurityError",
    "TokenError",
]
