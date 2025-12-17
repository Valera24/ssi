import hashlib
import json
import base64
import time
from typing import Tuple, Dict, Any, Union
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

class CryptoService:
    """
    Сервис криптографических примитивов.
    Реализует схему цифровой подписи Ed25519 (Edwards-curve Digital Signature Algorithm).
    Выбран в соответствии со стандартом W3C DID Core для метода 'Ed25519VerificationKey2018'.
    """

    @staticmethod
    def generate_keypair() -> Tuple[str, str]:
        """
        Генерация новой пары ключей Ed25519.
        
        Returns:
            Tuple[str, str]: (private_key_hex, public_key_hex)
        """
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()

        # Сериализация в Raw Bytes -> Hex (для компактного хранения)
        # В реальных системах часто используют JWK или Multibase, но Hex проще для прототипа.
        priv_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        )
        pub_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        
        return priv_bytes.hex(), pub_bytes.hex()

    @staticmethod
    def derive_did(public_key_hex: str, method: str = "mock") -> str:
        """
        Детерминированная генерация DID на основе публичного ключа.
        Формула: did:method:SHA256(pub_key)[:16]
        
        Args:
            public_key_hex (str): Публичный ключ.
            method (str): Название метода DID (например, 'mock', 'key').
            
        Returns:
            str: Строка DID (например, did:mock:a1b2c3d4...)
        """
        # Хэшируем ключ, чтобы получить уникальный ID фиксированной длины
        pub_bytes = bytes.fromhex(public_key_hex)
        fingerprint = hashlib.sha256(pub_bytes).hexdigest()[:16]
        return f"did:{method}:{fingerprint}"

    @staticmethod
    def sign_data(data: Union[Dict, str], private_key_hex: str) -> str:
        """
        Подписание данных (JSON или строки).
        
        Args:
            data: Данные для подписи.
            private_key_hex: Приватный ключ в Hex.
            
        Returns:
            str: Цифровая подпись в Hex формате.
        """
        # 1. Канонизация данных (превращение в байты детерминированным способом)
        payload_bytes = CryptoService._canonicalize(data)
        
        # 2. Восстановление ключа из Hex
        private_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
        
        # 3. Вычисление подписи
        signature = private_key.sign(payload_bytes)
        
        return signature.hex()

    @staticmethod
    def verify_signature(data: Union[Dict, str], signature_hex: str, public_key_hex: str) -> bool:
        """
        Проверка цифровой подписи.
        
        Returns:
            bool: True если подпись верна, иначе False.
        """
        try:
            # 1. Канонизация данных (должна совпадать с методом sign_data)
            payload_bytes = CryptoService._canonicalize(data)
            
            # 2. Восстановление ключа и подписи
            public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
            signature_bytes = bytes.fromhex(signature_hex)
            
            # 3. Верификация (бросает исключение при ошибке)
            public_key.verify(signature_bytes, payload_bytes)
            return True
            
        except (InvalidSignature, ValueError, TypeError) as e:
            # Логируем ошибку для отладки, но возвращаем False
            # print(f"[CryptoError] Verification failed: {e}")
            return False

    @staticmethod
    def hash_object(data: Dict[str, Any]) -> str:
        """
        Вычисление SHA-256 хэша от JSON-объекта.
        Полезно для создания ID транзакций или проверки целостности.
        """
        payload_bytes = CryptoService._canonicalize(data)
        return hashlib.sha256(payload_bytes).hexdigest()

    @staticmethod
    def _canonicalize(data: Union[Dict, str]) -> bytes:
        """
        Приватный метод для приведения данных к байтовому виду.
        Критически важен для подписи JSON: порядок ключей имеет значение!
        """
        if isinstance(data, str):
            return data.encode('utf-8')
        
        # JCS (JSON Canonicalization Scheme) - упрощенная версия
        # sort_keys=True гарантирует, что {"a": 1, "b": 2} и {"b": 2, "a": 1} дадут один хэш
        # ensure_ascii=False позволяет работать с UTF-8
        # separators=(',', ':') убирает лишние пробелы
        return json.dumps(
            data, 
            sort_keys=True, 
            ensure_ascii=False, 
            separators=(',', ':')
        ).encode('utf-8')

# --- Helper for Proof generation ---

def create_proof(data: Dict[str, Any], private_key_hex: str, verification_method: str) -> Dict[str, str]:
    """
    Helper-функция для создания объекта 'proof', который вставляется в VC/VP.
    """
    # Удаляем старый proof, если он там был, чтобы не подписывать подпись
    data_to_sign = data.copy()
    if 'proof' in data_to_sign:
        del data_to_sign['proof']
        
    signature = CryptoService.sign_data(data_to_sign, private_key_hex)
    
    return {
        "type": "Ed25519Signature2018",
        "created": time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        "verificationMethod": verification_method, # Ссылка на ключ (did#key-1)
        "proofPurpose": "assertionMethod",
        "jws": signature # В упрощенном виде кладем сюда Hex-подпись
    }