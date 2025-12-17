import json
import uuid
import time
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Any, Union

# --- Base Mixin ---

class Serializable:
    """
    Базовый класс-миксин для автоматической сериализации/десериализации
    объектов данных в JSON.
    """
    def to_dict(self) -> Dict[str, Any]:
        """Преобразует объект dataclass в словарь."""
        return asdict(self)

    def to_json(self) -> str:
        """Преобразует объект в JSON-строку."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'Serializable':
        """
        Фабричный метод для создания объекта из словаря.
        Игнорирует лишние поля для совместимости версий.
        """
        # Фильтрация аргументов, чтобы конструктор не падал от лишних полей JSON
        class_fields = {f for f in cls.__annotations__}
        filtered_data = {k: v for k, v in data.items() if k in class_fields}
        return cls(**filtered_data)

    @classmethod
    def from_json(cls, json_str: str) -> 'Serializable':
        """Фабричный метод для создания объекта из JSON-строки."""
        data = json.loads(json_str)
        return cls.from_dict(data)


# --- 1. Decentralized Identifier (DID) Models ---

@dataclass
class DIDDocument(Serializable):
    """
    Модель DID Document согласно W3C DID Core 1.0.
    Описывает публичные ключи и способы взаимодействия с субъектом.
    """
    id: str  # Сам DID (например, did:mock:12345)
    
    # Список публичных ключей и методов их использования
    # Структура словаря: {
    #   "id": "did:mock:12345#key-1",
    #   "type": "Ed25519VerificationKey2018",
    #   "controller": "did:mock:12345",
    #   "publicKeyHex": "..."
    # }
    verification_method: List[Dict[str, Any]]
    
    # Списки ссылок на методы для конкретных целей (Authentication vs Assertion)
    # В рамках SSI для входа важен именно authentication!
    authentication: List[str]  # Список ID ключей, разрешенных для логина
    
    # Точки взаимодействия (где найти агента пользователя)
    service: List[Dict[str, Any]] = field(default_factory=list)
    
    # Контекст JSON-LD (обязателен по стандарту)
    context: List[str] = field(default_factory=lambda: ["https://www.w3.org/ns/did/v1"])
    
    # Метаданные (не часть стандарта W3C, но полезны для реестра)
    created: float = field(default_factory=time.time)

    def retrieve_verification_key(self, purpose: str = "authentication") -> Optional[str]:
        """
        Бизнес-логика: Найти правильный публичный ключ для конкретной цели.
        Если мы проверяем вход (Auth), ключ ОБЯЗАН быть в списке authentication.
        
        Returns:
            str: Публичный ключ в формате Hex или None.
        """
        # 1. Определяем список разрешенных ID ключей для данной цели
        allowed_key_ids = []
        if purpose == "authentication":
            allowed_key_ids = self.authentication
        else:
            # Для простоты, если цель другая, берем все (в реальности сложнее)
            allowed_key_ids = [vm['id'] for vm in self.verification_method]

        if not allowed_key_ids:
            return None

        # 2. Берем первый подходящий ID (обычно key-1)
        target_id = allowed_key_ids[0]

        # 3. Ищем само тело ключа в verification_method
        for method in self.verification_method:
            if method['id'] == target_id or method['id'] == f"{self.id}#{target_id}":
                # Возвращаем сырой ключ (поддержка разных форматов)
                return method.get("publicKeyHex") or method.get("publicKeyBase58")
        
        return None

    @classmethod
    def create(cls, did: str, public_key_hex: str) -> 'DIDDocument':
        """
        Фабричный метод для быстрого создания валидного документа
        с одним ключом для аутентификации (Ed25519).
        """
        key_id = f"{did}#key-1"
        
        # Описание ключа
        verification_method = {
            "id": key_id,
            "type": "Ed25519VerificationKey2018",
            "controller": did,
            "publicKeyHex": public_key_hex
        }
        
        return cls(
            id=did,
            verification_method=[verification_method],
            authentication=[key_id] # Явно разрешаем этот ключ для Auth
        )

# --- 2. Verifiable Credential (VC) ---

@dataclass
class VerifiableCredential(Serializable):
    """
    Модель Verifiable Credential согласно W3C VC Data Model 1.1.
    """
    id: str  # Уникальный ID документа (например, urn:uuid:...)
    issuer: str  # DID Эмитента
    credential_subject: Dict[str, Any]  # Полезная нагрузка (Claims), например {"degree": "Bachelor"}
    issuance_date: float = field(default_factory=time.time)
    expiration_date: Optional[float] = None  # None = бессрочно
    type: List[str] = field(default_factory=lambda: ["VerifiableCredential"])
    
    # Схема данных (Schema Management из Гл. 2.2.1)
    credential_schema: Optional[Dict[str, str]] = None 
    
    # Криптографическое доказательство (подпись Эмитента)
    # По умолчанию None, заполняется после подписания
    proof: Optional[Dict[str, Any]] = None 

    @property
    def subject_did(self) -> Optional[str]:
        """
        Возвращает DID Владельца (did_sub), извлекая его из credentialSubject.
        Согласно W3C, это поле 'id' внутри субъекта.
        """
        return self.credential_subject.get("id")

    @subject_did.setter
    def subject_did(self, did: str):
        """Позволяет задать DID Владельца напрямую."""
        self.credential_subject["id"] = did
    
    def is_valid_now(self) -> bool:
        """
        Проверка временных меток.
        Возвращает False, если документ просрочен или дата выдачи в будущем.
        """
        now = time.time()
        # Допускаем небольшую рассинхронизацию часов (skew) в 5 секунд
        if self.issuance_date > now + 5:
            return False
        if self.expiration_date and now > self.expiration_date:
            return False
        return True
    
    def __post_init__(self):
        """Валидация после создания."""
        if not self.id.startswith("urn:uuid:"):
            # Автоматическая генерация ID, если не передан
            self.id = f"urn:uuid:{uuid.uuid4()}"


@dataclass
class PresentationRequest(Serializable):
    """
    Запрос презентации.
    Улучшения: использование терминологии DIF (input_descriptors).
    """
    nonce: str
    domain: str

    # Вместо абстрактного 'query' используем стандартное название
    # Input Descriptors описывают, ЧТО мы хотим получить
    input_descriptors: List[Dict[str, Any]]
    
    id: str = field(default_factory=lambda: str(uuid.uuid4()))

    @staticmethod
    def create_simple_request(schema_uri: str, reason: str = "Auth") -> 'PresentationRequest':
        """
        Helper для создания запроса "Предъявите документ по такой-то схеме".
        """
        descriptor = {
            "id": "requested_credential",
            "name": reason,
            "constraints": {
                "fields": [{
                    "path": ["$.credential_schema.id"],
                    "filter": {
                        "type": "string",
                        "pattern": schema_uri
                    }
                }]
            }
        }
        
        return PresentationRequest(
            nonce=uuid.uuid4().hex,
            domain="verifier.app",
            input_descriptors=[descriptor]
        )

# --- 4. Verifiable Presentation (VP) ---

@dataclass
class VerifiablePresentation(Serializable):
    """
    Верифицируемая презентация (доказательство владения).
    Содержит VC и подпись Владельца над (VC + Nonce).
    """
    verifiable_credential: VerifiableCredential
    nonce: str  # Должен совпадать с nonce из PresentationRequest
    holder: str  # DID Владельца
    proof: Optional[Dict[str, Any]] = None  # Подпись Владельца (Proof of Possession)
    issuance_date: float = field(default_factory=time.time) 
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'VerifiablePresentation':
        """Переопределение для корректной десериализации вложенного объекта VC."""
        if 'verifiable_credential' in data and isinstance(data['verifiable_credential'], dict):
            data['verifiable_credential'] = VerifiableCredential.from_dict(data['verifiable_credential'])
        
        # Фильтруем лишние поля через стандартный метод
        return super().from_dict(data)